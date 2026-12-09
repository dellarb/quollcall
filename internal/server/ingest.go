// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dellarb/quollcall/protocol"
)

const (
	defaultRequestsPerMinute = 5
	maxRequestsPerMinute     = 600
	maxAdmissionsPerHour     = 500
	maxPeers                 = 4096
	// Bounds memory for per-client request buckets (about 12 MB when full).
	maxClients = 100_000
)

type rejection struct {
	status     int
	code       string
	retry      int
	difficulty *int
}

func (e rejection) Error() string { return e.code }

func deny(status int, code string) error { return rejection{status: status, code: code} }

func writeRejection(w http.ResponseWriter, err error) {
	var e rejection
	if !errors.As(err, &e) {
		e = rejection{status: 503, code: "unavailable"}
	}
	if e.status == 429 {
		w.Header().Set("Retry-After", strconv.Itoa(max(1, e.retry)))
	}
	respond(w, e.status, protocol.Failure{Code: e.code, RequiredDifficulty: e.difficulty})
}

type event struct {
	Kind        string
	Product     string
	Fingerprint string
	FeedbackID  int64
	Subject     string
	Category    string
	Message     string
	ReplyEmail  string
	Value       string
	Metadata    map[string]string
}

type IngestLimits struct {
	Concurrent           int
	RequestsPerMinute    int // per client: one IPv4 address or one IPv6 /64
	RegistrationsPerHour int
}

type Ingest struct {
	store   *Store
	limits  IngestLimits
	slots   chan struct{}
	trusted []netip.Prefix
	notify  func(event)

	clientMu    sync.Mutex
	clients     map[netip.Addr][]int64
	clientSweep time.Time

	peerMu sync.Mutex
	peers  map[netip.Addr]*peerHistory
	sweep  time.Time
}

type peerHistory struct {
	admissions, feedback []int64
}

func NewIngest(store *Store, proxies string, limits IngestLimits) (*Ingest, error) {
	for _, limit := range []struct {
		field             *int
		fallback, ceiling int
	}{
		{&limits.Concurrent, 32, 32}, {&limits.RequestsPerMinute, defaultRequestsPerMinute, maxRequestsPerMinute},
		{&limits.RegistrationsPerHour, maxAdmissionsPerHour, maxAdmissionsPerHour},
	} {
		if *limit.field == 0 {
			*limit.field = limit.fallback
		}
		if *limit.field < 1 || *limit.field > limit.ceiling {
			return nil, errors.New("invalid ingestion resource limits")
		}
	}
	h := &Ingest{store: store, limits: limits, slots: make(chan struct{}, limits.Concurrent),
		peers: make(map[netip.Addr]*peerHistory), clients: make(map[netip.Addr][]int64)}
	trusted, err := parseTrustedProxies(proxies)
	if err != nil {
		return nil, err
	}
	h.trusted = trusted
	return h, nil
}

// parseTrustedProxies parses a proxy CIDR list: at most 16 exact ranges,
// none of them /0. Shared by ingestion and the admin listener so one
// configuration governs both.
func parseTrustedProxies(value string) ([]netip.Prefix, error) {
	var trusted []netip.Prefix
	if strings.TrimSpace(value) == "" {
		return trusted, nil
	}
	for _, part := range strings.Split(value, ",") {
		p, err := netip.ParsePrefix(strings.TrimSpace(part))
		if err != nil || p.Bits() == 0 || len(trusted) >= 16 {
			return nil, errors.New("invalid trusted proxy CIDR configuration")
		}
		trusted = append(trusted, p)
	}
	return trusted, nil
}

// peerKey returns the rate-limit key for a client address. IPv6 clients are
// grouped by /64 because one host can freely rotate addresses inside its
// prefix.
func peerKey(ip netip.Addr) netip.Addr {
	if ip.Is6() {
		return netip.PrefixFrom(ip, 64).Masked().Addr()
	}
	return ip
}

// peer returns the rate-limit key for a request.
func (h *Ingest) peer(r *http.Request) netip.Addr {
	return peerKey(h.remote(r))
}

func (h *Ingest) remote(r *http.Request) netip.Addr {
	return clientIP(r, h.trusted)
}

// clientIP returns the client address for a request: the TCP peer, unless
// the peer is a configured trusted proxy, in which case the forwarded chain
// is walked from the nearest proxy to the first untrusted address. An
// untrusted peer cannot spoof its address through the header, and a
// malformed chain falls back to the peer.
func clientIP(r *http.Request, trusted []netip.Prefix) netip.Addr {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	ip, _ := netip.ParseAddr(host)
	ip = ip.Unmap().WithZone("")
	isTrusted := func(ip netip.Addr) bool {
		return slices.ContainsFunc(trusted, func(p netip.Prefix) bool { return p.Contains(ip) })
	}
	if !isTrusted(ip) {
		return ip
	}
	chain := strings.Join(r.Header.Values("X-Forwarded-For"), ",")
	if chain == "" || len(chain) > 1024 {
		return ip
	}
	parts := strings.Split(chain, ",")
	if len(parts) > 16 {
		return ip
	}
	for i := len(parts) - 1; i >= 0; i-- {
		forwarded, err := netip.ParseAddr(strings.TrimSpace(parts[i]))
		if err != nil || forwarded.Zone() != "" {
			return ip
		}
		ip = forwarded.Unmap()
		if !isTrusted(ip) {
			return ip
		}
	}
	return ip
}

// allowRequest applies the per-client request limit before any parsing.
func (h *Ingest) allowRequest(ip netip.Addr, now time.Time) error {
	h.clientMu.Lock()
	defer h.clientMu.Unlock()
	ms := now.UnixMilli()
	cutoff := ms - time.Minute.Milliseconds()
	// Times after now mean the wall clock stepped back; drop them so a bucket cannot stick.
	stale := func(t int64) bool { return t <= cutoff || t > ms }
	if d := h.clientSweep.Sub(now); d <= 0 || d > time.Minute {
		for key, times := range h.clients {
			if times = slices.DeleteFunc(times, stale); len(times) == 0 {
				delete(h.clients, key)
			} else {
				h.clients[key] = times
			}
		}
		h.clientSweep = now.Add(time.Minute)
	}
	times, known := h.clients[ip]
	if !known && len(h.clients) >= maxClients {
		return rejection{status: 429, code: "rate_limited", retry: 60}
	}
	times = slices.DeleteFunc(times, stale)
	if len(times) >= h.limits.RequestsPerMinute {
		wait := slices.Min(times) + time.Minute.Milliseconds() - ms
		h.clients[ip] = times
		return rejection{status: 429, code: "rate_limited", retry: int((wait + 999) / 1000)}
	}
	h.clients[ip] = append(times, ms)
	return nil
}

func cutoffTimes(values []int64, cutoff int64) []int64 {
	at := 0
	for at < len(values) && values[at] <= cutoff {
		at++
	}
	return slices.Delete(values, 0, at)
}

func (h *Ingest) checkPeer(ip netip.Addr, now time.Time, newIdentity, feedback bool, settings Settings) (*peerHistory, error) {
	if !newIdentity && !feedback {
		return nil, nil
	}
	cutoff := now.Add(-time.Hour).UnixMilli()
	if !now.Before(h.sweep) {
		for ip, history := range h.peers {
			history.admissions = cutoffTimes(history.admissions, cutoff)
			history.feedback = cutoffTimes(history.feedback, cutoff)
			if len(history.admissions)+len(history.feedback) == 0 {
				delete(h.peers, ip)
			}
		}
		h.sweep = now.Add(time.Minute)
	}
	p := h.peers[ip]
	if p == nil {
		if len(h.peers) >= maxPeers {
			return nil, rejection{status: 429, code: "rate_limited", retry: 60}
		}
		p = &peerHistory{}
		h.peers[ip] = p
	}
	p.admissions = cutoffTimes(p.admissions, cutoff)
	p.feedback = cutoffTimes(p.feedback, cutoff)
	if newIdentity && len(p.admissions) >= *settings.NewIPRate {
		return nil, retryAt(p.admissions[len(p.admissions)-*settings.NewIPRate], now)
	}
	if feedback && len(p.feedback) >= *settings.FeedbackIPRate {
		return nil, retryAt(p.feedback[len(p.feedback)-*settings.FeedbackIPRate], now)
	}
	return p, nil
}

func retryAt(received int64, now time.Time) error {
	wait := time.UnixMilli(received).Add(time.Hour).Sub(now)
	return rejection{status: 429, code: "rate_limited", retry: int((wait + time.Second - 1) / time.Second)}
}

type submission struct {
	envelope    protocol.Envelope
	key         ed25519.PublicKey
	fingerprint string
	when        time.Time
	nonce       uint64
	digest      [32]byte
	endpoint    string
	telemetry   protocol.Telemetry
	feedback    protocol.Feedback
}

func (h *Ingest) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	now := h.store.now().UTC()
	ip := h.peer(r)
	if err := h.allowRequest(ip, now); err != nil {
		writeRejection(w, err)
		return
	}
	select {
	case h.slots <- struct{}{}:
		defer func() { <-h.slots }()
	default:
		writeRejection(w, deny(503, "unavailable"))
		return
	}
	path := r.URL.EscapedPath()
	if (path != protocol.TelemetryPath && path != protocol.FeedbackPath) || r.URL.RawQuery != "" || r.URL.ForceQuery {
		writeRejection(w, deny(400, "invalid_request"))
		return
	}
	media, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	enc := r.Header.Values("Content-Encoding")
	if media != "application/json" || err != nil || len(params) > 1 || (len(params) == 1 && !strings.EqualFold(params["charset"], "utf-8")) ||
		(len(enc) != 0 && (len(enc) != 1 || !strings.EqualFold(strings.TrimSpace(enc[0]), "identity"))) {
		writeRejection(w, deny(415, "unsupported_media_type"))
		return
	}
	limit := int64(protocol.TelemetryMax)
	if path == protocol.FeedbackPath {
		limit = protocol.FeedbackMax
	}
	if r.ContentLength > limit {
		writeRejection(w, deny(413, "payload_too_large"))
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	if err != nil {
		var large *http.MaxBytesError
		if errors.As(err, &large) {
			writeRejection(w, deny(413, "payload_too_large"))
		} else {
			writeRejection(w, deny(400, "invalid_request"))
		}
		return
	}
	e, key, ts, nonce, err := protocol.Parse(body)
	if err != nil {
		writeRejection(w, deny(400, "invalid_request"))
		return
	}
	signatures := r.Header.Values("X-Signature")
	if len(signatures) != 1 || !protocol.Verify(key, path, body, signatures[0]) {
		writeRejection(w, deny(401, "invalid_signature"))
		return
	}
	s := submission{envelope: e, key: key, fingerprint: protocol.Fingerprint(key), when: ts, nonce: nonce, digest: sha256.Sum256(body), endpoint: path}
	if path == protocol.TelemetryPath {
		s.telemetry, err = protocol.ParseTelemetry(e.Data)
	} else {
		s.feedback, err = protocol.ParseFeedback(e.Data)
	}
	if err != nil {
		writeRejection(w, deny(400, "invalid_payload"))
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	events, err := h.accept(ctx, s, ip, now)
	if err != nil {
		writeRejection(w, err)
		return
	}
	if h.notify != nil {
		for _, e := range events {
			h.notify(e)
		}
	}
	respond(w, 201, map[string]string{"status": "accepted"})
}

func (h *Ingest) accept(ctx context.Context, s submission, ip netip.Addr, now time.Time) ([]event, error) {
	tx, err := h.store.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	product, fp := s.envelope.Product, s.fingerprint
	received := now.UnixMilli()
	var overrides Settings
	err = loadJSON(ctx, tx, "SELECT settings FROM products WHERE slug=?", &overrides, product)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, deny(403, "unknown_product")
	}
	if err != nil {
		return nil, err
	}
	var blocked bool
	var firstTelemetry sql.NullInt64
	err = tx.QueryRowContext(ctx, "SELECT blocked,first_telemetry FROM identities WHERE product=? AND fingerprint=?", product, fp).Scan(&blocked, &firstTelemetry)
	isNew := errors.Is(err, sql.ErrNoRows)
	if err != nil && !isNew {
		return nil, err
	}
	if blocked {
		return nil, deny(403, "blocked")
	}
	var prior []byte
	err = tx.QueryRowContext(ctx, `SELECT digest FROM accepted WHERE product=? AND fingerprint=? AND endpoint=?
		AND submission_id=? AND received>?`, product, fp, s.endpoint, s.envelope.SubmissionID, now.Add(-protocol.DedupAge).UnixMilli()).Scan(&prior)
	if err == nil {
		if !bytes.Equal(prior, s.digest[:]) {
			return nil, deny(409, "submission_conflict")
		}
		return nil, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	if s.when.Before(now.Add(-protocol.MaxAge)) || s.when.After(now.Add(protocol.MaxFuture)) {
		return nil, deny(400, "timestamp_out_of_range")
	}
	settings, err := effective(ctx, tx, overrides)
	if err != nil {
		return nil, err
	}
	feedback := s.endpoint == protocol.FeedbackPath
	limit := *settings.TelemetryRate
	if feedback {
		limit = *settings.FeedbackRate
	}
	if (feedback && !*settings.Feedback) || (!feedback && !*settings.Telemetry) {
		return nil, deny(403, "ingestion_disabled")
	}
	if feedback && !slices.Contains(settings.FeedbackTypes, s.feedback.Type) {
		return nil, deny(400, "invalid_payload")
	}
	cutoff := now.Add(-time.Hour).UnixMilli()
	var earliest int64
	err = tx.QueryRowContext(ctx, `SELECT received FROM accepted WHERE product=? AND fingerprint=? AND endpoint=?
		AND received>? ORDER BY received DESC LIMIT 1 OFFSET ?`, product, fp, s.endpoint, cutoff, limit-1).Scan(&earliest)
	if err == nil {
		return nil, retryAt(earliest, now)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	if isNew {
		err = tx.QueryRowContext(ctx, `SELECT received FROM admissions WHERE received>? ORDER BY received DESC
			LIMIT 1 OFFSET ?`, cutoff, h.limits.RegistrationsPerHour-1).Scan(&earliest)
		if err == nil {
			return nil, retryAt(earliest, now)
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
		var n int
		if err = tx.QueryRowContext(ctx, "SELECT count(*) FROM identities WHERE product=?", product).Scan(&n); err != nil {
			return nil, err
		}
		if n >= maxIdentities {
			return nil, deny(503, "unavailable")
		}
		if protocol.ProofBits(product, s.key, s.nonce) < *settings.Proof {
			return nil, rejection{status: 422, code: "insufficient_proof", difficulty: settings.Proof}
		}
	}
	if isNew || feedback {
		h.peerMu.Lock()
		defer h.peerMu.Unlock()
	}
	peer, err := h.checkPeer(ip, now, isNew, feedback, settings)
	if err != nil {
		return nil, err
	}
	room, err := h.store.ensureCapacity(ctx, tx)
	if err != nil {
		return nil, err
	}
	if !room {
		if err := tx.Commit(); err != nil {
			return nil, err
		}
		return nil, deny(503, "unavailable")
	}
	if isNew {
		if _, err = tx.ExecContext(ctx, `INSERT INTO identities(product,fingerprint,public_key,proof,difficulty,first_contact,last_contact)
			VALUES(?,?,?,?,?,?,?)`, product, fp, []byte(s.key), s.envelope.Proof, *settings.Proof, received, received); err != nil {
			return nil, err
		}
		if _, err = tx.ExecContext(ctx, "INSERT INTO admissions(received) VALUES(?)", received); err != nil {
			return nil, err
		}
	}
	var events []event
	if feedback {
		e, err := saveFeedback(ctx, tx, s, received)
		if err != nil {
			return nil, err
		}
		events = append(events, e)
	} else {
		events, err = saveHeartbeat(ctx, tx, s, received, firstTelemetry.Valid)
		if err != nil {
			return nil, err
		}
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO accepted(product,fingerprint,endpoint,submission_id,digest,received) VALUES(?,?,?,?,?,?)
		ON CONFLICT(product,fingerprint,endpoint,submission_id) DO UPDATE SET digest=excluded.digest,received=excluded.received`,
		product, fp, s.endpoint, s.envelope.SubmissionID, s.digest[:], received)
	if err != nil {
		return nil, err
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	if isNew {
		peer.admissions = append(peer.admissions, received)
		slices.Sort(peer.admissions)
	}
	if feedback {
		peer.feedback = append(peer.feedback, received)
		slices.Sort(peer.feedback)
	}
	return events, nil
}

func saveFeedback(ctx context.Context, tx *sql.Tx, s submission, received int64) (event, error) {
	p, f := s.envelope.Product, s.feedback
	result, err := tx.ExecContext(ctx, `INSERT INTO feedback(product,fingerprint,submission_id,received,timestamp,version,type,subject,message,reply_email,metadata)
		VALUES(?,?,?,?,?,?,?,?,?,?,?)`, p, s.fingerprint, s.envelope.SubmissionID, received, s.envelope.Timestamp, s.envelope.Version,
		f.Type, f.Subject, f.Message, f.ReplyEmail, jsonText(f.Metadata))
	if err != nil {
		return event{}, err
	}
	id, err := result.LastInsertId()
	if err != nil {
		return event{}, err
	}
	_, err = tx.ExecContext(ctx, `UPDATE identities SET last_contact=max(last_contact,?), first_feedback=coalesce(first_feedback,?),
		last_feedback=max(coalesce(last_feedback,0),?) WHERE product=? AND fingerprint=?`, received, received, received, p, s.fingerprint)
	return event{Kind: "feedback", Product: p, Fingerprint: s.fingerprint, FeedbackID: id, Subject: f.Subject, Category: f.Type, Message: f.Message, ReplyEmail: f.ReplyEmail, Metadata: f.Metadata}, err
}
