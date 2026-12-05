// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/dellarb/quollcall/protocol"
)

// A browser sign-in is a row in admin_sessions. The cookie carries a random
// token; only its SHA-256 is stored, so the table alone cannot sign anyone in.
const (
	sessionCookie = "quollcall_session"
	loginCookie   = "quollcall_login"
	maxSessions   = 256
	// sessionTouch throttles the last-seen write: a dashboard page load is far
	// more frequent than that stamp needs to be accurate.
	sessionTouch = time.Minute
)

// sessionPolicy bounds a sign-in: idle ends it after that much quiet, absolute
// ends it that long after sign-in however busy it was.
type sessionPolicy struct {
	idle, absolute time.Duration
}

var (
	// sessionShort is the default: an ordinary browser cookie that ends at the
	// latest 24 hours after sign-in.
	sessionShort = sessionPolicy{idle: 12 * time.Hour, absolute: 24 * time.Hour}
	// sessionLong backs "Keep me signed in": a persistent cookie with a sliding
	// idle window under a fixed 30-day ceiling.
	sessionLong = sessionPolicy{idle: 7 * 24 * time.Hour, absolute: 30 * 24 * time.Hour}
)

// Session is one row of the sessions page.
type Session struct {
	ID                string
	Agent, Address    string
	Created, LastSeen int64
	Idle, Expires     int64
}

func sessionHash(token string) []byte {
	digest := sha256.Sum256([]byte(token))
	return digest[:]
}

// createSession records a sign-in and returns the token for its cookie.
func (s *Store) createSession(ctx context.Context, p sessionPolicy, agent, address string) (string, error) {
	token := protocol.RandomID()
	now := s.now()
	millis := now.UnixMilli()
	result, err := s.db.ExecContext(ctx, `INSERT INTO admin_sessions(id,hash,csrf,created,last_seen,idle_expires,expires,agent,address)
		SELECT ?,?,?,?,?,?,?,?,? WHERE (SELECT count(*) FROM admin_sessions WHERE idle_expires>? AND expires>?)<?`,
		protocol.RandomID(), sessionHash(token), protocol.RandomID(), millis, millis,
		now.Add(p.idle).UnixMilli(), now.Add(p.absolute).UnixMilli(), agent, address, millis, millis, maxSessions)
	if err := changed(result, err, errFull); err != nil {
		return "", err
	}
	return token, nil
}

// session resolves a cookie token to the session's CSRF secret and row id,
// sliding its idle window. last_seen is only written once a minute.
func (s *Store) session(ctx context.Context, token string) (csrf, id string, err error) {
	if len(token) != 32 {
		return "", "", sql.ErrNoRows
	}
	hash, now := sessionHash(token), s.now().UnixMilli()
	err = s.db.QueryRowContext(ctx, `UPDATE admin_sessions
		SET last_seen=?, idle_expires=idle_expires-last_seen+?
		WHERE hash=? AND expires>? AND idle_expires>? AND last_seen<=?
		RETURNING csrf,id`, now, now, hash, now, now, now-sessionTouch.Milliseconds()).Scan(&csrf, &id)
	if err == nil || !errors.Is(err, sql.ErrNoRows) {
		return csrf, id, err
	}
	err = s.db.QueryRowContext(ctx, `SELECT csrf,id FROM admin_sessions
		WHERE hash=? AND expires>? AND idle_expires>?`, hash, now, now).Scan(&csrf, &id)
	return csrf, id, err
}

func (s *Store) revokeSession(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM admin_sessions WHERE id=?`, id)
	return err
}

// revokeSessions deletes every session except keep, which may be empty to sign
// out everywhere.
func (s *Store) revokeSessions(ctx context.Context, keep string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM admin_sessions WHERE id<>?`, keep)
	return err
}

func (s *Store) sessions(ctx context.Context) ([]Session, error) {
	now := s.now().UnixMilli()
	return list(ctx, s.db, func(r scanner) (Session, error) {
		var v Session
		err := r.Scan(&v.ID, &v.Agent, &v.Address, &v.Created, &v.LastSeen, &v.Idle, &v.Expires)
		return v, err
	}, `SELECT id,agent,address,created,last_seen,idle_expires,expires FROM admin_sessions
		WHERE idle_expires>? AND expires>? ORDER BY last_seen DESC,id`, now, now)
}

// sessionClient describes a sign-in for the sessions page. The values are
// informational only, so anything unclean is dropped rather than rejected.
func sessionClient(r *http.Request) (agent, address string) {
	agent = strings.TrimSpace(r.UserAgent())
	if !protocol.CleanText(agent, 120, false) {
		agent = ""
	}
	address, _, _ = net.SplitHostPort(r.RemoteAddr)
	if !protocol.CleanText(address, 60, false) {
		address = ""
	}
	return agent, address
}
