// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/dellarb/quollcall/protocol"
)

type Admin struct {
	store       *Store
	operator    *operatorAuth
	trusted     []netip.Prefix
	origin      string
	publicURL   string
	apiMux      *http.ServeMux
	uiMux       *http.ServeMux
	maintenance *Maintenance
	notifier    *Notifier
}

func NewAdmin(store *Store, user, hash, origin, proxies string) (*Admin, error) {
	operator, err := newOperatorAuth(user, hash)
	if err != nil {
		return nil, err
	}
	if origin != "" && !validOrigin(origin) {
		return nil, errors.New("invalid QUOLLCALL_ADMIN_ORIGIN")
	}
	trusted, err := parseTrustedProxies(proxies)
	if err != nil {
		return nil, err
	}
	a := &Admin{store: store, operator: operator, trusted: trusted, origin: origin, apiMux: http.NewServeMux(), uiMux: http.NewServeMux()}
	a.apiRoutes()
	a.uiRoutes()
	return a, nil
}

func (a *Admin) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	privateHeaders(w)
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	r = r.WithContext(ctx)
	if strings.HasPrefix(r.URL.Path, "/api/v1/admin/") {
		writable, err := a.store.checkBearer(ctx, r)
		if err != nil {
			w.Header().Set("WWW-Authenticate", "Bearer")
			adminError(w, err, true)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead && !writable {
			adminError(w, deny(403, "read_only_token"), true)
			return
		}
		a.apiMux.ServeHTTP(w, r)
		return
	}
	switch r.URL.Path {
	case "/assets/style.css", "/assets/archivo.woff2", "/assets/favicon.svg":
		a.uiMux.ServeHTTP(w, r)
		return
	case "/login":
		a.login(w, r)
		return
	}
	// A Bearer token carries the token's own access level, so a read-only token
	// sees a read-only dashboard instead of a refusal. Anything else is a plain
	// browser request without a session, which gets the sign-in page.
	if hasBearer(r) {
		writable, err := a.store.checkBearer(ctx, r)
		if err != nil {
			w.Header().Set("WWW-Authenticate", "Bearer")
			adminError(w, err, false)
			return
		}
		a.dashboard(w, r, dashboardSession{}, writable)
		return
	}
	csrf, session, err := a.store.session(ctx, cookieValue(r, sessionCookie))
	if errors.Is(err, sql.ErrNoRows) {
		target := "/"
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			target = loginTarget(r.URL.RequestURI())
		}
		http.Redirect(w, r, "/login?"+url.Values{"next": {target}}.Encode(), http.StatusSeeOther)
		return
	}
	if err != nil {
		adminError(w, err, false)
		return
	}
	if r.Method == http.MethodPost {
		if err := a.checkForm(w, r); err != nil {
			adminError(w, err, false)
			return
		}
		if !validCSRF(r, csrf) {
			adminError(w, deny(http.StatusForbidden, "invalid_csrf"), false)
			return
		}
	}
	if r.URL.Path == "/logout" {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
			return
		}
		if err := a.store.revokeSession(ctx, session); err != nil {
			adminError(w, err, false)
			return
		}
		a.setBrowserCookie(w, r, sessionCookie, "", "/", -1)
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	a.dashboard(w, r, dashboardSession{csrf: csrf, id: session}, true)
}

// dashboardSession is the browser sign-in behind a request: its CSRF secret and
// its row id. A Bearer-authenticated request carries the zero value.
type dashboardSession struct{ csrf, id string }

// dashboard serves the admin UI. A browser sign-in carries a CSRF token and
// may write; a Bearer token carries neither and writes only when it is writable.
func (a *Admin) dashboard(w http.ResponseWriter, r *http.Request, session dashboardSession, writable bool) {
	if !writable && r.Method != http.MethodGet && r.Method != http.MethodHead {
		adminError(w, deny(http.StatusForbidden, "read_only_token"), false)
		return
	}
	ctx := context.WithValue(r.Context(), sessionWriteKey{}, writable)
	if session.csrf != "" {
		ctx = context.WithValue(ctx, sessionCSRFKey{}, session.csrf)
	}
	if session.id != "" {
		ctx = context.WithValue(ctx, sessionIDKey{}, session.id)
	}
	a.uiMux.ServeHTTP(w, r.WithContext(ctx))
}

// hasBearer reports whether the request presents a Bearer credential, which is
// how API tokens reach the dashboard. Other Authorization schemes (Basic, for
// instance) belong to proxies and are treated as no credential at all.
func hasBearer(r *http.Request) bool {
	values := r.Header.Values("Authorization")
	if len(values) != 1 {
		return false
	}
	scheme, _, cut := strings.Cut(values[0], " ")
	return cut && strings.EqualFold(scheme, "bearer")
}

func (a *Admin) checkForm(w http.ResponseWriter, r *http.Request) error {
	if a.origin != "" && !sameOrigin(r, a.origin) {
		return deny(http.StatusForbidden, "invalid_origin")
	}
	r.Body = http.MaxBytesReader(w, r.Body, 32<<10)
	if err := r.ParseForm(); err != nil {
		return errInvalid
	}
	return nil
}

func validCSRF(r *http.Request, expected string) bool {
	tokens := r.PostForm["_csrf"]
	return expected != "" && len(tokens) == 1 && subtle.ConstantTimeCompare([]byte(tokens[0]), []byte(expected)) == 1
}

func adminError(w http.ResponseWriter, err error, json bool) {
	var rejection rejection
	switch {
	case errors.As(err, &rejection):
	case errors.Is(err, errInvalid):
		rejection.status, rejection.code = 400, "invalid_request"
	case errors.Is(err, sql.ErrNoRows):
		rejection.status, rejection.code = 404, "not_found"
	case errors.Is(err, errFull):
		rejection.status, rejection.code = 409, "resource_limit"
	case errors.Is(err, errRange):
		rejection.status, rejection.code = 422, "narrow_date_range"
	default:
		rejection.status, rejection.code = 503, "unavailable"
	}
	if json {
		respond(w, rejection.status, protocol.Failure{Code: rejection.code})
		return
	}
	http.Error(w, strings.ReplaceAll(rejection.code, "_", " "), rejection.status)
}

const maxPageLimit = 200

func parsePage(q url.Values) (Page, error) {
	p := Page{Limit: 50}
	for _, v := range []struct {
		key      string
		target   *int
		min, max int
	}{{"limit", &p.Limit, 1, maxPageLimit}, {"offset", &p.Offset, 0, 100_000}} {
		if value := q.Get(v.key); value != "" {
			n, err := strconv.Atoi(value)
			if err != nil || n < v.min || n > v.max {
				return p, errInvalid
			}
			*v.target = n
		}
	}
	return p, nil
}

func feedbackFilter(q url.Values) (FeedbackFilter, error) {
	f := FeedbackFilter{Type: q.Get("type"), Status: q.Get("status"), Priority: q.Get("priority"), Fingerprint: q.Get("fingerprint")}
	if (f.Type != "" && !protocol.Label.MatchString(f.Type)) || !in(f.Status, "", "new", "read", "archived") ||
		!in(f.Priority, "", "low", "normal", "high") || (f.Fingerprint != "" && !validFingerprint(f.Fingerprint)) {
		return f, errInvalid
	}
	return f, nil
}

func parseID(s string) (int64, error) {
	id, err := strconv.ParseInt(s, 10, 64)
	if err != nil || id < 1 {
		return 0, errInvalid
	}
	return id, nil
}

func sameOrigin(r *http.Request, origin string) bool {
	origins := r.Header.Values("Origin")
	if len(origins) != 0 {
		return len(origins) == 1 && origins[0] == origin
	}
	referers := r.Header.Values("Referer")
	if len(referers) != 1 {
		return false
	}
	referer, err := url.Parse(referers[0])
	return err == nil && referer.User == nil && referer.Scheme+"://"+referer.Host == origin
}

func validOrigin(origin string) bool {
	parsed, err := url.Parse(origin)
	return err == nil && in(parsed.Scheme, "https", "http") && parsed.Hostname() != "" && parsed.User == nil &&
		parsed.Path == "" && !parsed.ForceQuery && parsed.RawQuery == "" && parsed.Fragment == "" &&
		origin == parsed.Scheme+"://"+parsed.Host
}

func (a *Admin) UseOperations(m *Maintenance, n *Notifier, publicURL string) error {
	if publicURL != "" && !validOrigin(publicURL) {
		return errors.New("invalid QUOLLCALL_PUBLIC_URL")
	}
	a.maintenance, a.notifier, a.publicURL = m, n, publicURL
	return nil
}
