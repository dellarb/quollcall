// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"context"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestSessionsSurviveRestart is the point of storing sign-ins in the database:
// a collector restart no longer signs the operator out.
func TestSessionsSurviveRestart(t *testing.T) {
	beginParallel(t)
	path := filepath.Join(t.TempDir(), "telemetry.db")
	s, err := Open(path, 0)
	if err != nil {
		t.Fatal(err)
	}
	a := adminFixture(t, s)
	browser := operatorFixture(t, a)
	status(t, a, browser.request("GET", "/", nil), 200, "Products")
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	s, err = Open(path, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	a = adminFixture(t, s)
	status(t, a, browser.request("GET", "/", nil), 200, "Products")
	status(t, a, browser.request("GET", "/sessions", nil), 200, "This device")
}

func TestSessionIdleAndAbsoluteExpiry(t *testing.T) {
	beginParallel(t)
	s, now := fixture(t)
	a := adminFixture(t, s)
	browser := operatorFixture(t, a)

	// Activity slides the idle window: 11 hours of quiet, then a page load,
	// keeps a short session alive past its original 12 hours.
	s.now = func() time.Time { return now.Add(11 * time.Hour) }
	status(t, a, browser.request("GET", "/", nil), 200, "Products")
	s.now = func() time.Time { return now.Add(22 * time.Hour) }
	status(t, a, browser.request("GET", "/", nil), 200, "Products")
	// ... but it cannot outlive the absolute cap.
	s.now = func() time.Time { return now.Add(25 * time.Hour) }
	status(t, a, browser.request("GET", "/", nil), 303, "")
}

func TestSessionLimit(t *testing.T) {
	beginParallel(t)
	s, _ := fixture(t)
	for i := 0; i < maxSessions; i++ {
		if _, err := s.createSession(context.Background(), sessionShort, "", ""); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.createSession(context.Background(), sessionShort, "", ""); err == nil {
		t.Fatal("sign-in past the session cap accepted")
	}
	if n := scalar(t, s, `SELECT count(*) FROM admin_sessions`); n != maxSessions {
		t.Fatalf("session count: %d", n)
	}
}

func TestSessionsPageAndRevocation(t *testing.T) {
	beginParallel(t)
	s, _ := fixture(t)
	a := adminFixture(t, s)
	current := operatorFixture(t, a)
	other := operatorFixture(t, a)

	page := call(a, current.request("GET", "/sessions", nil))
	if page.Code != 200 || !strings.Contains(page.Body.String(), "This device") ||
		!strings.Contains(page.Body.String(), "Sign out every other device") ||
		strings.Contains(page.Body.String(), other.csrf) {
		t.Fatalf("sessions page: %d %s", page.Code, page.Body)
	}
	if n := strings.Count(page.Body.String(), "test browser"); n != 2 {
		t.Fatalf("session rows: %d", n)
	}

	// A revoke form needs the session CSRF token like every other form.
	revoke := "/sessions/" + sessionID(t, s, other.cookie.Value) + "/revoke"
	status(t, a, current.request("POST", revoke, url.Values{}), 403, "invalid csrf")
	status(t, a, current.request("POST", "/sessions/not-an-id/revoke", url.Values{"_csrf": {current.csrf}}), 400, "invalid request")
	w := call(a, current.request("POST", revoke, url.Values{"_csrf": {current.csrf}}))
	if w.Code != 303 || w.Header().Get("Location") != "/sessions" {
		t.Fatalf("revoke another device: %d %v", w.Code, w.Header())
	}
	status(t, a, other.request("GET", "/", nil), 303, "/login")
	status(t, a, current.request("GET", "/", nil), 200, "Products")

	// "Sign out every other device" keeps the browser asking.
	operatorFixture(t, a)
	w = call(a, current.request("POST", "/sessions/revoke-others", url.Values{"_csrf": {current.csrf}}))
	if w.Code != 303 || w.Header().Get("Location") != "/sessions" {
		t.Fatalf("revoke others: %d %v", w.Code, w.Header())
	}
	status(t, a, current.request("GET", "/", nil), 200, "Products")
	if n := scalar(t, s, `SELECT count(*) FROM admin_sessions`); n != 1 {
		t.Fatalf("sessions after revoking others: %d", n)
	}

	// Signing out deletes the row and clears the cookie.
	w = call(a, current.request("POST", "/logout", url.Values{"_csrf": {current.csrf}}))
	if w.Code != 303 || responseCookie(t, w, sessionCookie).MaxAge != -1 {
		t.Fatalf("sign out: %d %v", w.Code, w.Header())
	}
	status(t, a, current.request("GET", "/", nil), 303, "/login")
	if n := scalar(t, s, `SELECT count(*) FROM admin_sessions`); n != 0 {
		t.Fatalf("sessions after sign-out: %d", n)
	}
}

// TestSessionsPruned checks that maintenance drops finished sessions so the
// table does not grow with every sign-in.
func TestSessionsPruned(t *testing.T) {
	beginParallel(t)
	s, now := fixture(t)
	operatorFixture(t, adminFixture(t, s))
	s.now = func() time.Time { return now.Add(sessionLong.absolute + time.Hour) }
	if err := s.retain(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := scalar(t, s, `SELECT count(*) FROM admin_sessions`); n != 0 {
		t.Fatalf("expired sessions retained: %d", n)
	}
}

// TestSessionsReadOnlyToken checks that a read-only API token can read the page
// but gets no controls, like the rest of the dashboard.
func TestSessionsReadOnlyToken(t *testing.T) {
	beginParallel(t)
	s, _ := fixture(t)
	a := adminFixture(t, s)
	operatorFixture(t, a)
	token, err := s.createToken(context.Background(), "read only", false, nil)
	if err != nil {
		t.Fatal(err)
	}
	page := call(a, bearerAt("GET", "/sessions", token, ""))
	if page.Code != 200 || !strings.Contains(page.Body.String(), "read-only API token") ||
		strings.Contains(page.Body.String(), "revoke-others") {
		t.Fatalf("read-only sessions page: %d %s", page.Code, page.Body)
	}
	status(t, a, bearerAt("POST", "/sessions/revoke-others", token, ""), 403, "read only token")
}

// sessionID resolves a session row id from its cookie token.
func sessionID(t *testing.T, s *Store, token string) string {
	t.Helper()
	var id string
	if err := s.db.QueryRow(`SELECT id FROM admin_sessions WHERE hash=?`, sessionHash(token)).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}
