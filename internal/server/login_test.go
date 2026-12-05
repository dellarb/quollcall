// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func responseCookie(t *testing.T, w *httptest.ResponseRecorder, name string) *http.Cookie {
	t.Helper()
	for _, cookie := range w.Result().Cookies() {
		if cookie.Name == name {
			return cookie
		}
	}
	t.Fatalf("missing %s cookie, got HTTP %d", name, w.Code)
	return nil
}

func TestOperatorSignIn(t *testing.T) {
	beginParallel(t)
	s, now := fixture(t)
	a := adminFixture(t, s)
	target := "/products/demo/feedback?status=new&limit=20"
	request := formRequest("GET", target, nil)
	request.SetBasicAuth(testUser, testPassword)
	w := call(a, request)
	location := "/login?" + url.Values{"next": {target}}.Encode()
	if w.Code != 303 || w.Header().Get("Location") != location || w.Header().Get("WWW-Authenticate") != "" {
		t.Fatalf("operator entry: %d %v", w.Code, w.Header())
	}
	status(t, a, formRequest("GET", "/assets/style.css", nil), 200, ".login-form")
	status(t, a, formRequest("GET", "/assets/archivo.woff2", nil), 200, "")
	status(t, a, formRequest("GET", "/assets/favicon.svg", nil), 200, "<svg")
	public := Public(func(http.ResponseWriter, *http.Request) {}, s)
	status(t, public, formRequest("GET", "/login", nil), 404, "")

	w = call(a, formRequest("GET", location, nil))
	login := responseCookie(t, w, loginCookie)
	if w.Code != 200 || !login.Secure || !login.HttpOnly || login.SameSite != http.SameSiteLaxMode ||
		!strings.Contains(w.Body.String(), `autocomplete="current-password"`) || !strings.Contains(w.Body.String(), login.Value) ||
		w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("sign-in page: %d %v", w.Code, w.Header())
	}
	form := url.Values{"_csrf": {login.Value}, "username": {testUser}, "password": {"wrong-password"}, "next": {target}}
	signIn := func() *http.Request {
		r := formRequest("POST", "/login", form)
		r.AddCookie(login)
		return r
	}
	cross := signIn()
	cross.Header.Set("Origin", "https://other.example")
	status(t, a, cross, 403, "invalid origin")
	status(t, a, formRequest("POST", "/login", form), 403, "The sign-in form expired.")
	w = call(a, signIn())
	if w.Code != 401 || !strings.Contains(w.Body.String(), "Username or password is incorrect.") ||
		!strings.Contains(w.Body.String(), `value="operator"`) || strings.Contains(w.Body.String(), "wrong-password") ||
		w.Header().Get("WWW-Authenticate") != "" {
		t.Fatalf("failed sign-in: %d %v", w.Code, w.Header())
	}
	a.operator.slots <- struct{}{}
	a.operator.slots <- struct{}{}
	w = call(a, signIn())
	<-a.operator.slots
	<-a.operator.slots
	if w.Code != 429 || w.Header().Get("Retry-After") != "10" || !strings.Contains(w.Body.String(), "Try again in 10 seconds.") {
		t.Fatalf("throttled sign-in: %d %v", w.Code, w.Header())
	}
	form.Set("password", testPassword)
	r := signIn()
	r.TLS = nil // The configured origin carries HTTPS through a private TLS proxy.
	w = call(a, r)
	session := responseCookie(t, w, sessionCookie)
	if w.Code != 303 || w.Header().Get("Location") != target || !session.HttpOnly || !session.Secure ||
		session.Path != "/" || session.MaxAge != 0 || session.SameSite != http.SameSiteLaxMode {
		t.Fatalf("session issued: %d %v", w.Code, w.Header())
	}
	csrf, _, err := s.session(context.Background(), session.Value)
	if err != nil {
		t.Fatal(err)
	}
	if scalar(t, s, `SELECT count(*) FROM admin_sessions WHERE hash=?`, []byte(session.Value)) != 0 {
		t.Fatal("session stored as a plain token")
	}
	browser := operatorBrowser{cookie: session, csrf: csrf}
	status(t, a, browser.request("GET", target, nil), 200, "No feedback here.")
	status(t, a, browser.request("GET", "/logout", nil), 405, "")
	status(t, a, browser.request("POST", "/logout", url.Values{"_csrf": {operatorFixture(t, a).csrf}}), 403, "invalid csrf")
	status(t, a, browser.request("GET", "/api/v1/admin/products", nil), 401, "invalid_token")
	w = call(a, browser.request("POST", "/logout", url.Values{"_csrf": {browser.csrf}}))
	if w.Code != 303 || w.Header().Get("Location") != "/login" || responseCookie(t, w, sessionCookie).MaxAge != -1 {
		t.Fatalf("sign-out: %d %v", w.Code, w.Header())
	}
	w = call(a, browser.request("POST", "/products", url.Values{"_csrf": {browser.csrf}}))
	if w.Code != 303 || w.Header().Get("Location") != "/login?next=%2F" {
		t.Fatalf("expired form submission: %d %v", w.Code, w.Header())
	}
	status(t, a, browser.request("GET", target, nil), 303, "")

	expired := operatorFixture(t, a)
	s.now = func() time.Time { return now.Add(13 * time.Hour) }
	status(t, a, expired.request("GET", target, nil), 303, "")
}

func TestOperatorKeepSignedIn(t *testing.T) {
	beginParallel(t)
	s, now := fixture(t)
	a := adminFixture(t, s)
	w := call(a, formRequest("GET", "/login", nil))
	login := responseCookie(t, w, loginCookie)
	form := url.Values{"_csrf": {login.Value}, "username": {testUser}, "password": {testPassword}, "remember": {"1"}}
	r := formRequest("POST", "/login", form)
	r.AddCookie(login)
	w = call(a, r)
	session := responseCookie(t, w, sessionCookie)
	if w.Code != 303 || session.MaxAge != int(sessionLong.absolute/time.Second) {
		t.Fatalf("remembered session: %d %v", w.Code, w.Header())
	}
	csrf, _, err := s.session(context.Background(), session.Value)
	if err != nil {
		t.Fatal(err)
	}
	browser := operatorBrowser{cookie: session, csrf: csrf}
	// A day of quiet would end a short session; a remembered one keeps going.
	s.now = func() time.Time { return now.Add(24 * time.Hour) }
	status(t, a, browser.request("GET", "/", nil), 200, "Products")
	s.now = func() time.Time { return now.Add(31 * 24 * time.Hour) }
	status(t, a, browser.request("GET", "/", nil), 303, "")
}

func TestOperatorLoginReturnPath(t *testing.T) {
	beginParallel(t)
	for _, target := range []string{
		"https://other.example", "//other.example", "/%2fother.example",
		`/\other.example`, "/%5cother.example", "/products/../login", "/login?next=/system", "/logout", "/api/v1/admin/products",
	} {
		if got := loginTarget(target); got != "/" {
			t.Errorf("loginTarget(%q) = %q, want /", target, got)
		}
	}
	const target = "/products/demo/feedback?status=new&limit=20"
	if got := loginTarget(target); got != target {
		t.Errorf("loginTarget(%q) = %q", target, got)
	}
}
