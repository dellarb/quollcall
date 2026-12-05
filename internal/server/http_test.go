// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/dellarb/quollcall/internal/testsupport"
)

func TestSeparateListeners(t *testing.T) {
	beginParallel(t)
	s, _ := fixture(t)
	public := Public(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(201) }, s)
	private := Private(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	for _, path := range []string{"/", "/api/v1/admin/products", "/assets/style.css", "/%61pi/v1/admin/products", "//api/v1/admin/products"} {
		r := httptest.NewRequest("POST", "http://private.example"+path, nil)
		w := httptest.NewRecorder()
		public.ServeHTTP(w, r)
		if w.Code < 300 {
			t.Fatalf("public listener exposed %s: %d", path, w.Code)
		}
	}
	w := httptest.NewRecorder()
	private.ServeHTTP(w, httptest.NewRequest("GET", "/api/v1/admin/products", nil))
	if w.Code != 204 {
		t.Fatalf("private handler status %d", w.Code)
	}
}

func TestPublicRootRedirect(t *testing.T) {
	beginParallel(t)
	s, _ := fixture(t)
	a := adminFixture(t, s)
	browser := operatorFixture(t, a)
	public := Public(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(201) }, s)
	status(t, public, httptest.NewRequest("GET", "/", nil), 404, "")
	form := url.Values{"_csrf": {browser.csrf}, "url": {"https://example.com/welcome?from=quoll"}}
	redirect := call(a, browser.request("POST", "/system/redirect", form))
	testsupport.True(t, redirect.Code == 303 && redirect.Header().Get("Location") == "/system/redirect", "return to the public redirect tab")
	status(t, a, browser.request("GET", "/system/redirect", nil), 200, "https://example.com/welcome?from=quoll")
	w := call(public, httptest.NewRequest("GET", "/", nil))
	if w.Code != http.StatusTemporaryRedirect || w.Header().Get("Location") != form.Get("url") || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("redirect: %d %v", w.Code, w.Header())
	}
	status(t, public, httptest.NewRequest("GET", "/missing", nil), 404, "")
	status(t, public, httptest.NewRequest("GET", "/healthz", nil), 200, "ok")
	status(t, public, httptest.NewRequest("POST", "/", nil), 405, "")
	form.Set("url", "javascript:alert(1)")
	status(t, a, browser.request("POST", "/system/redirect", form), 400, "")
	form.Set("url", "")
	status(t, a, browser.request("POST", "/system/redirect", form), 303, "")
	status(t, public, httptest.NewRequest("GET", "/", nil), 404, "")
}
