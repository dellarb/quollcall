// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"errors"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/dellarb/quollcall/protocol"
)

type sessionCSRFKey struct{}

// sessionIDKey carries the row id of the browser session that made the
// request, so the sessions page can mark it.
type sessionIDKey struct{}

// sessionWriteKey carries a dashboard request's access level: true for a
// browser sign-in and for a read/write Bearer token, false for a read-only
// Bearer token. Handlers that would change stored data on a GET (opening a
// feedback message marks it read) must check it and stay render-only when
// it is false.
type sessionWriteKey struct{}

func cookieValue(r *http.Request, name string) string {
	c, err := r.Cookie(name)
	if err != nil || len(c.Value) != 32 {
		return ""
	}
	return c.Value
}

func (a *Admin) setBrowserCookie(w http.ResponseWriter, r *http.Request, name, value, path string, age int) {
	http.SetCookie(w, &http.Cookie{
		Name: name, Value: value, Path: path, MaxAge: age,
		HttpOnly: true, Secure: r.TLS != nil || strings.HasPrefix(a.origin, "https://"), SameSite: http.SameSiteLaxMode,
	})
}

// loginTarget accepts only canonical paths on this listener.
func loginTarget(value string) string {
	if !strings.HasPrefix(value, "/") || strings.HasPrefix(value, "//") || len(value) > 4096 {
		return "/"
	}
	u, err := url.Parse(value)
	if err != nil || u.Host != "" || u.Fragment != "" || strings.ContainsAny(u.Path, "\\\r\n\t\x00") || u.Path != path.Clean(u.Path) {
		return "/"
	}
	if u.Path == "/login" || u.Path == "/logout" || strings.HasPrefix(u.Path, "/api/") {
		return "/"
	}
	return u.RequestURI()
}

func (a *Admin) login(w http.ResponseWriter, r *http.Request) {
	id := cookieValue(r, sessionCookie)
	view := dashboardView{Page: "login", Title: "Sign in", Next: loginTarget(r.URL.Query().Get("next")), OriginUnset: a.origin == ""}
	view.CSRF = cookieValue(r, loginCookie)
	status := http.StatusOK
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		if csrf, _, err := a.store.session(r.Context(), id); err == nil && csrf != "" {
			http.Redirect(w, r, view.Next, http.StatusSeeOther)
			return
		}
	case http.MethodPost:
		if err := a.checkForm(w, r); err != nil {
			adminError(w, err, false)
			return
		}
		view.Next = loginTarget(r.PostForm.Get("next"))
		if !validCSRF(r, view.CSRF) {
			status, view.LoginError = http.StatusForbidden, "The sign-in form expired. Please try again."
			break
		}
		user := r.PostForm.Get("username")
		if len(user) <= 128 {
			view.Username = user
		}
		status = a.operator.check(user, r.PostForm.Get("password"), peerKey(clientIP(r, a.trusted)))
		switch status {
		case http.StatusOK:
			// A fresh token every time keeps a fixed-up session id worthless.
			if _, previous, _ := a.store.session(r.Context(), id); previous != "" {
				if err := a.store.revokeSession(r.Context(), previous); err != nil {
					adminError(w, err, false)
					return
				}
			}
			policy, age := sessionShort, 0
			if r.PostForm.Get("remember") != "" {
				policy, age = sessionLong, int(sessionLong.absolute/time.Second)
			}
			agent, address := sessionClient(r)
			id, err := a.store.createSession(r.Context(), policy, agent, address)
			if err != nil {
				if !errors.Is(err, errFull) {
					adminError(w, err, false)
					return
				}
				status, view.LoginError = http.StatusServiceUnavailable, "Too many active sessions. Sign out on another device or try again later."
				break
			}
			a.setBrowserCookie(w, r, sessionCookie, id, "/", age)
			a.setBrowserCookie(w, r, loginCookie, "", "/login", -1)
			http.Redirect(w, r, view.Next, http.StatusSeeOther)
			return
		case http.StatusTooManyRequests:
			w.Header().Set("Retry-After", strconv.Itoa(loginRetrySeconds))
			view.LoginError = "Too many sign-in attempts. Try again in 10 seconds."
		default:
			view.LoginError = "Username or password is incorrect."
		}
	default:
		w.Header().Set("Allow", "GET, HEAD, POST")
		http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
		return
	}
	if view.CSRF == "" {
		view.CSRF = protocol.RandomID()
		a.setBrowserCookie(w, r, loginCookie, view.CSRF, "/login", 15*60)
	}
	if err := renderDashboard(w, status, view); err != nil {
		adminError(w, err, false)
	}
}
