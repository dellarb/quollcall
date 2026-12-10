// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dellarb/quollcall/protocol"
)

const testUser = "operator"
const testPassword = "a-test-password-for-fixtures"
const testOrigin = "https://admin.example"

// testHash is computed once per process: Argon2id at production cost is
// real work, and the tests only need a valid stored hash of testPassword.
var testHash = sync.OnceValues(func() (string, error) { return HashPassword([]byte(testPassword)) })

func adminFixture(t testing.TB, s *Store) *Admin {
	t.Helper()
	hash, err := testHash()
	if err != nil {
		t.Fatal(err)
	}
	a, err := NewAdmin(s, testUser, hash, testOrigin, "")
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func formRequest(method, path string, form url.Values) *http.Request {
	r := httptest.NewRequest(method, testOrigin+path, strings.NewReader(form.Encode()))
	if method == "POST" {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", testOrigin)
	}
	return r
}

type operatorBrowser struct {
	cookie *http.Cookie
	csrf   string
}

func operatorFixture(t testing.TB, a *Admin) operatorBrowser {
	t.Helper()
	token, err := a.store.createSession(context.Background(), sessionShort, "test browser", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	csrf, _, err := a.store.session(context.Background(), token)
	if err != nil {
		t.Fatal(err)
	}
	return operatorBrowser{cookie: &http.Cookie{Name: sessionCookie, Value: token}, csrf: csrf}
}

func (b operatorBrowser) request(method, path string, form url.Values) *http.Request {
	r := formRequest(method, path, form)
	r.AddCookie(b.cookie)
	return r
}

func bearerRequest(method, path, token, body string) *http.Request {
	return bearerAt(method, "/api/v1/admin"+path, token, body)
}

// bearerAt signs a request for any admin path with a Bearer token.
func bearerAt(method, path, token, body string) *http.Request {
	r := httptest.NewRequest(method, "https://admin.example"+path, strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+token)
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	return r
}

func TestDashboardManagementAndXSS(t *testing.T) {
	beginParallel(t)
	s, _ := fixture(t)
	// The dashboard formats age against the wall clock. Stay midway through day four.
	now := time.Now().UTC().Add(-108 * time.Hour)
	s.now = func() time.Time { return now }
	a := adminFixture(t, s)
	browser := operatorFixture(t, a)
	page := call(a, browser.request("GET", "/", nil))
	if page.Code != 200 || !strings.Contains(page.Body.String(), "Create product") || page.Header().Get("Cache-Control") != "no-store" ||
		!strings.Contains(page.Header().Get("Content-Security-Policy"), "frame-ancestors 'none'") {
		t.Fatalf("home: %d %s", page.Code, page.Body)
	}
	csrf := regexp.MustCompile(`name="_csrf" value="([a-f0-9]{32})"`).FindStringSubmatch(page.Body.String())
	if len(csrf) != 2 {
		t.Fatal("missing CSRF token")
	}
	form := url.Values{"name": {"Actual UI product"}, "slug": {"actual-ui"}}
	status(t, a, browser.request("POST", "/products", form), 403, "invalid csrf")
	form.Set("_csrf", csrf[1])
	cross := browser.request("POST", "/products", form)
	cross.Header.Set("Origin", "https://cross-origin.example")
	status(t, a, cross, 403, "invalid origin")
	res := call(a, browser.request("POST", "/products", form))
	if res.Code != 303 || res.Header().Get("Location") != "/products/actual-ui/settings" {
		t.Fatalf("create product: %d %s", res.Code, res.Body)
	}
	form = url.Values{"_csrf": {csrf[1]}, "proof": {"0"}, "name": {"Actual UI product"}, "telemetry": {"true"}}
	status(t, a, browser.request("POST", "/products/actual-ui/settings", form), 303, "")

	h, _ := NewIngest(s, "", testLimits)
	key := newKey(t)
	e := envelope(t, key, "actual-ui", now, telemetryData)
	status(t, h, signed(t, protocol.TelemetryPath, e, key), 201, "accepted")
	f := envelope(t, key, "actual-ui", now, `{"type":"bug","subject":"=2+2","message":"<script>alert(1)</script>","reply_email":"ops@example.test"}`)
	status(t, h, signed(t, protocol.FeedbackPath, f, key), 201, "accepted")
	dist := url.Values{"_csrf": {csrf[1]}, "kind": {"number"}, "format": {"number"}, "chart": {"line"}, "aggregation": {"latest"}, "enabled": {"1"}, "headline": {"1"}}
	status(t, a, browser.request("POST", "/products/actual-ui/metrics/requests", dist), 303, "")
	fp := eFingerprint(t, key)
	for path, content := range map[string]string{
		"": "Headline metrics", "/installations": shorten(fp), "/installations/" + fp: "Reports",
		"/metrics": "requests", "/metrics/requests": "Observations", "/errors": "timeouts",
		"/feedback": "=2&#43;2", "/feedback/1": "&lt;script&gt;alert(1)&lt;/script&gt;",
	} {
		w := call(a, browser.request("GET", "/products/actual-ui"+path, nil))
		if w.Code != 200 || !strings.Contains(w.Body.String(), content) || strings.Contains(w.Body.String(), "<script>") || strings.Contains(w.Body.String(), "ZgotmplZ") {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body.String())
		}
	}
	triage := url.Values{"_csrf": {csrf[1]}, "op": {"save"}, "priority": {"high"}, "tags": {"reviewed"}, "notes": {"operator note"}}
	status(t, a, browser.request("POST", "/products/actual-ui/feedback/1", triage), 303, "")
	status(t, a, browser.request("GET", "/products/actual-ui/feedback/1", nil), 200, "operator note")
	name := url.Values{"_csrf": {csrf[1]}, "op": {"save"}, "name": {"Till <b>3</b>"}}
	status(t, a, browser.request("POST", "/products/actual-ui/installations/"+fp, name), 303, "")
	table := call(a, browser.request("GET", "/products/actual-ui/installations", nil))
	if !strings.Contains(table.Body.String(), "<span class=\"muted\">4d ago</span>") {
		t.Fatalf("relative report age missing from list: %d %s", table.Code, table.Body)
	}
	status(t, a, browser.request("GET", "/products/actual-ui/installations", nil), 200, "Till &lt;b&gt;3&lt;/b&gt;")
	status(t, a, browser.request("GET", "/products/actual-ui/installations/"+fp, nil), 200, "<span class=\"muted\">4d ago</span>")
	csv := call(a, browser.request("GET", "/products/actual-ui/export/feedback", nil))
	if csv.Code != 200 || !strings.Contains(csv.Body.String(), "'=2+2") || !strings.Contains(csv.Header().Get("Content-Type"), "text/csv") {
		t.Fatalf("CSV formula not escaped: %d %s", csv.Code, csv.Body)
	}
	installPath := "/products/actual-ui/installations/" + fp
	installDel := url.Values{"op": {"delete"}}
	status(t, a, browser.request("POST", installPath, installDel), 403, "invalid csrf")
	installPage := call(a, browser.request("GET", installPath, nil))
	if installPage.Code != 200 || !strings.Contains(installPage.Body.String(), `class="danger big">Permanently delete installation`) || strings.Contains(installPage.Body.String(), `name="confirm"`) {
		t.Fatalf("installation deletion form: %d %s", installPage.Code, installPage.Body)
	}
	installDel.Set("_csrf", csrf[1])
	status(t, a, browser.request("POST", installPath, installDel), 303, "")
	status(t, a, browser.request("GET", installPath, nil), 404, "")
	del := url.Values{"_csrf": {csrf[1]}, "confirm": {"wrong"}}
	status(t, a, browser.request("POST", "/products/actual-ui/delete", del), 400, "")
	del.Set("confirm", "Actual UI product")
	status(t, a, browser.request("POST", "/products/actual-ui/delete", del), 303, "")
	status(t, a, browser.request("GET", "/products/actual-ui", nil), 404, "")
}

func TestFeedbackInboxActions(t *testing.T) {
	beginParallel(t)
	s, now := fixture(t)
	a := adminFixture(t, s)
	browser := operatorFixture(t, a)
	h, _ := NewIngest(s, "", testLimits)
	key := newKey(t)
	status(t, h, signed(t, protocol.FeedbackPath, envelope(t, key, "demo", now, feedbackData), key), 201, "accepted")
	path := "/products/demo/feedback/1"
	check := func(want string, unread int) {
		t.Helper()
		item, err := s.feedbackItem(context.Background(), "demo", 1)
		if err != nil || item.Status != want || scalar(t, s, "SELECT count(*) FROM feedback WHERE status='new'") != unread {
			t.Fatalf("status = %q, want %q, unread %d: %v", item.Status, want, unread, err)
		}
	}
	post := func(op string) {
		t.Helper()
		res := call(a, browser.request("POST", path, url.Values{"_csrf": {browser.csrf}, "op": {op}}))
		if res.Code != 303 || res.Header().Get("Location") != "/products/demo/feedback" {
			t.Fatalf("%s: %d %s", op, res.Code, res.Header().Get("Location"))
		}
	}
	check("new", 1)
	page := call(a, browser.request("GET", path, nil))
	// The message page keeps its own actions whatever the row's status.
	if page.Code != 200 || !strings.Contains(page.Body.String(), ">Mark unread</button>") || !strings.Contains(page.Body.String(), ">Archive</button>") || strings.Contains(page.Body.String(), `name="status"`) {
		t.Fatalf("feedback page: %d %s", page.Code, page.Body)
	}
	check("read", 0)
	post("unread")
	check("new", 1)
	status(t, a, browser.request("GET", path, nil), 200, ">Mark unread</button>")
	check("read", 0)
	post("archive")
	check("archived", 0)
	status(t, a, browser.request("GET", path, nil), 200, "Unarchive")
	check("archived", 0)
	post("unarchive")
	check("read", 0)
}

func TestFeedbackInboxSelection(t *testing.T) {
	beginParallel(t)
	s, now := fixture(t)
	a := adminFixture(t, s)
	browser := operatorFixture(t, a)
	h, _ := NewIngest(s, "", testLimits)
	addProduct(t, s, "other", Settings{Proof: ptr(0)})
	for _, product := range []string{"demo", "demo", "demo", "other"} {
		key := newKey(t)
		status(t, h, signed(t, protocol.FeedbackPath, envelope(t, key, product, now, feedbackData), key), 201, "accepted")
	}

	path := "/products/demo/feedback?limit=10&status=new&type=bug"
	status(t, a, browser.request("GET", path, nil), 200, `form="feedback-selection" name="id" value="1" aria-label="Select Feedback #1"`)
	// The bulk bar sits in the toolbar and offers what the selected status
	// allows: marking read for unread feedback, with the archive segment
	// offering only Unarchive.
	bulk := `id="feedback-selection"`
	inbox := call(a, browser.request("GET", path, nil))
	if !strings.Contains(inbox.Body.String(), `feedback?status=new" aria-current="page">new</a>`) ||
		!strings.Contains(inbox.Body.String(), `<a href="/products/demo/feedback?status=read" >read</a>`) ||
		!strings.Contains(inbox.Body.String(), `value="read">Mark read</button>`) {
		t.Fatalf("unread segment bar: %s", inbox.Body)
	}
	// Nothing is archived yet, so the archive segment has no bulk bar yet.
	empty := call(a, browser.request("GET", "/products/demo/feedback?status=archived", nil))
	if strings.Contains(empty.Body.String(), bulk) {
		t.Fatalf("empty archive segment still offers bulk actions: %s", empty.Body)
	}
	form := url.Values{"op": {"archive"}, "id": {"1", "2", "4"}}
	status(t, a, browser.request("POST", path, form), 403, "invalid csrf")
	form.Set("_csrf", browser.csrf)

	check := func(product string, id int64, want string) {
		t.Helper()
		f, err := s.feedbackItem(context.Background(), product, id)
		if err != nil || f.Status != want {
			t.Fatalf("%s feedback %d: got %q, want %q (%v)", product, id, f.Status, want, err)
		}
	}
	post := func() {
		t.Helper()
		res := call(a, browser.request("POST", path, form))
		if res.Code != 303 || res.Header().Get("Location") != path {
			t.Fatalf("inbox redirect: %d %q", res.Code, res.Header().Get("Location"))
		}
	}

	form["id"] = []string{"1", "invalid"}
	status(t, a, browser.request("POST", path, form), 400, "")
	check("demo", 1, "new")
	form["id"] = []string{"1", "2", "4"}
	post()
	check("demo", 1, "archived")
	check("demo", 2, "archived")
	check("demo", 3, "new")
	check("other", 4, "new")

	form.Del("id")
	post()
	check("demo", 3, "new")

	// Marking read only touches unread feedback, so archiving from the mixed
	// list never undoes an archive.
	form.Set("op", "read")
	form.Set("id", "1")
	post()
	check("demo", 1, "archived")
	form.Set("op", "unarchive")
	post()
	check("demo", 1, "read")
	form.Set("op", "unread")
	post()
	check("demo", 1, "new")

	// A bulk action can only be scoped to the state it starts from.
	form.Set("op", "archive")
	form.Set("next", "archived")
	status(t, a, browser.request("POST", path, form), 400, "")
	form.Del("next")
	form.Set("op", "unread")
	post()
	check("demo", 1, "new")
	check("demo", 2, "archived")

	// The archive segment offers Unarchive and nothing that would re-archive.
	archived := call(a, browser.request("GET", "/products/demo/feedback?status=archived", nil))
	if !strings.Contains(archived.Body.String(), bulk) || !strings.Contains(archived.Body.String(), `value="unarchive">Unarchive</button>`) ||
		strings.Contains(archived.Body.String(), `value="archive">Archive</button>`) || strings.Contains(archived.Body.String(), `value="read">Mark read</button>`) ||
		strings.Contains(archived.Body.String(), `value="unread"`) {
		t.Fatalf("archived segment bar: %s", archived.Body)
	}
	// Row actions keep the inbox on the same filter.
	read := call(a, browser.request("GET", "/products/demo/feedback?status=new", nil))
	if !strings.Contains(read.Body.String(), `name="back" value="/products/demo/feedback?status=new"`) {
		t.Fatalf("row action lost the inbox filter: %s", read.Body)
	}
}

func TestAdminOriginFallback(t *testing.T) {
	beginParallel(t)
	s, _ := fixture(t)
	a := adminFixture(t, s)
	browser := operatorFixture(t, a)
	form := url.Values{"_csrf": {browser.csrf}, "name": {"Fallback"}, "slug": {"fallback"}}
	for _, tc := range []struct {
		name, origin, referer string
		want                  int
	}{
		{"same origin referer", "", testOrigin + "/", 303},
		{"cross origin referer", "", "https://evil.example/", 403},
		{"missing headers", "", "", 403},
		{"wrong origin with valid referer", "https://evil.example", testOrigin + "/", 403},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := browser.request("POST", "/products", form)
			r.Header.Del("Origin")
			if tc.origin != "" {
				r.Header.Set("Origin", tc.origin)
			}
			if tc.referer != "" {
				r.Header.Set("Referer", tc.referer)
			}
			status(t, a, r, tc.want, "")
		})
	}
}

func TestAdminWithoutOrigin(t *testing.T) {
	beginParallel(t)
	s, _ := fixture(t)
	a := adminFixture(t, s)
	a.origin = ""
	browser := operatorFixture(t, a)
	status(t, a, browser.request("GET", "/", nil), 200, "QUOLLCALL_ADMIN_ORIGIN is not set")
	status(t, a, formRequest("GET", "/login", nil), 200, "QUOLLCALL_ADMIN_ORIGIN is not set")
	form := url.Values{"name": {"Proxy"}, "slug": {"proxy"}}
	r := browser.request("POST", "/products", form)
	r.Header.Set("Origin", "https://proxy.example")
	status(t, a, r, 403, "invalid csrf")
	form.Set("_csrf", browser.csrf)
	r = browser.request("POST", "/products", form)
	r.Header.Set("Origin", "https://proxy.example")
	status(t, a, r, 303, "")
	login := call(a, formRequest("GET", "/login", nil))
	cookie := responseCookie(t, login, loginCookie)
	r = formRequest("POST", "/login", url.Values{"_csrf": {cookie.Value}, "username": {testUser}, "password": {testPassword}})
	r.Header.Set("Origin", "https://proxy.example")
	r.AddCookie(cookie)
	status(t, a, r, 303, "")
	a.origin = testOrigin
	if strings.Contains(call(a, browser.request("GET", "/", nil)).Body.String(), "QUOLLCALL_ADMIN_ORIGIN is not set") {
		t.Fatal("warning shown with configured origin")
	}
}

func shorten(fp string) string { return fp[:12] }

func TestAdminTokensAndScopes(t *testing.T) {
	beginParallel(t)
	s, now := fixture(t)
	a := adminFixture(t, s)
	browser := operatorFixture(t, a)
	secretPattern := regexp.MustCompile(`qc_[a-zA-Z0-9_-]{43}`)
	create := func(name, write string) string {
		res := call(a, browser.request("POST", "/tokens", url.Values{"_csrf": {browser.csrf}, "name": {name}, "write": {write}}))
		secret := secretPattern.FindString(res.Body.String())
		if res.Code != 200 || len(secret) != 46 {
			t.Fatalf("token not issued: %d %s", res.Code, res.Body)
		}
		return secret
	}
	reader := create("reader", "0")
	writer := create("writer", "1")
	ctx := context.Background()
	tokens, err := s.tokens(ctx)
	if err != nil || len(tokens) != 2 {
		t.Fatalf("tokens: %+v %v", tokens, err)
	}
	var writerID string
	for _, token := range tokens {
		if token.Write {
			writerID = token.ID
		}
	}
	status(t, a, bearerRequest("GET", "/products", reader, ""), 200, "demo")
	status(t, a, bearerRequest("POST", "/products", reader, `{"slug":"api","name":"API"}`), 403, "read_only_token")
	status(t, a, bearerRequest("POST", "/products", writer, `{"slug":"api","name":"API","settings":{"proof":0}}`), 201, "api")
	status(t, a, bearerRequest("PUT", "/products/api", writer, `{"name":"Updated","settings":{"telemetry":false}}`), 204, "")
	status(t, a, bearerRequest("GET", "/products/api", reader, ""), 200, "Updated")
	status(t, a, bearerRequest("GET", "/products/api/overview", reader, ""), 200, "reporting_7d")
	status(t, a, bearerRequest("POST", "/tokens", writer, `{"name":"forbidden"}`), 404, "")
	status(t, a, browser.request("GET", "/tokens", nil), 200, "writer")
	status(t, a, browser.request("GET", "/system", nil), 200, "Back up now")
	if secretPattern.MatchString(call(a, browser.request("GET", "/tokens", nil)).Body.String()) {
		t.Fatal("dashboard exposed token again")
	}
	status(t, a, browser.request("POST", "/tokens/"+writerID+"/revoke", url.Values{"_csrf": {browser.csrf}}), 303, "")
	status(t, a, bearerRequest("GET", "/products", writer, ""), 401, "invalid_token")
	expires := now.Add(time.Hour).UnixMilli()
	expiring, err := s.createToken(ctx, "expiring", false, &expires)
	if err != nil {
		t.Fatal(err)
	}
	s.now = func() time.Time { return now.Add(time.Hour) }
	status(t, a, bearerRequest("GET", "/products", expiring, ""), 401, "invalid_token")
}

// A read-only token can browse the dashboard with the same access it has on the
// API: data visible, write forms gone, and refusals named as a read-only token
// rather than reported as a server fault.
func TestReadOnlyTokenDashboard(t *testing.T) {
	beginParallel(t)
	s, _ := fixture(t)
	a := adminFixture(t, s)
	browser := operatorFixture(t, a)
	res := call(a, browser.request("POST", "/tokens", url.Values{"_csrf": {browser.csrf}, "name": {"reader"}, "write": {"0"}}))
	reader := regexp.MustCompile(`qc_[a-zA-Z0-9_-]{43}`).FindString(res.Body.String())
	if res.Code != 200 || reader == "" {
		t.Fatalf("token not issued: %d %s", res.Code, res.Body)
	}
	pages := map[string]string{
		"/":                       "Reporting, 7 days",
		"/tokens":                 "reader",
		"/system":                 "Last cleanup failure",
		"/system/defaults":        "Reports per installation",
		"/system/connectors":      "Connectors",
		"/system/redirect":        "Public root redirect",
		"/products/demo/settings": "Reports per installation",
		"/products/demo/overview": "Reporting installations",
		"/products/demo/feedback": "Export CSV",
	}
	for path, content := range pages {
		w := call(a, bearerAt("GET", path, reader, ""))
		body := w.Body.String()
		if w.Code != 200 || !strings.Contains(body, content) {
			t.Fatalf("%s: %d %s", path, w.Code, body)
		}
		if !strings.Contains(body, "read-only API token") {
			t.Fatalf("%s: no read-only notice", path)
		}
		// Only the shell's sign-out form remains; every write to stored data is gone.
		if strings.Contains(strings.ReplaceAll(body, `<form method="post" action="/logout">`, ""), `<form method="post"`) {
			t.Fatalf("%s: read-only dashboard still offers a write form", path)
		}
		if strings.Contains(body, "ZgotmplZ") {
			t.Fatalf("%s: template error", path)
		}
	}
	refusal := call(a, bearerAt("POST", "/products/demo/settings", reader, ""))
	if refusal.Code != 403 || refusal.Body.String() != "read only token\n" {
		t.Fatalf("read-only refusal: %d %q", refusal.Code, refusal.Body.String())
	}
	// The operator's own session is unaffected by the read-only path.
	if w := call(a, browser.request("GET", "/system/defaults", nil)); w.Code != 200 || !strings.Contains(w.Body.String(), `<form method="post" action="/settings"`) {
		t.Fatalf("operator defaults: %d %s", w.Code, w.Body)
	}
}

// Opening a feedback message marks it read for callers who may write, but a
// read-only token only ever renders it: its GET must not change the status.
func TestReadOnlyTokenFeedbackRenderOnly(t *testing.T) {
	beginParallel(t)
	s, now := fixture(t)
	a := adminFixture(t, s)
	h, _ := NewIngest(s, "", testLimits)
	key := newKey(t)
	status(t, h, signed(t, protocol.FeedbackPath, envelope(t, key, "demo", now, feedbackData), key), 201, "accepted")
	ctx := context.Background()
	reader, err := s.createToken(ctx, "reader", false, nil)
	if err != nil {
		t.Fatal(err)
	}
	writer, err := s.createToken(ctx, "writer", true, nil)
	if err != nil {
		t.Fatal(err)
	}
	check := func(want string, unread int) {
		t.Helper()
		item, err := s.feedbackItem(ctx, "demo", 1)
		if err != nil || item.Status != want || scalar(t, s, "SELECT count(*) FROM feedback WHERE status='new'") != unread {
			t.Fatalf("status = %q, want %q, unread %d: %v", item.Status, want, unread, err)
		}
	}
	path := "/products/demo/feedback/1"
	check("new", 1)
	status(t, a, bearerAt("GET", path, reader, ""), 200, "read-only API token")
	check("new", 1)
	refusal := call(a, bearerAt("POST", path, reader, "op=archive"))
	if refusal.Code != 403 || refusal.Body.String() != "read only token\n" {
		t.Fatalf("read-only feedback POST: %d %q", refusal.Code, refusal.Body.String())
	}
	check("new", 1)
	status(t, a, bearerAt("GET", path, writer, ""), 200, "")
	check("read", 0)
}
