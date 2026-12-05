// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dellarb/quollcall/internal/testsupport"
	"github.com/dellarb/quollcall/protocol"
)

func TestNotificationAdaptersAndDuplicate(t *testing.T) {
	beginParallel(t)
	s, now := fixture(t)
	ctx := context.Background()
	var mu sync.Mutex
	type request struct{ Path, Body, Auth, Key, Click, Custom string }
	var received []request
	var webhookCount int
	sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		mu.Lock()
		received = append(received, request{r.URL.Path, string(raw), r.Header.Get("Authorization"), r.Header.Get("Idempotency-Key"), r.Header.Get("Click"), r.Header.Get("X-Notify")})
		if r.URL.Path == "/hook" {
			webhookCount++
		}
		hits := webhookCount
		mu.Unlock()
		if scalar(t, s, "SELECT count(*) FROM feedback") != 1 {
			t.Error("notification started before feedback committed")
		}
		switch r.URL.Path {
		case "/hook":
			if hits == 1 {
				w.WriteHeader(503)
				return
			}
			w.WriteHeader(204)
		case "/alerts":
			w.WriteHeader(200)
		case "/v1/send":
			w.Write([]byte(`{"queued":true,"message":{"id":"msg_test","status":"pending"}}`))
		case "/bot123:telegram-canary/sendMessage":
			w.Write([]byte(`{"ok":true,"result":{"message_id":1}}`))
		default:
			w.WriteHeader(404)
		}
	}))
	defer sink.Close()
	cases := []Destination{
		{Kind: "webhook", Name: "a", URL: sink.URL + "/hook", Header: "X-Notify", Secret: "custom-canary", Events: []string{"feedback"}},
		{Kind: "ntfy", Name: "b", URL: sink.URL, Topic: "alerts", Secret: "ntfy-canary", Events: []string{"feedback"}},
		{Kind: "mammoth", Name: "c", URL: sink.URL, InboxID: "in_fixture", Sender: "ops@example.test", Recipient: "review@example.test",
			Secret: "mammoth-canary", Events: []string{"feedback"}, IncludeMessage: true},
		{Kind: "telegram", Name: "d", ChatID: "-100123456", Secret: "123:telegram-canary", Events: []string{"feedback"}},
	}
	for _, d := range cases {
		d.Product = "demo"
		if err := s.saveDestination(ctx, d); err != nil {
			t.Fatal(err)
		}
	}
	n, err := NewNotifier(s, testOrigin)
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	transport := n.http.Transport
	n.http.Transport = telegramTestTransport{transport, sink.URL}
	h, _ := NewIngest(s, "", testLimits)
	h.UseNotifier(n)
	key := newKey(t)
	f := envelope(t, key, "demo", now, `{"type":"bug","subject":"Important issue","message":"message-canary","reply_email":"secret@example.test","metadata":{"environment":"private-canary"}}`)
	status(t, h, signed(t, protocol.FeedbackPath, f, key), 201, "accepted")
	status(t, h, signed(t, protocol.FeedbackPath, f, key), 201, "accepted")
	eventually(t, func() bool {
		return scalar(t, s, "SELECT count(*) FROM notification_deliveries WHERE state='accepted'") == 4
	})
	n.Close()
	mu.Lock()
	defer mu.Unlock()
	if len(received) != 5 || received[0].Key != received[1].Key || received[0].Body != received[1].Body {
		t.Fatalf("delivery counts or idempotency wrong: %+v", received)
	}
	if received[0].Custom != "custom-canary" || !strings.Contains(received[0].Body, `"dashboard_url":"https://admin.example/products/demo/feedback/1"`) {
		t.Fatalf("webhook contract %+v", received[0])
	}
	if received[2].Path != "/alerts" || received[2].Auth != "Bearer ntfy-canary" || !strings.HasSuffix(received[2].Click, "/feedback/1") {
		t.Fatalf("ntfy contract %+v", received[2])
	}
	if received[3].Path != "/v1/send" || received[3].Auth != "Bearer mammoth-canary" || !strings.Contains(received[3].Body, `"inbox_id":"in_fixture"`) ||
		!strings.Contains(received[3].Body, `"to":["review@example.test"]`) || !strings.Contains(received[3].Body, "message-canary") {
		t.Fatalf("Mammoth contract %+v", received[3])
	}
	if got := received[4]; got.Path != "/bot123:telegram-canary/sendMessage" || got.Auth != "" || got.Key != "" ||
		!strings.Contains(got.Body, `"chat_id":-100123456`) || !strings.Contains(got.Body, "/feedback/1") {
		t.Fatalf("Telegram contract %+v", got)
	}
	for i, r := range received {
		if (i != 3 && strings.Contains(r.Body, "message-canary")) || strings.Contains(r.Body, "secret@example.test") || strings.Contains(r.Body, "private-canary") {
			t.Fatalf("unexpected feedback context at adapter %d", i)
		}
	}
}

type telegramTestTransport struct {
	http.RoundTripper
	sink string
}

func (tr telegramTestTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Scheme == "https" && r.URL.Host == "api.telegram.org" {
		n := r.Clone(r.Context())
		u, err := url.Parse(tr.sink + r.URL.Path)
		if err != nil {
			return nil, err
		}
		n.URL, n.Host = u, u.Host
		return tr.RoundTripper.RoundTrip(n)
	}
	return tr.RoundTripper.RoundTrip(r)
}

func TestNotificationSettingsAndInterruption(t *testing.T) {
	beginParallel(t)
	s, _ := fixture(t)
	a := adminFixture(t, s)
	browser := operatorFixture(t, a)
	cfg := url.Values{"_csrf": {browser.csrf}, "name": {"Fixture"}, "kind": {"webhook"},
		"url": {"https://notify.example/secret-suffix"}, "secret": {"secret-token"}, "event": {"feedback"}}
	status(t, a, browser.request("POST", "/products/demo/destinations", cfg), 303, "")
	w := call(a, browser.request("GET", "/products/demo/settings/alerts", nil))
	if w.Code != 200 || !strings.Contains(w.Body.String(), "Fixture") ||
		strings.Contains(w.Body.String(), "secret-token") || strings.Contains(w.Body.String(), "secret-suffix") {
		t.Fatalf("notification dashboard leaked config or unavailable: %d", w.Code)
	}
	if _, err := s.db.Exec(`INSERT INTO notification_deliveries(id,product,destination_name,event,created,state)
		VALUES('fixture','demo','Fixture','feedback',0,'sending')`); err != nil {
		t.Fatal(err)
	}
	n, err := NewNotifier(s, testOrigin)
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	if scalar(t, s, "SELECT count(*) FROM notification_deliveries WHERE state='interrupted'") != 1 {
		t.Fatal("interrupted delivery reported incorrectly")
	}
}

func TestProductSettingsSections(t *testing.T) {
	beginParallel(t)
	s, _ := fixture(t)
	a := adminFixture(t, s)
	browser := operatorFixture(t, a)
	sections := []struct{ path, content string }{
		{"/products/demo/settings", "Save settings"},
		{"/products/demo/settings/alerts", "Recent alerts"},
		{"/products/demo/settings/delete", "Permanently delete"},
	}
	for _, section := range sections {
		page := call(a, browser.request("GET", section.path, nil))
		body := page.Body.String()
		testsupport.Equal(t, page.Code, http.StatusOK, section.path)
		testsupport.True(t, strings.Contains(body, `href="`+section.path+`" aria-current="page"`) && strings.Contains(body, section.content), "%s marks and displays the selected section", section.path)
		for _, other := range sections {
			if other != section {
				testsupport.True(t, !strings.Contains(body, other.content), "%s omits %s controls", section.path, other.path)
			}
		}
	}
	status(t, a, browser.request("GET", "/products/demo/settings/unknown", nil), http.StatusNotFound, "")
}

func TestSystemSections(t *testing.T) {
	beginParallel(t)
	s, _ := fixture(t)
	a := adminFixture(t, s)
	browser := operatorFixture(t, a)
	sections := []struct{ path, content string }{
		{"/system", "Back up now"},
		{"/system/connectors", "No connectors yet."},
		{"/system/defaults", "Save defaults"},
		{"/system/redirect", "Save redirect"},
	}
	for _, section := range sections {
		page := call(a, browser.request("GET", section.path, nil))
		body := page.Body.String()
		testsupport.Equal(t, page.Code, http.StatusOK, section.path)
		testsupport.True(t, strings.Contains(body, `href="`+section.path+`" aria-current="page"`) &&
			strings.Contains(body, section.content), "%s marks and displays the selected section", section.path)
		for _, other := range sections {
			if other != section {
				testsupport.True(t, !strings.Contains(body, other.content), "%s omits %s controls", section.path, other.path)
			}
		}
	}
}

func TestSharedAlertConnectors(t *testing.T) {
	beginParallel(t)
	s, now := fixture(t)
	addProduct(t, s, "pinned", Settings{Proof: ptr(0)})
	addProduct(t, s, "legacy", Settings{Proof: ptr(0)})
	a := adminFixture(t, s)
	browser := operatorFixture(t, a)
	post := func(path string, fields url.Values, want int) {
		fields.Set("_csrf", browser.csrf)
		status(t, a, browser.request("POST", path, fields), want, "")
	}
	type delivery struct{ Path, Auth, Body string }
	deliveries := make(chan delivery, 8)
	sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		deliveries <- delivery{r.URL.Path, r.Header.Get("Authorization"), string(body)}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer sink.Close()
	connector := func(name, path, secret string) url.Values {
		return url.Values{"name": {name}, "kind": {"webhook"}, "url": {path}, "secret": {secret}}
	}
	post("/system/connectors", connector("Primary", sink.URL+"/primary-path", "first-token"), 303)
	post("/system/connectors", connector("Secondary", sink.URL+"/secondary-path", "second-token"), 303)
	ctx := context.Background()
	catalog, err := s.alertConnectors(ctx)
	if err != nil || len(catalog) != 2 {
		t.Fatalf("connector catalog: count=%d err=%v", len(catalog), err)
	}
	primary, secondary := catalog[0].ID, catalog[1].ID
	selection := func(id string) url.Values { return url.Values{"connector": {id}} }
	rules := func(installation, feedback string) url.Values {
		return url.Values{"connector_installation": {installation}, "connector_feedback": {feedback},
			"connector_version": {""}, "connector_metric": {""}}
	}
	post("/system/connectors/default", selection(primary), 303)
	demo := rules(primary, "default")
	demo.Set("message", "1")
	post("/products/demo/connector", demo, 303)
	post("/products/pinned/connector", rules("", primary), 303)
	post("/system/connectors/default", selection(""), 409)
	post("/system/connectors/"+primary, url.Values{"op": {"delete"}}, 409)
	post("/system/connectors/default", selection(protocol.RandomID()), 400)
	post("/products/demo/connector", rules(primary, protocol.RandomID()), 400)
	for path, expected := range map[string]string{
		"/system/connectors":             ">demo, pinned</td>",
		"/products/demo/settings/alerts": "Use system default (Primary)",
	} {
		w := call(a, browser.request("GET", path, nil))
		body := w.Body.String()
		if w.Code != 200 || !strings.Contains(body, expected) || strings.Contains(body, "first-token") || strings.Contains(body, "primary-path") {
			t.Fatalf("unexpected connector settings at %s: status=%d", path, w.Code)
		}
	}
	post("/system/connectors/"+primary, connector("Primary", "", "rotated-token"), 303)
	post("/system/connectors/default", selection(secondary), 303)
	post("/system/connectors/"+primary, url.Values{"op": {"delete"}}, 409)
	local := connector("Local", sink.URL+"/local-path", "")
	local.Set("event", "feedback")
	post("/products/demo/destinations", local, 303)
	if dests, err := s.notificationDestinations(ctx, "legacy", "feedback"); err != nil || len(dests) != 0 {
		t.Fatalf("legacy product inherited a connector: count=%d err=%v", len(dests), err)
	}

	n, err := NewNotifier(s, testOrigin)
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	h, _ := NewIngest(s, "", testLimits)
	h.UseNotifier(n)
	key := newKey(t)
	report := envelope(t, key, "demo", now, telemetryData)
	status(t, h, signed(t, protocol.TelemetryPath, report, key), 201, "accepted")
	for _, product := range []string{"demo", "pinned"} {
		key := newKey(t)
		f := envelope(t, key, product, now, `{"type":"bug","subject":"Alert test","message":"private-message","reply_email":"private@example.test","metadata":{"environment":"private-env"}}`)
		status(t, h, signed(t, protocol.FeedbackPath, f, key), 201, "accepted")
	}
	eventually(t, func() bool {
		return scalar(t, s, "SELECT count(*) FROM notification_deliveries WHERE state='accepted'") == 4
	})
	n.Close()
	close(deliveries)
	want := map[[2]string]struct{ auth, product string }{
		{"/primary-path", "installation"}: {"Bearer rotated-token", "demo"},
		{"/primary-path", "feedback"}:     {"Bearer rotated-token", "pinned"},
		{"/secondary-path", "feedback"}:   {"Bearer second-token", "demo"},
		{"/local-path", "feedback"}:       {"", "demo"},
	}
	for got := range deliveries {
		var body message
		if err := json.Unmarshal([]byte(got.Body), &body); err != nil {
			t.Fatal(err)
		}
		key := [2]string{got.Path, body.Event}
		expected, ok := want[key]
		if !ok || got.Auth != expected.auth || !strings.Contains(got.Body, `"product":"`+expected.product+`"`) ||
			strings.Contains(got.Body, "private-message") != (got.Path == "/secondary-path") ||
			strings.Contains(got.Body, "private@example.test") || strings.Contains(got.Body, "private-env") {
			t.Errorf("unexpected request to %s", got.Path)
		}
		delete(want, key)
	}
	if len(want) != 0 {
		t.Error("some destinations did not receive an alert")
	}
	post("/products/demo/connector", rules("", ""), 303)
	post("/system/connectors/default", selection(""), 303)
	if err := s.deleteProduct(ctx, "pinned"); err != nil {
		t.Fatal(err)
	}
	post("/system/connectors/"+primary, url.Values{"op": {"delete"}}, 303)
	post("/system/connectors/"+secondary, url.Values{"op": {"delete"}}, 303)
}

func TestTelegramConnectorSettings(t *testing.T) {
	beginParallel(t)
	s, _ := fixture(t)
	a := adminFixture(t, s)
	browser := operatorFixture(t, a)
	form := url.Values{"_csrf": {browser.csrf}, "name": {"Telegram"}, "kind": {"webhook"},
		"url": {"https://notify.example/private-endpoint"}, "secret": {"123:old-secret"}}
	const settings = "/system/connectors"
	status(t, a, browser.request("POST", settings, form), 303, "")
	ctx := context.Background()
	connectors, err := s.alertConnectors(ctx)
	if err != nil || len(connectors) != 1 {
		t.Fatalf("connector catalog: count=%d err=%v", len(connectors), err)
	}
	edit := settings + "/" + connectors[0].ID
	form.Set("kind", "telegram")
	form.Set("chat_id", "@ops_alerts")
	status(t, a, browser.request("POST", edit, form), 400, "")
	form.Set("bot_token", "123:new-secret")
	status(t, a, browser.request("POST", edit, form), 303, "")
	form.Del("bot_token")
	status(t, a, browser.request("POST", edit, form), 303, "")
	connector, err := s.alertConnector(ctx, connectors[0].ID)
	testsupport.True(t, err == nil && connector.Kind == "telegram" && connector.URL == "" && connector.Secret == "123:new-secret", "keep only the Telegram credential")
	page := call(a, browser.request("GET", settings, nil))
	body := page.Body.String()
	testsupport.True(t, page.Code == 200 && strings.Contains(body, `value="telegram" selected`) &&
		strings.Contains(body, "@ops_alerts") && !strings.Contains(body, "123:new-secret") && !strings.Contains(body, "private-endpoint"), "render Telegram edit without credentials")
}

func TestRetentionBackupAndRestore(t *testing.T) {
	beginParallel(t)
	s, now := fixture(t)
	ctx := context.Background()
	addProduct(t, s, "short", Settings{Proof: ptr(0), TelemetryDays: ptr(1), IdentityDays: ptr(2), FeedbackDays: ptr(30)})
	h, _ := NewIngest(s, "", testLimits)
	key := newKey(t)
	e := envelope(t, key, "short", now, strings.ReplaceAll(telemetryData, `"metrics":`, `"unknown":"backup-raw-canary","metrics":`))
	r := signed(t, protocol.TelemetryPath, e, key)
	r.Header.Set("User-Agent", "backup-agent-canary")
	r.Header.Set("X-Forwarded-For", "203.0.113.99")
	status(t, h, r, 201, "accepted")
	f := envelope(t, key, "short", now, feedbackData)
	status(t, h, signed(t, protocol.FeedbackPath, f, key), 201, "accepted")
	blocked := newKey(t)
	status(t, h, signed(t, protocol.FeedbackPath, envelope(t, blocked, "short", now, feedbackData), blocked), 201, "accepted")
	if err := s.editInstallation(ctx, "short", eFingerprint(t, blocked), InstallationEdit{Blocked: ptr(true)}); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	m := &Maintenance{store: s, dir: dir}
	path, err := m.snapshot(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	check, err := os.Stat(path)
	if err != nil || check.Mode().Perm() != 0600 {
		t.Fatal("snapshot permissions")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, canary := range []string{"backup-raw-canary", "backup-agent-canary", "203.0.113.99"} {
		if bytes.Contains(raw, []byte(canary)) {
			t.Fatalf("unexpected transport content in backup: %s", canary)
		}
	}
	restorePath := filepath.Join(t.TempDir(), "restored.db")
	if err := os.WriteFile(restorePath, raw, 0600); err != nil {
		t.Fatal(err)
	}
	restored, err := Open(restorePath, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	if scalar(t, restored, "SELECT count(*) FROM heartbeats") != 1 ||
		scalar(t, restored, "SELECT count(*) FROM feedback") != 2 || scalar(t, restored, "SELECT count(*) FROM products") != 2 {
		t.Fatal("snapshot lost state")
	}

	m.dir = path
	if _, err := m.snapshot(ctx, 1); err == nil {
		t.Fatal("backup unexpectedly succeeded with invalid path")
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal("failed backup did not preserve last good copy")
	}
	m.dir = dir
	s.now = func() time.Time { return now.Add(5 * 24 * time.Hour) }
	if err := s.retain(ctx); err != nil {
		t.Fatal(err)
	}
	if scalar(t, s, "SELECT count(*) FROM heartbeats") != 0 || scalar(t, s, "SELECT count(*) FROM feedback") != 2 ||
		scalar(t, s, "SELECT count(*) FROM identities WHERE blocked=1") != 1 || scalar(t, s, "SELECT count(*) FROM identities") != 1 ||
		scalar(t, s, "SELECT count(*) FROM accepted") != 0 {
		t.Fatal("retention did not respect independent histories")
	}
	path2, err := m.snapshot(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	if path == path2 {
		t.Fatal("backup name reused")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("backup rotation did not expire prior file")
	}
	s.now = func() time.Time { return now.Add(31 * 24 * time.Hour) }
	if err := s.retain(ctx); err != nil {
		t.Fatal(err)
	}
	if scalar(t, s, "SELECT count(*) FROM feedback") != 0 || scalar(t, s, "SELECT count(*) FROM identities WHERE blocked=1") != 1 {
		t.Fatal("feedback retention crossed block state")
	}
}

func TestBackupWhileWriterIsOpen(t *testing.T) {
	beginParallel(t)
	s, _ := fixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, "INSERT INTO products VALUES('uncommitted','Pending','{}')"); err != nil {
		t.Fatal(err)
	}
	m := &Maintenance{store: s, dir: t.TempDir()}
	backup, err := m.snapshot(ctx, 2)
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	restored, err := Open(backup, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	if scalar(t, restored, "SELECT count(*) FROM products") != 1 || scalar(t, s, "SELECT count(*) FROM products") != 2 {
		t.Fatal("snapshot included an uncommitted transaction or blocked writer completion")
	}
}

// A version is announced once, even after it goes unseen past retention.
// At the cap, the least recently seen version makes room for a new one.
func TestVersionAlertsSurviveRetention(t *testing.T) {
	beginParallel(t)
	s, now := fixture(t)
	h, _ := NewIngest(s, "", testLimits)
	var versions []string
	h.notify = func(e event) {
		if e.Kind == "version" {
			versions = append(versions, e.Value)
		}
	}
	key := newKey(t)
	send := func(at time.Time, version string) {
		t.Helper()
		e := envelope(t, key, "demo", at, telemetryData)
		e.Version = version
		status(t, h, signed(t, protocol.TelemetryPath, e, key), 201, "accepted")
	}
	send(now, "1.0")
	later := now.Add(400 * 24 * time.Hour)
	s.now = func() time.Time { return later }
	if err := s.retain(context.Background()); err != nil {
		t.Fatal(err)
	}
	send(later, "1.0")
	if _, err := s.db.Exec(`WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<?)
		INSERT INTO versions SELECT 'demo','old-'||x,0 FROM n`, maxVersions-1); err != nil {
		t.Fatal(err)
	}
	later = later.Add(2 * time.Hour)
	send(later, "2.0")
	testsupport.Equal(t, versions, []string{"1.0", "2.0"}, "version alerts")
	testsupport.Equal(t, scalar(t, s, "SELECT count(*) FROM versions WHERE product='demo'"), maxVersions, "version rows")
	testsupport.Equal(t, scalar(t, s, "SELECT count(*) FROM versions WHERE version IN ('1.0','2.0')"), 2, "recent versions kept")
}
