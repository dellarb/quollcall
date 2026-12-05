// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dellarb/quollcall/internal/testsupport"
	"github.com/dellarb/quollcall/protocol"
)

func TestClientAndCardinalityLimits(t *testing.T) {
	beginParallel(t)
	s, now := fixture(t)
	ctx := context.Background()
	h, _ := NewIngest(s, "", IngestLimits{})
	key := newKey(t)
	from := func(addr string, r *http.Request) *http.Request { r.RemoteAddr = addr; return r }
	junk := func() *http.Request { return httptest.NewRequest("POST", protocol.TelemetryPath, nil) }
	for range defaultRequestsPerMinute {
		status(t, h, from("[2001:db8:1:2::1]:4000", junk()), 415, "unsupported_media_type")
	}
	// Another address in the same IPv6 /64 shares the bucket; other clients do not.
	status(t, h, from("[2001:db8:1:2::ffff]:4000", signed(t, protocol.TelemetryPath, envelope(t, key, "demo", now, telemetryData), key)), 429, "rate_limited")
	status(t, h, from("[2001:db8:1:3::1]:4000", junk()), 415, "unsupported_media_type")
	status(t, h, junk(), 415, "unsupported_media_type")
	s.now = func() time.Time { return now.Add(61 * time.Second) }
	status(t, h, from("[2001:db8:1:2::1]:4000", junk()), 415, "unsupported_media_type")
	s.now = func() time.Time { return now.Add(-time.Hour) }
	status(t, h, from("[2001:db8:1:2::1]:4000", junk()), 415, "unsupported_media_type")
	second := now.Add(time.Second)
	s.now = func() time.Time { return second }
	for range cap(h.slots) {
		h.slots <- struct{}{}
	}
	status(t, h, signed(t, protocol.TelemetryPath, envelope(t, key, "demo", now, telemetryData), key), 503, "unavailable")
	for range cap(h.slots) {
		<-h.slots
	}
	if _, err := s.db.Exec(`WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<?)
		INSERT INTO admissions(received) SELECT ? FROM n`, maxAdmissionsPerHour, second.UnixMilli()); err != nil {
		t.Fatal(err)
	}
	status(t, h, signed(t, protocol.TelemetryPath, envelope(t, key, "demo", now, telemetryData), key), 429, "rate_limited")
	second = now.Add(time.Hour + 2*time.Second)
	status(t, h, signed(t, protocol.TelemetryPath, envelope(t, key, "demo", second, telemetryData), key), 201, "accepted")
	for i := 0; i < 6; i++ {
		second = second.Add(time.Hour)
		var names []string
		for j := 0; j < 50; j++ {
			names = append(names, fmt.Sprintf(`"m%03d":1`, i*50+j))
		}
		data := fmt.Sprintf(`{"session_id":"00000000000000000000000000000001","consent_level":1,"consent_version":1,"metrics":{%s},"errors":{%s}}`, strings.Join(names, ","), strings.Join(names, ","))
		status(t, h, signed(t, protocol.TelemetryPath, envelope(t, key, "demo", second, data), key), 201, "accepted")
	}
	if n := scalar(t, s, "SELECT count(*) FROM metric_defs"); n != maxCatalog {
		t.Fatalf("metric bound %d", n)
	}
	if n := scalar(t, s, "SELECT count(*) FROM error_defs"); n != maxCatalog {
		t.Fatalf("error bound %d", n)
	}
	if _, err := s.db.ExecContext(ctx, `WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<31)
		INSERT INTO environments SELECT 'demo','env-'||x FROM n`); err != nil {
		t.Fatal(err)
	}
	second = second.Add(time.Hour)
	newEnv := strings.Replace(telemetryData, `"metrics":`, `"environment":"new-env","metrics":`, 1)
	status(t, h, signed(t, protocol.TelemetryPath, envelope(t, key, "demo", second, newEnv), key), 400, "invalid_payload")
	if n := scalar(t, s, "SELECT count(*) FROM environments"); n != maxEnvironments {
		t.Fatalf("environment bound %d", n)
	}
}

func TestSQLiteFullRollsBack(t *testing.T) {
	beginParallel(t)
	s, now := fixture(t)
	h, _ := NewIngest(s, "", testLimits)
	pages := scalar(t, s, "PRAGMA page_count")
	if _, err := s.db.Exec(fmt.Sprintf("PRAGMA max_page_count=%d", pages)); err != nil {
		t.Fatal(err)
	}
	prior := 0
	for i := 0; i < 40; i++ {
		key := newKey(t)
		message := fmt.Sprintf(`{"message":%q}`, strings.Repeat("full-test ", 490))
		r := signed(t, protocol.FeedbackPath, envelope(t, key, "demo", now, message), key)
		r.RemoteAddr = fmt.Sprintf("203.0.113.%d:12345", i+1)
		w := call(h, r)
		if w.Code == 503 {
			if scalar(t, s, "SELECT count(*) FROM feedback") != prior ||
				scalar(t, s, "SELECT count(*) FROM identities") != prior || scalar(t, s, "SELECT count(*) FROM accepted") != prior {
				t.Fatal("storage failure left partial intake state")
			}
			return
		}
		if w.Code != 201 {
			t.Fatalf("unexpected full-disk fixture response: %d %s", w.Code, w.Body)
		}
		prior++
	}
	t.Fatal("SQLite did not hit simulated storage limit")
}

func TestMigrateExistingSchema(t *testing.T) {
	beginParallel(t)
	path := filepath.Join(t.TempDir(), "legacy.db")
	old, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	initial, err := migrations.ReadFile("migrations/001.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := old.Exec(string(initial) + `
		PRAGMA user_version=1; INSERT INTO products VALUES('legacy','Prior product','{}');`); err != nil {
		t.Fatal(err)
	}
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	s, err := Open(path, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	files, err := migrations.ReadDir("migrations")
	if err != nil {
		t.Fatal(err)
	}
	p, err := s.product(context.Background(), "legacy")
	if err != nil || p.Name != "Prior product" || scalar(t, s, "PRAGMA user_version") != len(files) ||
		scalar(t, s, "SELECT count(*) FROM notification_deliveries") != 0 {
		t.Fatalf("migration lost data %+v %v", p, err)
	}
}

func TestMigrateProductAlertRules(t *testing.T) {
	beginParallel(t)
	path := filepath.Join(t.TempDir(), "legacy.db")
	old, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()
	for _, file := range []string{"001.sql", "002.sql", "003.sql", "004.sql", "005.sql"} {
		schema, err := migrations.ReadFile("migrations/" + file)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := old.Exec(string(schema)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := old.Exec(`PRAGMA user_version=5;
		INSERT INTO products VALUES ('following','Following','{}'),('pinned','Pinned','{}'),('off','Off','{}');
		INSERT INTO alert_connectors VALUES ('default-id','Default','{"Kind":"ntfy"}',1),('pinned-id','Pinned','{"Kind":"webhook"}',0);
		INSERT INTO product_alert_connectors VALUES
			('following',NULL,'{"Events":["feedback","installation"],"IncludeMessage":true,"IncludeReply":true}'),
			('pinned','pinned-id','{"Events":["version","metric"],"IncludeContext":true}');`); err != nil {
		t.Fatal(err)
	}
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	s, err := Open(path, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	following, err := s.productAlertRules(ctx, "following")
	testsupport.True(t, err == nil && following.IncludeMessage && following.IncludeReply && !following.IncludeContext, "migrate feedback opt-ins")
	testsupport.Equal(t, following.Choices, map[string]string{"feedback": "default", "installation": "default"}, "migrate default routes")
	pinned, err := s.productAlertRules(ctx, "pinned")
	testsupport.True(t, err == nil, "load named routes")
	testsupport.Equal(t, pinned.Choices, map[string]string{"version": "pinned-id", "metric": "pinned-id"}, "migrate named routes")
	off, err := s.productAlertRules(ctx, "off")
	testsupport.True(t, err == nil && len(off.Choices) == 0, "keep unset routes off")
	dests, err := s.notificationDestinations(ctx, "following", "installation")
	testsupport.True(t, err == nil && len(dests) == 1 && !dests[0].IncludeMessage && !dests[0].IncludeReply, "scope feedback opt-ins to feedback")
}

func TestTrustedProxyBoundary(t *testing.T) {
	beginParallel(t)
	s, _ := fixture(t)
	h, err := NewIngest(s, "10.1.0.0/16", testLimits)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("GET", "/healthz", nil)
	r.RemoteAddr = "10.1.0.3:4000"
	r.Header.Set("X-Forwarded-For", "192.0.2.4, 198.51.100.5, 10.1.0.4")
	if h.peer(r).String() != "198.51.100.5" {
		t.Fatal("trusted forwarded chain selected incorrect peer")
	}
	r.RemoteAddr = "203.0.113.5:4000"
	if h.peer(r).String() != "203.0.113.5" {
		t.Fatal("untrusted peer spoofed forwarded IP")
	}
	r.RemoteAddr = "10.1.0.3:4000"
	r.Header.Set("X-Forwarded-For", "2001:db8:5:6:7:8:9:a")
	if h.peer(r).String() != "2001:db8:5:6::" {
		t.Fatalf("IPv6 peer not grouped by /64: %s", h.peer(r))
	}
}

func TestSafeAccessLogging(t *testing.T) {
	beginParallel(t)
	s, now := fixture(t)
	h, _ := NewIngest(s, "", testLimits)
	var logs bytes.Buffer
	public := Public(LogIngest(h.ServeHTTP, log.New(&logs, "", 0)), s)
	key := newKey(t)
	e := envelope(t, key, "demo", now, strings.Replace(telemetryData, `"metrics":`, `"unknown":"raw-log-canary","metrics":`, 1))
	send := func(e protocol.Envelope, valid bool, expect int, code string) {
		r := signed(t, protocol.TelemetryPath, e, key)
		r.Header.Set("User-Agent", "agent-log-canary")
		r.Header.Set("X-Forwarded-For", "192.0.2.251")
		r.RemoteAddr = "192.0.2.252:4321"
		if !valid {
			r.Header.Set("X-Signature", "signature-canary")
		}
		status(t, public, r, expect, code)
	}
	send(e, true, 201, "accepted")
	send(e, false, 401, "invalid_signature")
	e.SubmissionID = protocol.RandomID()
	send(e, true, 429, "rate_limited")
	text := logs.String()
	for _, want := range []string{"ingest route=telemetry status=201", "ingest route=telemetry status=401", "ingest route=telemetry status=429"} {
		if !strings.Contains(text, want) {
			t.Fatalf("missing access event %q", want)
		}
	}
	for _, canary := range []string{"raw-log-canary", "agent-log-canary", "signature-canary", "192.0.2.251", "192.0.2.252", e.PublicKey} {
		if strings.Contains(text, canary) {
			t.Fatal("logs exposed a request field")
		}
	}
}
