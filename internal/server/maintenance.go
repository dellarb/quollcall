// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"context"
	"database/sql"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/dellarb/quollcall/protocol"
)

type BackupSettings struct {
	IntervalHours int
	Keep          int
}

type Operations struct {
	Backup             BackupSettings
	BackupSuccess      int64
	BackupFailure      int64
	MaintenanceFailure int64
	DatabaseBytes      int64
	CapacityBytes      int64
	DroppedAlerts      uint64
	WALBytes           int64
	CapacityLimited    bool
}

func (s *Store) backupSettings(ctx context.Context) (BackupSettings, error) {
	settings := BackupSettings{IntervalHours: 24, Keep: 14}
	err := loadJSON(ctx, s.db, "SELECT value FROM settings WHERE name='backup_config'", &settings)
	if errors.Is(err, sql.ErrNoRows) {
		err = nil
	}
	return settings, err
}

func (s *Store) saveBackupSettings(ctx context.Context, b BackupSettings) error {
	if b.IntervalHours < 1 || b.IntervalHours > 720 || b.Keep < 1 || b.Keep > 90 {
		return errInvalid
	}
	return s.setSetting(ctx, "backup_config", b)
}

func (s *Store) setSetting(ctx context.Context, name string, value any) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO settings(name,value) VALUES(?,?) ON CONFLICT(name) DO UPDATE SET value=excluded.value`, name, jsonText(value))
	return err
}

func (s *Store) redirectURL(ctx context.Context) (string, error) {
	var destination string
	err := loadJSON(ctx, s.db, "SELECT value FROM settings WHERE name='redirect_url'", &destination)
	if errors.Is(err, sql.ErrNoRows) {
		err = nil
	}
	return destination, err
}

func (s *Store) operationalTime(ctx context.Context, name string) (int64, error) {
	var ts int64
	err := loadJSON(ctx, s.db, "SELECT value FROM settings WHERE name=?", &ts, name)
	if errors.Is(err, sql.ErrNoRows) {
		err = nil
	}
	return ts, err
}

func (s *Store) operations(ctx context.Context) (Operations, error) {
	out := Operations{CapacityBytes: s.capacity}
	var err error
	out.Backup, err = s.backupSettings(ctx)
	if err != nil {
		return out, err
	}
	out.WALBytes = s.walSize()
	out.DatabaseBytes, err = pageUsage(ctx, s.db)
	if err != nil {
		return out, err
	}
	out.CapacityLimited = out.DatabaseBytes > s.capacityTarget() || out.WALBytes > s.walLimit()
	for _, x := range []struct {
		key   string
		value *int64
	}{
		{"backup_success", &out.BackupSuccess}, {"backup_failure", &out.BackupFailure}, {"maintenance_failure", &out.MaintenanceFailure},
	} {
		*x.value, err = s.operationalTime(ctx, x.key)
		if err != nil {
			return out, err
		}
	}
	return out, nil
}

type Maintenance struct {
	store      *Store
	dir        string
	ctx        context.Context
	cancel     context.CancelFunc
	done       chan struct{}
	trigger    chan struct{}
	snapshotMu sync.Mutex
}

func NewMaintenance(s *Store, dir string) (*Maintenance, error) {
	path, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(path, 0700); err != nil {
		return nil, err
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("backup directory must be private (chmod 700)")
	}
	ctx, cancel := context.WithCancel(context.Background())
	m := &Maintenance{store: s, dir: path, ctx: ctx, cancel: cancel, done: make(chan struct{}), trigger: make(chan struct{}, 1)}
	go m.run()
	return m, nil
}

func (m *Maintenance) Close() { m.cancel(); <-m.done }

func (m *Maintenance) requestBackup() {
	select {
	case m.trigger <- struct{}{}:
	default:
	}
}

func (m *Maintenance) run() {
	defer close(m.done)
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	// Periodic jobs run on one goroutine. A manual backup coalesces while busy.
	m.cycle(false)
	for m.ctx.Err() == nil {
		select {
		case <-ticker.C:
			m.cycle(false)
		case <-m.trigger:
			m.cycle(true)
		case <-m.ctx.Done():
			return
		}
	}
}

func (m *Maintenance) cycle(force bool) {
	ctx, cancel := context.WithTimeout(m.ctx, 40*time.Second)
	if err := m.store.retain(ctx); err != nil && m.ctx.Err() == nil {
		m.mark("maintenance_failure")
	}
	settings, err := m.store.backupSettings(ctx)
	last, lastErr := m.store.operationalTime(ctx, "backup_success")
	failure, failErr := m.store.operationalTime(ctx, "backup_failure")
	cancel()
	if err != nil || lastErr != nil || failErr != nil {
		return
	}
	now := m.store.now()
	due := last == 0 || now.UnixMilli()-last >= int64(settings.IntervalHours)*time.Hour.Milliseconds()
	retryDue := failure == 0 || now.UnixMilli()-failure >= time.Hour.Milliseconds()
	if !force && (!due || !retryDue) {
		return
	}
	backupCtx, stop := context.WithTimeout(m.ctx, 10*time.Minute)
	_, err = m.snapshot(backupCtx, settings.Keep)
	stop()
	if err == nil {
		m.mark("backup_success")
	} else if m.ctx.Err() == nil {
		m.mark("backup_failure")
	}
}

func (m *Maintenance) mark(key string) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	m.store.setSetting(ctx, key, m.store.now().UnixMilli())
}

func (s *Store) retain(ctx context.Context) error {
	if s.walSize() > s.walLimit() {
		if _, err := s.db.ExecContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE)"); err != nil {
			return err
		}
	}
	now := s.now().UnixMilli()
	products, err := s.products(ctx)
	if err != nil {
		return err
	}
	for _, p := range products {
		if err := s.retainProduct(ctx, p, now); err != nil {
			return err
		}
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, q := range []struct {
		sql    string
		cutoff int64
	}{
		{`DELETE FROM accepted WHERE rowid IN (SELECT rowid FROM accepted WHERE received<=? ORDER BY received LIMIT 10000)`, now - protocol.DedupAge.Milliseconds()},
		{`DELETE FROM admissions WHERE rowid IN (SELECT rowid FROM admissions WHERE received<=? ORDER BY received LIMIT 10000)`, now - time.Hour.Milliseconds()},
		{`DELETE FROM notification_deliveries WHERE rowid IN (SELECT rowid FROM notification_deliveries WHERE created<=? ORDER BY created LIMIT 1000)`, now - 90*dayMS},
		{`DELETE FROM admin_tokens WHERE min(coalesce(expires,9223372036854775807),coalesce(revoked,9223372036854775807))<?`, now - 30*dayMS},
		{`DELETE FROM admin_sessions WHERE min(idle_expires,expires)<=?`, now},
	} {
		if _, err := tx.ExecContext(ctx, q.sql, q.cutoff); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) retainProduct(ctx context.Context, p Product, now int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	settings, err := effective(ctx, tx, p.Settings)
	if err != nil {
		return err
	}
	for _, q := range []struct {
		sql  string
		days int
	}{
		{`DELETE FROM heartbeats WHERE id IN (SELECT id FROM heartbeats WHERE product=? AND received<=? ORDER BY received,id LIMIT 256)`, *settings.TelemetryDays},
		{`DELETE FROM feedback WHERE id IN (SELECT id FROM feedback WHERE product=? AND received<=? ORDER BY received,id LIMIT 256)`, *settings.FeedbackDays},
		{`DELETE FROM identities WHERE rowid IN (SELECT i.rowid FROM identities i
			WHERE i.product=? AND i.last_contact<=? AND i.blocked=0 AND NOT EXISTS
			(SELECT 1 FROM heartbeats h WHERE h.product=i.product AND h.fingerprint=i.fingerprint)
			ORDER BY i.last_contact LIMIT 256)`, *settings.IdentityDays},
	} {
		if _, err := tx.ExecContext(ctx, q.sql, p.Slug, now-int64(q.days)*dayMS); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (m *Maintenance) snapshot(ctx context.Context, keep int) (string, error) {
	m.snapshotMu.Lock()
	defer m.snapshotMu.Unlock()
	f, err := os.CreateTemp(m.dir, ".quollcall-*.sqlite.tmp")
	if err != nil {
		return "", err
	}
	temp := f.Name()
	defer os.Remove(temp)
	if err := f.Close(); err != nil {
		return "", err
	}
	// Use a separate WAL reader so writes can proceed while SQLite snapshots.
	reader, err := sql.Open("sqlite", m.store.dsn)
	if err != nil {
		return "", err
	}
	defer reader.Close()
	if _, err := reader.ExecContext(ctx, "VACUUM main INTO ?", temp); err != nil {
		return "", err
	}
	uri := url.URL{Scheme: "file", Path: temp, RawQuery: "mode=ro&immutable=1"}
	if err := verifySnapshot(ctx, uri.String()); err != nil {
		return "", err
	}
	file, err := os.OpenFile(temp, os.O_RDWR, 0600)
	if err != nil {
		return "", err
	}
	err = errors.Join(file.Sync(), file.Close())
	if err != nil {
		return "", err
	}
	final := filepath.Join(m.dir, "quollcall-"+m.store.now().UTC().Format("20060102T150405.000000000Z")+"-"+protocol.RandomID()[:8]+".sqlite")
	if err := os.Rename(temp, final); err != nil {
		return "", err
	}
	dir, err := os.Open(m.dir)
	if err != nil {
		return "", err
	}
	err = errors.Join(dir.Sync(), dir.Close())
	if err != nil {
		return "", err
	}
	if err := m.trimSnapshots(keep); err != nil {
		return final, err
	}
	return final, nil
}

func verifySnapshot(ctx context.Context, dsn string) error {
	check, err := sql.Open("sqlite", dsn)
	if err != nil {
		return err
	}
	defer check.Close()
	var result string
	if err := check.QueryRowContext(ctx, "PRAGMA quick_check(1)").Scan(&result); err != nil {
		return err
	}
	if result != "ok" {
		return errors.New("backup integrity check failed")
	}
	return nil
}

func (m *Maintenance) trimSnapshots(keep int) error {
	matches, err := filepath.Glob(filepath.Join(m.dir, "quollcall-*.sqlite"))
	if err != nil {
		return err
	}
	slices.Sort(matches)
	for _, path := range matches[:max(0, len(matches)-max(1, keep))] {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	entries, err := os.ReadDir(m.dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), ".quollcall-") || !strings.HasSuffix(e.Name(), ".sqlite.tmp") {
			continue
		}
		if info, err := e.Info(); err == nil && m.store.now().Sub(info.ModTime()) >= 24*time.Hour {
			os.Remove(filepath.Join(m.dir, e.Name()))
		}
	}
	return nil
}
