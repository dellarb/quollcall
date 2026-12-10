// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"os"
	"strings"
	"testing"

	"github.com/dellarb/quollcall/internal/server"
	"github.com/dellarb/quollcall/internal/testsupport"
)

func TestMain(m *testing.M) {
	os.Exit(testsupport.Main(m))
}

// begin brackets a test for scripts/test; these tests set environment variables, so they run serially.
func begin(t *testing.T) { t.Helper(); testsupport.StartSkip(t, 1) }

func TestAdminHash(t *testing.T) {
	begin(t)
	t.Setenv("QUOLLCALL_ADMIN_USER", "operator")
	t.Setenv("QUOLLCALL_ADMIN_HASH", "")
	t.Setenv("QUOLLCALL_ADMIN_PASSWORD", "correct horse battery")

	hash, err := adminHash()
	testsupport.True(t, err == nil, "plain password rejected: %v", err)
	testsupport.True(t, strings.HasPrefix(hash, "$argon2id$v=19$"), "password not hashed: %q", hash)
	_, err = server.NewAdmin(nil, "operator", hash, "", "")
	testsupport.True(t, err == nil, "hash from password not accepted by admin: %v", err)

	t.Setenv("QUOLLCALL_ADMIN_HASH", hash)
	_, err = adminHash()
	testsupport.True(t, err != nil, "password and hash together accepted")

	t.Setenv("QUOLLCALL_ADMIN_PASSWORD", "")
	got, err := adminHash()
	testsupport.True(t, err == nil && got == hash, "hash alone not passed through: %v", err)

	t.Setenv("QUOLLCALL_ADMIN_HASH", "")
	_, err = adminHash()
	testsupport.True(t, err != nil, "no credential accepted")

	t.Setenv("QUOLLCALL_ADMIN_PASSWORD", "short")
	_, err = adminHash()
	testsupport.True(t, err != nil, "password under 12 bytes accepted")
}
