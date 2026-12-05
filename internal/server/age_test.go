// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"testing"
	"time"

	"github.com/dellarb/quollcall/internal/testsupport"
)

func TestAgo(t *testing.T) {
	beginParallel(t)
	now := time.Now()
	ms := func(d time.Duration) int64 { return now.Add(-d).UnixMilli() }
	old := ms(3 * time.Hour)
	for _, c := range []struct {
		in   any
		want string
	}{
		{nil, ""},
		{int64(0), ""},
		{ms(10 * time.Second), "just now"},
		{ms(3 * time.Minute), "3m ago"},
		{ms(5 * time.Hour), "5h ago"},
		{ms(50 * time.Hour), "2d ago"},
		{ms(-time.Hour), "just now"},
		{&old, "3h ago"},
	} {
		if got := ago(c.in); got != c.want {
			testsupport.Equal(t, got, c.want, "ago")
		}
	}
}
