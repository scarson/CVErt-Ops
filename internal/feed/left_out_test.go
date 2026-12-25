// ABOUTME: Tests that a feed's IDs are cut to a length that is safe to log.
// ABOUTME: Covers IDs at and over the limit, and a cut inside a character.
package feed

import (
	"strings"
	"testing"
)

func TestIDForLog(t *testing.T) {
	t.Parallel()
	atLimit := strings.Repeat("9", 64)
	for _, tc := range []struct{ id, want string }{
		{"", ""},
		{"CVE-2026-0001", "CVE-2026-0001"},
		{atLimit, atLimit},
		{atLimit + "9", atLimit + "…"},
		{strings.Repeat("9", 63) + "é", strings.Repeat("9", 63) + "…"},
	} {
		if got := IDForLog(tc.id); got != tc.want {
			t.Errorf("IDForLog(%q) = %q, want %q", tc.id, got, tc.want)
		}
	}
}
