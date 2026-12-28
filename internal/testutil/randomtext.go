// ABOUTME: Random text for tests that store long values in btree-indexed columns.
// ABOUTME: PostgreSQL compresses index keys, so only text that does not compress reaches the btree row limit.
package testutil

import (
	"crypto/rand"
	"strings"
	"testing"
)

// RandomText returns n random characters, each first + (a random byte % span).
// PostgreSQL compresses long index keys, so a repeated character would fit under
// the btree row limit and prove nothing (testing-pitfalls.md, long values in
// btree-indexed columns). A first rune outside ASCII, such as 'а' (U+0430),
// gives two bytes per character. Random text still compresses in part: in a
// btree index on PostgreSQL 18, 2,000 characters from 'а' with span 32 (4,000
// bytes) compressed below the 2,704-byte limit, and 4,096 of them gave a
// 4,992-byte index row.
func RandomText(t *testing.T, n int, first rune, span byte) string {
	t.Helper()
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		t.Fatalf("random bytes: %v", err)
	}
	var b strings.Builder
	for _, c := range buf {
		b.WriteRune(first + rune(c%span))
	}
	return b.String()
}
