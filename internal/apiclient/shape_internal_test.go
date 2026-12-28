// ABOUTME: Tests of the shape pass's member-name handling: the fold key agrees with strings.EqualFold, and checking an
// ABOUTME: object's member names for case variants costs time linear in their number.
package apiclient

import (
	"strconv"
	"strings"
	"testing"
)

// TestShapeWalksManyMemberNamesInLinearTime walks one object of 1,000,000
// distinct undeclared member names (about 12 MB, inside the 16 MiB limit). A
// pairwise comparison of the names makes about 5×10^11 comparisons: measured
// at about 56 seconds for 200,000 names, it would take some 23 minutes here,
// past the test binary's default 10-minute timeout. A fold-key map makes
// 1,000,000 lookups. The test guards that cost without timing anything.
func TestShapeWalksManyMemberNamesInLinearTime(t *testing.T) {
	const n = 1_000_000
	var b strings.Builder
	b.WriteString("{")
	for i := range n {
		if i > 0 {
			b.WriteString(",")
		}
		b.WriteString(`"m`)
		b.WriteString(strconv.Itoa(i))
		b.WriteString(`":0`)
	}
	b.WriteString("}")
	s := shapeCheck{}
	if err := s.walk([]byte(b.String())); err != nil {
		t.Fatalf("walk: %v", err)
	}
}

// TestFoldKeyAgreesWithEqualFold checks, for every pair of a set of names that
// are easy to fold wrongly, that foldKey gives equal keys exactly when
// strings.EqualFold reports the names equal.
func TestFoldKeyAgreesWithEqualFold(t *testing.T) {
	names := []string{
		"K", "k", "K", // Kelvin sign
		"s", "S", "ſ", // long s
		"σ", "ς", "Σ", // sigma, final sigma, capital sigma
		"İ", "i", "I", "ı", // dotted capital I, dotless i
		"index", "INDEX", "Index", "indeks",
		"\xff", "\xfe", "�", "a\xffb", "A\xfeB", "ab",
		"", "advisories_truncated", "ADVISORIES_TRUNCATED",
	}
	for _, a := range names {
		for _, b := range names {
			if got, want := foldKey(a) == foldKey(b), strings.EqualFold(a, b); got != want {
				t.Errorf("foldKey(%q) == foldKey(%q) is %v, strings.EqualFold is %v", a, b, got, want)
			}
		}
	}
}
