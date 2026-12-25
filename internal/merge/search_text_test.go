// ABOUTME: Tests of the bounds on the text that goes into a CVE's search document.
// ABOUTME: Covers text at and over the bound, the share of names and description, and cuts at whole names and characters.
package merge

import (
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"
)

// names returns n distinct names of size bytes each, in sorted order.
func names(n, size int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("%0*d", size, i)
	}
	return out
}

func TestSearchTextOf_WithinTheBoundIsWhole(t *testing.T) {
	t.Parallel()
	pkgs := names(1000, 99) // 99,999 bytes joined
	cwes := []string{"CWE-79", "CWE-89"}
	description := strings.Repeat("d", maxSearchTextBytes-99_999-len("CWE-79 CWE-89"))

	got := searchTextOf(description, cwes, append([]string{pkgs[7], pkgs[999]}, pkgs...))
	if got.description != description || got.cweNames != "CWE-79 CWE-89" || got.packageNames != strings.Join(pkgs, " ") {
		t.Errorf("text of exactly the bound was changed: description %d bytes, CWE names %q, package names %d bytes",
			len(got.description), got.cweNames, len(got.packageNames))
	}
	if got.cut {
		t.Error("cut = true for text of exactly the bound")
	}
	if got := searchTextOf(description+"d", cwes, pkgs); got.description != description || !got.cut {
		t.Errorf("one byte over: description of %d bytes, cut %v; want %d and true", len(got.description), got.cut, len(description))
	}
}

func TestSearchTextOf_NamesComeBeforeALongDescription(t *testing.T) {
	t.Parallel()
	pkgs := names(1000, 99)
	got := searchTextOf(strings.Repeat("d", 5_000_000), []string{"CWE-79"}, pkgs)
	if got.packageNames != strings.Join(pkgs, " ") || got.cweNames != "CWE-79" {
		t.Errorf("a long description displaced names: CWE names %q, package names %d bytes", got.cweNames, len(got.packageNames))
	}
	if total := len(got.description) + len(got.cweNames) + len(got.packageNames); total != maxSearchTextBytes {
		t.Errorf("text is %d bytes, want all %d", total, maxSearchTextBytes)
	}
}

func TestSearchTextOf_LongNameListsLeaveRoomForTheDescription(t *testing.T) {
	t.Parallel()
	description := strings.Repeat("d", minSearchDescriptionBytes)
	pkgs, cwes := names(10_000, 99), names(5_000, 20)
	got := searchTextOf(description, cwes, pkgs)
	if got.description != description {
		t.Errorf("description of %d bytes, want %d", len(got.description), len(description))
	}
	total := len(got.description) + len(got.cweNames) + len(got.packageNames)
	if total > maxSearchTextBytes || total < maxSearchTextBytes-100 {
		t.Errorf("text is %d bytes, want at most %d and at most one name less", total, maxSearchTextBytes)
	}
	if len(got.cweNames) > maxSearchCWEBytes || len(got.cweNames) < maxSearchCWEBytes-21 {
		t.Errorf("CWE names are %d bytes, want at most %d and at most one name less", len(got.cweNames), maxSearchCWEBytes)
	}
	for _, name := range strings.Fields(got.packageNames) {
		if len(name) != 99 {
			t.Fatalf("a package name was cut to %q", name)
		}
	}
	if !got.cut {
		t.Error("cut = false for name lists over the bound")
	}
}

func TestSearchTextOf_CutsBetweenCharacters(t *testing.T) {
	t.Parallel()
	for pad := range 4 {
		got := searchTextOf(strings.Repeat("a", pad)+strings.Repeat("\U0001F512", maxSearchTextBytes/4+1), nil, nil)
		if !utf8.ValidString(got.description) || len(got.description) > maxSearchTextBytes || len(got.description) < maxSearchTextBytes-3 {
			t.Errorf("pad %d: %d bytes, valid %v; want a cut before the character that crosses %d",
				pad, len(got.description), utf8.ValidString(got.description), maxSearchTextBytes)
		}
	}
}
