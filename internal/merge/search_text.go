// ABOUTME: Text of a CVE's search document, bounded so that a tsvector can hold the document.
// ABOUTME: The merge and the search index rebuild both take the text from here, so their documents agree.
package merge

import (
	"strings"
	"unicode/utf8"
)

const (
	// maxSearchTextBytes bounds the text of one search document. PostgreSQL refuses a
	// tsvector whose words and positions take more than 1,048,575 bytes, which can be more
	// than the text takes: each distinct word costs up to 5 bytes more than its letters, a
	// hyphenated word is stored whole and in parts, and some letters are longer in lower
	// case. The longest document measured was 3.1 times its text (hyphenated words of Ⱥ
	// and Ⱦ), and this bound leaves room for 5 times. The longest description GitHub
	// accepts for an advisory, 65,535 characters, is a third of it.
	maxSearchTextBytes = 200 << 10

	// minSearchDescriptionBytes is the part of the bound that lists of names leave to the
	// description. No longer description than this is expected.
	minSearchDescriptionBytes = 64 << 10

	// maxSearchCWEBytes bounds the CWE IDs. It holds a thousand, more than the CWE list has
	// weaknesses.
	maxSearchCWEBytes = 8 << 10
)

// searchText is the text a CVE's search document is built from, beside its ID. cut
// reports that some of the CVE's text is not in it, so a search does not find that part.
type searchText struct {
	description, cweNames, packageNames string
	cut                                 bool
}

// searchTextOf returns the search text of a CVE. Text within the bound is taken whole. Of
// a longer one the names come before the end of a long description: a user who looks for a
// package expects to find it, and the first part of a description says what the CVE is.
// Package names are de-duplicated and sorted.
func searchTextOf(description string, cweIDs, packageNames []string) searchText {
	forNames := maxSearchTextBytes - min(len(description), minSearchDescriptionBytes)
	cwes, cweCut := joinWithin(cweIDs, maxSearchCWEBytes)
	packages, packagesCut := joinWithin(ftsPackageNames(packageNames), forNames-len(cwes))
	start := cutText(description, maxSearchTextBytes-len(cwes)-len(packages))
	return searchText{
		description:  start,
		cweNames:     cwes,
		packageNames: packages,
		cut:          cweCut || packagesCut || len(start) < len(description),
	}
}

// joinWithin joins names with spaces and stops before the first that would take the text
// over size bytes. It reports whether it left any out.
func joinWithin(names []string, size int) (joined string, cut bool) {
	length := -1 // the first name has no space before it
	for i, name := range names {
		length += 1 + len(name)
		if length > size {
			return strings.Join(names[:i], " "), true
		}
	}
	return strings.Join(names, " "), false
}

// cutText returns the longest start of s that has at most size bytes and ends between two
// characters.
func cutText(s string, size int) string {
	if len(s) <= size {
		return s
	}
	for size > 0 && !utf8.RuneStart(s[size]) {
		size--
	}
	return s[:size]
}
