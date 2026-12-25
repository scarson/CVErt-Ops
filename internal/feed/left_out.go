// ABOUTME: How many records a feed run may leave out because they cannot be stored.
// ABOUTME: Also cuts a feed's text to a length that is safe to log.
package feed

import "strings"

// MaxLeftOutRecords is how many records one feed run, or one search index rebuild, may
// leave out because they cannot be stored. A few bad records upstream stay below it, while
// a defect that refuses a share of all records soon goes above it: a job merges several
// thousand records, so one refused in a few hundred is enough.
//
// The number is the same for every run. A share would let a first import of hundreds of
// thousands of records lose thousands of them and succeed.
const MaxLeftOutRecords = 10

// maxLoggedBytes is longer than any real CVE ID or advisory ID in the feeds' data.
const maxLoggedBytes = 64

// CutForLog returns s, or the start of it when it is too long to log. An ID or a score is
// upstream text and can be megabytes long.
func CutForLog(s string) string {
	if len(s) <= maxLoggedBytes {
		return s
	}
	return strings.ToValidUTF8(s[:maxLoggedBytes], "") + "…"
}
