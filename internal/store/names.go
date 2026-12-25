// ABOUTME: The length limit of the names people give to things: users, organizations, groups and other resources.
// ABOUTME: TruncateName cuts a name the installation did not choose, such as a provider's, to that limit.
package store

import "unicode/utf8"

// MaxNameLength is the most characters a name can have. The CHECK (char_length(name) <= 255) of
// the alert rule, channel, report, saved search and watchlist tables enforces it too.
const MaxNameLength = 255

// TruncateName returns name cut to MaxNameLength characters. Like char_length, it counts code
// points, so it never cuts inside a character's bytes.
func TruncateName(name string) string {
	return truncateRunes(name, MaxNameLength)
}

// truncateRunes returns the first maxRunes code points of s, or s if it has no more.
func truncateRunes(s string, maxRunes int) string {
	if utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	return string([]rune(s)[:maxRunes])
}
