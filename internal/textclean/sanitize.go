// ABOUTME: Cleans untrusted text: Sanitize strips markdown link syntax, HTML tags, and control and
// ABOUTME: format characters, keeping newlines and tabs; OneLine puts text on one line for a message.
package textclean

import (
	"regexp"
	"strings"
	"unicode"
)

var (
	markdownLinkRe = regexp.MustCompile(`!?\[([^\]]*)\]\([^)]*\)`)
	htmlTagRe      = regexp.MustCompile(`<[^>]*>`)
)

// Sanitize strips markdown link syntax, HTML tags, and control characters
// from text. Newlines and tabs are preserved.
func Sanitize(s string) string {
	// Replace [text](url) with just text.
	s = markdownLinkRe.ReplaceAllString(s, "$1")
	// Strip HTML tags.
	s = htmlTagRe.ReplaceAllString(s, "")
	// Remove control characters (Cc) and format characters (Cf: bidi overrides,
	// zero-width spaces, BOM) except newline (\n) and tab (\t).
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r == '\n' || r == '\t' {
			b.WriteRune(r)
			continue
		}
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf) {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// OneLine returns s on one line, without control and format characters, and with every run
// of white space collapsed to one space. Joiners inside a word stay, as in ReplaceHidden.
func OneLine(s string) string {
	return strings.Join(strings.Fields(ReplaceHidden(s)), " ")
}

// zeroWidthJoiner and zeroWidthNonJoiner are the format characters that belong to a word:
// scripts such as Persian and Malayalam are misspelled without them, and an emoji such as a
// family falls apart.
const (
	zeroWidthNonJoiner = '\u200c'
	zeroWidthJoiner    = '\u200d'
)

// ReplaceHidden returns s with a space in place of every control character
// (line breaks included), format character (Unicode Cf: bidirectional overrides and
// isolates, zero-width spaces) and line or paragraph separator. A joiner stays after
// a visible character and is dropped elsewhere. Messages show feed text
// on lines CVErt Ops starts: a line break in it would start a line that can pass for
// one CVErt Ops writes, such as the KEV marker, and a bidirectional override would
// reorder the text that follows it.
func ReplaceHidden(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	afterVisible := false
	for _, r := range s {
		switch {
		case r == zeroWidthJoiner || r == zeroWidthNonJoiner:
			if afterVisible {
				b.WriteRune(r)
				afterVisible = false
			}
		case unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp):
			b.WriteByte(' ')
			afterVisible = false
		default:
			b.WriteRune(r)
			afterVisible = !unicode.IsSpace(r)
		}
	}
	return b.String()
}
