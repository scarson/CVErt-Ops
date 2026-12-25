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
// of white space collapsed to one space.
func OneLine(s string) string {
	return strings.Join(strings.Fields(ReplaceHidden(s)), " ")
}

// ReplaceHidden returns s with a space in place of every control character
// (line breaks included), format character (Unicode Cf: bidirectional overrides and
// isolates, zero-width characters) and line or paragraph separator. Messages show feed text
// on lines CVErt Ops starts: a line break in it would start a line that can pass for
// one CVErt Ops writes, such as the KEV marker, and a bidirectional override would
// reorder the text that follows it.
func ReplaceHidden(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			return ' '
		}
		return r
	}, s)
}
