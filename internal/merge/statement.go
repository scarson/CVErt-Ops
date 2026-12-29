// ABOUTME: Reads bounded advisory text for statements about unassessed versions.
// ABOUTME: A statement about other releases takes precedence over one limited to unsupported lines.
package merge

import (
	"regexp"
	"strings"
)

const (
	otherVersions       = "other"
	unsupportedVersions = "unsupported"

	assessment = `\b(?:not|never)\s+(?:been\s+)?(?:evaluated|assessed|tested|investigated|checked|analy[sz]ed)\b`
	releases   = `\b(?:versions?|series|releases?|branch(?:es)?|lines?)\b`
	support    = `\b(?:unsupported|out of support|end[- ]of[- ](?:life|support|technical support|general support)|eol|eots)\b`
	earlier    = `\b(?:earlier|older|other|previous|prior|unsupported|end[- ]of[- ](?:life|support)|eol)\b`
)

var (
	sentenceEnd = regexp.MustCompile(`[.!?]\s+|\n[ \t]*\r?\n`)
	noOthers    = regexp.MustCompile(`(?i)\bno\s+(?:other|previous|prior|earlier|older)\b`)
	unsupported = regexp.MustCompile(`(?i)` + support)
	statement   = regexp.MustCompile(`(?is)` +
		earlier + `.{0,160}?` + releases + `.{0,120}?` + assessment + `|` +
		releases + `.{0,60}?` + support + `.{0,60}?` + assessment + `|` +
		earlier + `.{0,80}?` + releases + `.{0,60}?\b(?:may|might|could|are|is|likely|probably)\s+(?:also\s+)?(?:be\s+)?(?:also\s+)?(?:likely\s+)?(?:affected|vulnerable|impacted)\b`)
)

// versionStatement examines at most 64 KiB of each untrusted field. A period
// inside a version number or a soft line break does not end a sentence.
// A blank line separates paragraphs even without punctuation.
func versionStatement(text string) string {
	text = text[:min(len(text), 64<<10)]
	kind := ""
	for len(text) > 0 {
		sentence := text
		if end := sentenceEnd.FindStringIndex(text); end != nil {
			sentence, text = text[:end[0]], text[end[1]:]
		} else {
			text = ""
		}
		// This sentence in addressable advisories concerns the Ruby runtime.
		if strings.EqualFold(strings.TrimSpace(strings.TrimSuffix(sentence, ".")), "Earlier TruffleRuby versions were not tested") {
			continue
		}
		if !statement.MatchString(sentence) || noOthers.MatchString(sentence) {
			continue
		}
		if !unsupported.MatchString(sentence) {
			return otherVersions
		}
		kind = unsupportedVersions
	}
	return kind
}
