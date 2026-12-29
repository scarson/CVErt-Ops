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
	abbreviation = regexp.MustCompile(`(?i)\b(e\.g|i\.e)\.`)
	sentenceEnd  = regexp.MustCompile(`[.!?]\s+|\n[ \t]*\r?\n`)
	noOthers     = regexp.MustCompile(`(?i)\bno\s+(?:other|previous|prior|earlier|older)\b`)
	unsupported  = regexp.MustCompile(`(?i)` + support)
	statement    = regexp.MustCompile(`(?i)` +
		earlier + `.{0,160}?` + releases + `.{0,120}?` + assessment + `|` +
		releases + `.{0,60}?` + support + `.{0,60}?` + assessment)
	possibleImpact = regexp.MustCompile(`(?i)` + earlier + `.{0,80}?` + releases +
		`.{0,60}?\b(?:may|might|could|are|is|likely|probably)\s+(?:also\s+)?(?:be\s+)?(?:also\s+)?(?:likely\s+)?(?:affected|vulnerable|impacted)\b`)
	priorTo   = regexp.MustCompile(`(?i)\bprior to\b`)
	exclusion = regexp.MustCompile(`(?i)\b(?:are|is) not (?:affected|vulnerable|impacted)\b`)
)

// "Prior to" names a range end. An explicit exclusion separates its subject
// from a later clause that may describe a different release as vulnerable.
func warnsOfImpact(sentence string) bool {
	if !possibleImpact.MatchString(sentence) {
		return false
	}
	for _, clause := range exclusion.Split(sentence, -1) {
		if possibleImpact.MatchString(priorTo.ReplaceAllString(clause, "before")) {
			return true
		}
	}
	return false
}

// versionStatement examines at most 64 KiB of each untrusted field. A period
// inside a version number or a soft line break does not end a sentence.
// A blank line separates paragraphs even without punctuation.
func versionStatement(text string) string {
	text = text[:min(len(text), 64<<10)]
	// Examples and clarifications can introduce a release number mid-sentence.
	text = abbreviation.ReplaceAllString(text, "$1")
	kind := ""
	for len(text) > 0 {
		sentence := text
		if end := sentenceEnd.FindStringIndex(text); end != nil {
			sentence, text = text[:end[0]], text[end[1]:]
		} else {
			text = ""
		}
		// A soft wrap can split a phrase such as "out of support".
		sentence = strings.Join(strings.Fields(sentence), " ")
		// This sentence in addressable advisories concerns the Ruby runtime.
		if strings.EqualFold(strings.TrimSuffix(sentence, "."), "Earlier TruffleRuby versions were not tested") {
			continue
		}
		if !statement.MatchString(sentence) && !warnsOfImpact(sentence) {
			continue
		}
		if noOthers.MatchString(sentence) {
			continue
		}
		if !unsupported.MatchString(sentence) {
			return otherVersions
		}
		kind = unsupportedVersions
	}
	return kind
}
