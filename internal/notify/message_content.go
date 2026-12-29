// ABOUTME: What an alert, resolution or digest message says, read from a delivery's stored payload.
// ABOUTME: Holds the wording, text cleaning and length limits the Slack and Teams renderers share.
package notify

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode/utf16"

	"github.com/scarson/cvert-ops/internal/check"
	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/textclean"
)

// testNotificationText is the text of the message the channel test endpoint sends.
const testNotificationText = "Test notification from CVErt Ops"

// ellipsis ends text that was cut to fit a limit.
const ellipsis = "…"

// linkableCVEID matches the CVE IDs that are linked to their page in the CVErt Ops UI.
// Any other ID is shown as plain text, so feed text never reaches a link target. A
// linked ID is not cut like plain text, so the sequence number is bounded at 19 digits:
// that bounds the length of the ID and therefore of the link.
var linkableCVEID = regexp.MustCompile(`^CVE-\d{4}-\d{4,19}$`)

// messageContent is what the messages of one delivery say, before a webhook format
// renders it.
type messageContent struct {
	// headingSuffix follows the rule or report name in the heading.
	headingSuffix string
	// cves are the CVEs the payload lists. Reason is empty except in a resolution.
	cves []resolutionSnapshot
	// total is the number of CVEs the delivery is about. A digest's payload can list
	// fewer.
	total int
	// introText is a line below the heading of the first message, unless empty.
	introText string
	// emptyText is shown in place of the CVEs when not empty.
	emptyText string
}

// parseMessageContent reads a delivery's stored payload. kind is the delivery kind:
// "alert" and kindResolution payloads are arrays of cveSnapshot and resolutionSnapshot,
// "digest" payloads are a digestPayload. An unknown kind or a payload that does not
// parse is an error.
func parseMessageContent(kind string, payload []byte) (messageContent, error) {
	switch kind {
	case "alert":
		var snaps []cveSnapshot
		if err := json.Unmarshal(payload, &snaps); err != nil {
			return messageContent{}, fmt.Errorf("parse alert payload: %w", err)
		}
		return messageContent{
			headingSuffix: fmt.Sprintf(": %d new CVE(s)", len(snaps)),
			cves:          withoutReasons(snaps),
			total:         len(snaps),
		}, nil
	case kindResolution:
		var items []resolutionSnapshot
		if err := json.Unmarshal(payload, &items); err != nil {
			return messageContent{}, fmt.Errorf("parse resolution payload: %w", err)
		}
		return messageContent{
			headingSuffix: fmt.Sprintf(": %d CVE(s) resolved", len(items)),
			cves:          items,
			total:         len(items),
		}, nil
	case "digest":
		var digest *digestPayload
		if err := json.Unmarshal(payload, &digest); err != nil {
			return messageContent{}, fmt.Errorf("parse digest payload: %w", err)
		}
		if digest == nil {
			return messageContent{}, errors.New("digest payload is null")
		}
		// The count comes from total_count, never from the array, which the digest
		// query limits (implementation-pitfalls.md NOTIFY-23).
		content := messageContent{
			headingSuffix: fmt.Sprintf(": %d CVE(s)", digest.TotalCount),
			cves:          withoutReasons(digest.CVEs),
			total:         digest.TotalCount,
			introText:     digestDeletedText(digest.DeletedWatchlists),
		}
		if digest.TotalCount == 0 && len(digest.CVEs) == 0 {
			content.emptyText = digestEmptyText(digest.Scope)
		}
		return content, nil
	default:
		return messageContent{}, fmt.Errorf("unsupported delivery kind %q", kind)
	}
}

// withoutReasons returns snaps as resolutionSnapshots with no reason.
func withoutReasons(snaps []cveSnapshot) []resolutionSnapshot {
	items := make([]resolutionSnapshot, len(snaps))
	for i, s := range snaps {
		items[i].cveSnapshot = s
	}
	return items
}

// messageTitle returns the rule or report name as a heading shows it, on one line. A
// blank name reads "CVErt Ops".
func messageTitle(name string) string {
	name = strings.TrimSpace(textclean.ReplaceHidden(name))
	if name == "" {
		return "CVErt Ops"
	}
	return name
}

// cveDetails returns a CVE's scores and markers in the order messages show them after
// its severity. kevMarker is the format's marker for CISA KEV.
func cveDetails(s cveSnapshot, kevMarker string) []string {
	var details []string
	if s.CVSSV3Score != nil {
		details = append(details, fmt.Sprintf("CVSS v3: %.1f", *s.CVSSV3Score))
	}
	if s.EPSSScore != nil {
		details = append(details, fmt.Sprintf("EPSS: %.2f%%", *s.EPSSScore*100))
	}
	if s.ExploitAvail {
		details = append(details, "EXPLOIT AVAILABLE")
	}
	if s.InCISAKEV {
		details = append(details, kevMarker)
	}
	return details
}

// matchedItemsLabel starts the line that names a CVE's matched packages.
const matchedItemsLabel = "Matched items: "

// matchedItemsShown is the most packages a message names for one CVE.
const matchedItemsShown = 3

// Limits on the parts of a matched package's text, measured as the format measures length. One
// package takes at most 140, and the count of the others 16.
const (
	matchedEcosystemMaxLen = 16
	matchedNameMaxLen      = 60
	matchedVersionMaxLen   = 24
	matchedItemsMinRoom    = 160
)

// matchedItemsText names the first packages with a version that match a CVE, each with its fix
// or a mark when the match is not confirmed, and says how many more there are. It returns ""
// when there is none. The text is on one line, not encoded, and its length measured with runeLen
// is at most maxLen, which must be at least matchedItemsMinRoom. clean makes a name or version
// safe for the format, on one line.
//
// A name or version that holds more than the usual characters stands in quotation marks: a
// version such as "1 (fixed in 9)" must not read as a fix that CVErt Ops names.
func matchedItemsText(m store.MatchedPackages, maxLen int, runeLen func(rune) int, clean func(string) string) string {
	part := func(s string, maxLen int) string {
		s = clean(s)
		if s != "" && !strings.ContainsFunc(s, needsQuotes) {
			return cutText(s, maxLen, runeLen)
		}
		return `"` + cutText(strings.ReplaceAll(s, `"`, "'"), maxLen-2*runeLen('"'), runeLen) + `"`
	}
	var items []string
	for _, p := range m.Packages[:min(len(m.Packages), matchedItemsShown)] {
		item := part(p.Ecosystem, matchedEcosystemMaxLen) + "/" + part(p.PackageName, matchedNameMaxLen) + " " + part(p.Version, matchedVersionMaxLen)
		switch {
		case p.Verdict == check.VerdictCannotEvaluate && p.Reason == check.ReasonVersionNotAssessed:
			item += " (version not assessed)"
		case p.Verdict == check.VerdictCannotEvaluate:
			item += " (not confirmed)"
		case p.FixedVersion != "":
			item += " (fixed in " + part(p.FixedVersion, matchedVersionMaxLen) + ")"
		}
		items = append(items, item)
	}
	// The most packages that fit with the count of the others. The first always does.
	for shown := len(items); shown > 0; shown-- {
		text := strings.Join(items[:shown], ", ")
		if more := max(m.Total, len(m.Packages)) - shown; more > 0 {
			text += fmt.Sprintf(" and %d more", more)
		}
		if shown == 1 || textLen(text, runeLen) <= maxLen {
			return text
		}
	}
	return ""
}

// needsQuotes reports whether r is a character that matchedItemsText puts between the parts of
// its text, or one outside printable ASCII, which can look like one of those.
func needsQuotes(r rune) bool {
	return r <= ' ' || r > '~' || strings.ContainsRune(`,()"`, r)
}

// notShownText returns the line that says how many of total CVEs are not among the
// listed ones, or "" when all are.
func notShownText(total, listed int) string {
	switch {
	case total <= listed:
		return ""
	case listed == 0:
		return fmt.Sprintf("%d CVEs not shown", total)
	default:
		return fmt.Sprintf("and %d more CVEs not shown", total-listed)
	}
}

// messageNumberText returns the line that numbers message k of n, counted from 1.
func messageNumberText(k, n int) string {
	return fmt.Sprintf("Message %d of %d", k, n)
}

// utf16RuneLen returns the number of UTF-16 code units of r: 2 for a rune outside the
// Basic Multilingual Plane, otherwise 1.
func utf16RuneLen(r rune) int {
	return max(utf16.RuneLen(r), 1)
}

// textLen returns the sum of runeLen over the runes of s.
func textLen(s string, runeLen func(rune) int) int {
	n := 0
	for _, r := range s {
		n += runeLen(r)
	}
	return n
}

// cutText returns s when its length is at most maxLen; otherwise the longest prefix of
// whole runes that leaves room for ellipsis, followed by it. Lengths are measured with
// runeLen, the length a rune takes once the format has encoded it. The result is not
// encoded.
func cutText(s string, maxLen int, runeLen func(rune) int) string {
	if textLen(s, runeLen) <= maxLen {
		return s
	}
	room := maxLen - textLen(ellipsis, runeLen)
	n := 0
	for i, r := range s {
		n += runeLen(r)
		if n > room {
			return s[:i] + ellipsis
		}
	}
	return s
}

// encodeMessage encodes msg without Go's HTML escaping of '<', '>' and '&', so the body
// holds the text exactly as the receiver reads it.
func encodeMessage(msg any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(msg); err != nil {
		return nil, fmt.Errorf("encode message: %w", err)
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}
