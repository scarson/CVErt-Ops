// ABOUTME: Renders alert, resolution and digest deliveries as Slack Block Kit messages of at most 20 CVEs each.
// ABOUTME: Feed text is kept to its lines, cut by runes and escaped for Slack mrkdwn, so it cannot add mentions, links or markers.
package notify

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf16"
)

// slackCVEsPerMessage is the most CVEs one Slack message lists (PLAN.md §11.3, Slack
// Block Kit message chunking: 20 CVEs per message). With a section and a divider per
// CVE, a message stays under Slack's 50-block limit.
const slackCVEsPerMessage = 20

// Slack's limits on text (Block Kit reference: header and section blocks), measured
// with slackLen.
const (
	slackHeaderMaxLen = 150
	slackTextMaxLen   = 3000
)

// Rune limits on feed text in a CVE's section, applied before escaping. Escaping turns
// one rune into at most five characters, so a section built within these limits stays
// under slackTextMaxLen.
const (
	slackDescriptionMaxRunes = 300
	slackIDMaxRunes          = 64
	slackSeverityMaxRunes    = 32
	slackReasonMaxRunes      = 100
)

// slackEllipsis ends text that was cut to fit a limit.
const slackEllipsis = "…"

// slackTestNotification is the text of the message the channel test endpoint sends.
const slackTestNotification = "Test notification from CVErt Ops"

// slackLinkableCVEID matches the CVE IDs that are linked to their page in the CVErt Ops
// UI. Any other ID is shown as plain text, so feed text never reaches a link target. A
// linked ID is not cut like plain text, so the sequence number is bounded at 19 digits:
// that bounds the length of the ID and therefore of the link.
var slackLinkableCVEID = regexp.MustCompile(`^CVE-\d{4}-\d{4,19}$`)

// slackLinkTargetEncoder percent-encodes the characters of a base URL that would end a
// Slack link target early: '|' starts the link text and a space ends the URL.
var slackLinkTargetEncoder = strings.NewReplacer("|", "%7C", " ", "%20")

// slackMessage is the JSON body of one Slack incoming-webhook message. Text is the
// fallback Slack shows in notifications.
type slackMessage struct {
	Text   string       `json:"text"`
	Blocks []slackBlock `json:"blocks"`
}

// slackBlock is a Block Kit block: header and section blocks carry Text, context blocks
// carry Elements, and divider blocks carry neither.
type slackBlock struct {
	Type     string      `json:"type"`
	Text     *slackText  `json:"text,omitempty"`
	Elements []slackText `json:"elements,omitempty"`
}

// slackText is a Block Kit text object. Verbatim mrkdwn is not preprocessed by Slack:
// URLs are not turned into links and mentions such as @here are not parsed.
type slackText struct {
	Type     string `json:"type"`
	Text     string `json:"text"`
	Verbatim bool   `json:"verbatim,omitempty"`
}

// slackMrkdwn returns a verbatim mrkdwn text object. Text from feeds must already be
// escaped with slackEscape.
func slackMrkdwn(text string) *slackText {
	return &slackText{Type: "mrkdwn", Text: text, Verbatim: true}
}

// slackMessages renders a delivery's stored payload as Slack messages, returning the
// JSON body of each in send order. kind is the delivery kind: "alert" and
// kindResolution payloads are arrays of cveSnapshot and resolutionSnapshot, "digest"
// payloads are a digestPayload. title is the rule name (alert, resolution) or report
// name (digest). baseURL is the CVErt Ops external URL; when empty, CVE IDs are not
// linked. The same payload always gives the same messages, so a retry that resumes
// after the messages already sent sends the rest of the same split. An unknown kind
// or a payload that does not parse is an error.
func slackMessages(kind string, payload []byte, title, baseURL string) ([][]byte, error) {
	baseURL = strings.TrimRight(baseURL, "/")
	var (
		header, fallback string
		sections         []string
		remainder        string
	)
	switch kind {
	case "alert":
		var snaps []cveSnapshot
		if err := json.Unmarshal(payload, &snaps); err != nil {
			return nil, fmt.Errorf("slack: parse alert payload: %w", err)
		}
		header, fallback = slackHeading(title, fmt.Sprintf(": %d new CVE(s)", len(snaps)))
		for _, s := range snaps {
			sections = append(sections, slackCVESection(s, "", baseURL))
		}
	case kindResolution:
		var items []resolutionSnapshot
		if err := json.Unmarshal(payload, &items); err != nil {
			return nil, fmt.Errorf("slack: parse resolution payload: %w", err)
		}
		header, fallback = slackHeading(title, fmt.Sprintf(": %d CVE(s) resolved", len(items)))
		for _, item := range items {
			sections = append(sections, slackCVESection(item.cveSnapshot, item.Reason, baseURL))
		}
	case "digest":
		var digest *digestPayload
		if err := json.Unmarshal(payload, &digest); err != nil {
			return nil, fmt.Errorf("slack: parse digest payload: %w", err)
		}
		if digest == nil {
			return nil, errors.New("slack: digest payload is null")
		}
		// The count comes from total_count, never from the array, which the digest
		// query limits (implementation-pitfalls.md NOTIFY-23).
		header, fallback = slackHeading(title, fmt.Sprintf(": %d CVE(s)", digest.TotalCount))
		for _, s := range digest.CVEs {
			sections = append(sections, slackCVESection(s, "", baseURL))
		}
		if digest.TotalCount == 0 && len(digest.CVEs) == 0 {
			sections = []string{"No CVEs matched."}
		}
		remainder = slackDigestRemainder(digest.TotalCount, len(digest.CVEs), baseURL)
	default:
		return nil, fmt.Errorf("slack: unsupported delivery kind %q", kind)
	}
	return slackChunks(header, fallback, sections, remainder)
}

// slackChunks splits sections into messages of at most slackCVEsPerMessage sections,
// each starting with a header block of header and, when there is more than one
// message, ending with a "Message k of n" context line. fallback is each message's
// top-level text. remainder, when not empty, is added to the context of the last
// message.
func slackChunks(header, fallback string, sections []string, remainder string) ([][]byte, error) {
	n := max(1, (len(sections)+slackCVEsPerMessage-1)/slackCVEsPerMessage)
	bodies := make([][]byte, 0, n)
	for k := range n {
		start := k * slackCVEsPerMessage
		end := min(start+slackCVEsPerMessage, len(sections))

		msg := slackMessage{
			Text:   fallback,
			Blocks: []slackBlock{{Type: "header", Text: &slackText{Type: "plain_text", Text: header}}},
		}
		for i, section := range sections[start:end] {
			if i > 0 {
				msg.Blocks = append(msg.Blocks, slackBlock{Type: "divider"})
			}
			msg.Blocks = append(msg.Blocks, slackBlock{Type: "section", Text: slackMrkdwn(section)})
		}

		var context []slackText
		if n > 1 {
			msg.Text += fmt.Sprintf(" (message %d of %d)", k+1, n)
			context = append(context, *slackMrkdwn(fmt.Sprintf("Message %d of %d", k+1, n)))
		}
		if k == n-1 && remainder != "" {
			context = append(context, *slackMrkdwn(remainder))
		}
		if len(context) > 0 {
			msg.Blocks = append(msg.Blocks, slackBlock{Type: "context", Elements: context})
		}

		body, err := marshalSlackMessage(msg)
		if err != nil {
			return nil, err
		}
		bodies = append(bodies, body)
	}
	return bodies, nil
}

// marshalSlackMessage encodes msg without Go's HTML escaping of '<', '>' and '&', so
// the body holds the text exactly as Slack reads it.
func marshalSlackMessage(msg slackMessage) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(msg); err != nil {
		return nil, fmt.Errorf("slack: encode message: %w", err)
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// slackHeading returns the header text and the fallback text for title followed by
// suffix. The title is put on one line and cut so the header fits Slack's header
// limit, measured on its escaped form: the header is within the limit whether Slack
// counts the characters as written or escaped. A blank title reads "CVErt Ops". The
// header block is plain_text, in which Slack renders no mentions or links, so it
// holds the title as written. The fallback is rendered like mrkdwn, so it holds the
// title escaped. suffix holds no character slackEscape changes.
func slackHeading(title, suffix string) (header, fallback string) {
	title = strings.TrimSpace(replaceHiddenRunes(title))
	if title == "" {
		title = "CVErt Ops"
	}
	title = cutToEscapedSlackLen(title, slackHeaderMaxLen-slackLen(suffix))
	return title + suffix, slackEscape(title) + suffix
}

// slackCVESection returns the mrkdwn text of one CVE's section: the ID (linked when
// baseURL is set and the ID is a CVE ID), a line of severity, scores and markers, the
// reason when not empty, and the description, each on one line. The description is
// flattened to one labelled line so that, like every feed field, it cannot start a
// line of its own that imitates a marker line.
func slackCVESection(s cveSnapshot, reason, baseURL string) string {
	details := []string{slackSeverity(s.Severity)}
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
		details = append(details, ":rotating_light: CISA KEV")
	}
	body := strings.Join(details, " | ")
	if reason != "" {
		body += "\nReason: " + slackEscape(truncateRunes(replaceHiddenRunes(reason), slackReasonMaxRunes, slackEllipsis))
	}
	// Collapsing every run of whitespace also removes the spaces the line breaks left.
	if desc := strings.Join(strings.Fields(replaceHiddenRunes(s.Description)), " "); desc != "" {
		body += "\nDescription: " + slackEscape(truncateRunes(desc, slackDescriptionMaxRunes, slackEllipsis))
	}

	text := slackCVEID(s.CVEID, baseURL) + "\n" + body
	if slackLen(text) > slackTextMaxLen {
		// Only an unusually long base URL gets here; the feed text is already limited.
		text = slackCVEID(s.CVEID, "") + "\n" + body
	}
	return text
}

// slackCVEID returns the bold CVE ID, linked to baseURL/cves/<id> when baseURL is set
// and the ID matches slackLinkableCVEID. Any other ID is put on one line and not
// linked; an empty one reads "(no ID)". An ID that is not a CVE ID is shown in a code
// span, as an unrecognised severity is, so it cannot draw emoji such as the KEV marker
// or end the bold; a backtick, which would end the span, becomes a quote.
func slackCVEID(id, baseURL string) string {
	if baseURL != "" && slackLinkableCVEID.MatchString(id) {
		return "*<" + cveDetailURL(slackLinkTarget(baseURL), id) + "|" + id + ">*"
	}
	label := strings.TrimSpace(replaceHiddenRunes(id))
	if label == "" {
		return "*(no ID)*"
	}
	if slackLinkableCVEID.MatchString(label) {
		return "*" + label + "*"
	}
	label = strings.ReplaceAll(label, "`", "'")
	return "`" + slackEscape(truncateRunes(label, slackIDMaxRunes, slackEllipsis)) + "`"
}

// slackSeverity returns a coloured emoji and a label for a severity, compared
// case-insensitively because feeds send mixed case. A missing or blank severity reads
// "Unknown". An unrecognised one is shown after a white circle in a code span, where
// Slack shows emoji codes and formatting literally, so the value cannot draw a marker
// such as the KEV emoji; a backtick, which would end the span, becomes a quote.
func slackSeverity(sev *string) string {
	if sev == nil {
		return ":white_circle: Unknown"
	}
	label := strings.TrimSpace(replaceHiddenRunes(*sev))
	switch strings.ToLower(label) {
	case "":
		return ":white_circle: Unknown"
	case "critical":
		return ":red_circle: Critical"
	case "high":
		return ":large_orange_circle: High"
	case "medium":
		return ":large_yellow_circle: Medium"
	case "low":
		return ":large_green_circle: Low"
	default:
		label = strings.ReplaceAll(label, "`", "'")
		return ":white_circle: `" + slackEscape(truncateRunes(label, slackSeverityMaxRunes, slackEllipsis)) + "`"
	}
}

// slackDigestRemainder returns the line that says how many matching CVEs a digest
// does not list, or "" when it lists them all. The line links to baseURL when set,
// unless the link would take it over Slack's text limit.
func slackDigestRemainder(total, listed int, baseURL string) string {
	if total <= listed {
		return ""
	}
	text := fmt.Sprintf("and %d more CVEs not shown", total-listed)
	if listed == 0 {
		text = fmt.Sprintf("%d CVEs not shown", total)
	}
	if baseURL != "" {
		linked := text + ". <" + slackLinkTarget(baseURL) + "|View in CVErt Ops>"
		if slackLen(linked) <= slackTextMaxLen {
			text = linked
		}
	}
	return text
}

// slackLinkTarget returns baseURL ready for a Slack link target: '|' and spaces
// percent-encoded, then escaped.
func slackLinkTarget(baseURL string) string {
	return slackEscape(slackLinkTargetEncoder.Replace(baseURL))
}

// slackEscape escapes the three characters Slack reads as control characters in text:
// '&' first, so the entities it adds are not escaped again, then '<' and '>'. Every
// mention, special mention and link in Slack text starts with '<', so escaped text
// cannot add one.
func slackEscape(s string) string {
	s = strings.ReplaceAll(s, "&", "&amp;")
	s = strings.ReplaceAll(s, "<", "&lt;")
	return strings.ReplaceAll(s, ">", "&gt;")
}

// replaceHiddenRunes returns s with a space in place of every control character
// (line breaks included), format character (Unicode Cf: bidirectional overrides and
// isolates, zero-width characters) and line or paragraph separator. Feed text is shown
// on lines CVErt Ops starts: a line break in it would start a line that can pass for
// one CVErt Ops writes, such as the KEV marker, and a bidirectional override would
// reorder the text that follows it.
func replaceHiddenRunes(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			return ' '
		}
		return r
	}, s)
}

// slackLen returns the length of s in UTF-16 code units. That is never less than its
// rune count, so a text within a limit by this measure is within it by either count
// Slack may apply.
func slackLen(s string) int {
	n := 0
	for _, r := range s {
		n += slackRuneLen(r)
	}
	return n
}

// slackRuneLen returns the number of UTF-16 code units of r: 2 for a rune outside the
// Basic Multilingual Plane, otherwise 1.
func slackRuneLen(r rune) int {
	return max(utf16.RuneLen(r), 1)
}

// slackEscapedRuneLen returns slackLen(slackEscape(string(r))): the length r takes
// once escaped.
func slackEscapedRuneLen(r rune) int {
	switch r {
	case '&':
		return len("&amp;")
	case '<', '>':
		return len("&lt;")
	default:
		return slackRuneLen(r)
	}
}

// cutToEscapedSlackLen returns s when slackLen(slackEscape(s)) is at most maxLen;
// otherwise the longest prefix of whole runes whose escaped form leaves room for
// slackEllipsis, followed by it. The result is not escaped. Text cut this way is
// within maxLen whether Slack counts it as written or escaped.
func cutToEscapedSlackLen(s string, maxLen int) string {
	if slackLen(slackEscape(s)) <= maxLen {
		return s
	}
	var b strings.Builder
	n := 0
	for _, r := range s {
		if n+slackEscapedRuneLen(r) > maxLen-slackLen(slackEllipsis) {
			break
		}
		b.WriteRune(r)
		n += slackEscapedRuneLen(r)
	}
	b.WriteString(slackEllipsis)
	return b.String()
}

// SlackTestMessage returns the body of the Slack message the channel test endpoint
// sends: a fallback text and one section block, with no feed text.
func SlackTestMessage() []byte {
	body, err := marshalSlackMessage(slackMessage{
		Text:   slackTestNotification,
		Blocks: []slackBlock{{Type: "section", Text: slackMrkdwn(slackTestNotification)}},
	})
	if err != nil {
		// A message of fixed strings always encodes.
		panic(err)
	}
	return body
}
