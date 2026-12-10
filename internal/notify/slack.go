// ABOUTME: Renders alert, resolution and digest deliveries as Slack Block Kit messages of at most 20 CVEs each.
// ABOUTME: Feed text is cut by runes and escaped for Slack mrkdwn, so it cannot add mentions or links.
package notify

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"
)

// slackCVEsPerMessage is the most CVEs one Slack message lists (PLAN.md §11.4). With a
// section and a divider per CVE, a message stays under Slack's 50-block limit.
const slackCVEsPerMessage = 20

// Slack's limits on text, in characters (Block Kit reference: header and section blocks).
const (
	slackHeaderMaxRunes  = 150
	slackSectionMaxRunes = 3000
)

// Rune limits on feed text in a CVE's section, applied before escaping. Escaping turns
// one rune into at most five characters, so a section built within these limits stays
// under slackSectionMaxRunes.
const (
	slackDescriptionMaxRunes = 300
	slackIDMaxRunes          = 64
	slackSeverityMaxRunes    = 32
	slackReasonMaxRunes      = 100
)

// slackTestNotification is the text of the message the channel test endpoint sends.
const slackTestNotification = "Test notification from CVErt Ops"

// slackLinkableCVEID matches the CVE IDs that are linked to their page in the CVErt Ops
// UI. Any other ID is shown as plain text, so feed text never reaches a link target.
var slackLinkableCVEID = regexp.MustCompile(`^CVE-\d{4}-\d{4,19}$`)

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
		header    string
		sections  []string
		remainder string
	)
	switch kind {
	case "alert":
		var snaps []cveSnapshot
		if err := json.Unmarshal(payload, &snaps); err != nil {
			return nil, fmt.Errorf("slack: parse alert payload: %w", err)
		}
		header = slackHeader(title, fmt.Sprintf(": %d new CVE(s)", len(snaps)))
		for _, s := range snaps {
			sections = append(sections, slackCVESection(s, "", baseURL))
		}
	case kindResolution:
		var items []resolutionSnapshot
		if err := json.Unmarshal(payload, &items); err != nil {
			return nil, fmt.Errorf("slack: parse resolution payload: %w", err)
		}
		header = slackHeader(title, fmt.Sprintf(": %d CVE(s) resolved", len(items)))
		for _, item := range items {
			sections = append(sections, slackCVESection(item.cveSnapshot, item.Reason, baseURL))
		}
	case "digest":
		var digest digestPayload
		if err := json.Unmarshal(payload, &digest); err != nil {
			return nil, fmt.Errorf("slack: parse digest payload: %w", err)
		}
		// The count comes from total_count, never from the array, which the digest
		// query limits (implementation-pitfalls.md NOTIFY-23).
		header = slackHeader(title, fmt.Sprintf(": %d CVE(s)", digest.TotalCount))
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
	return slackChunks(header, sections, remainder)
}

// slackChunks splits sections into messages of at most slackCVEsPerMessage sections,
// each starting with header and, when there is more than one message, ending with a
// "Message k of n" context line. remainder, when not empty, is added to the context of
// the last message.
func slackChunks(header string, sections []string, remainder string) ([][]byte, error) {
	n := max(1, (len(sections)+slackCVEsPerMessage-1)/slackCVEsPerMessage)
	bodies := make([][]byte, 0, n)
	for k := range n {
		start := k * slackCVEsPerMessage
		end := min(start+slackCVEsPerMessage, len(sections))

		msg := slackMessage{
			Text:   header,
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

// slackHeader returns the escaped header text, title followed by suffix, cutting title
// so the whole stays within Slack's header limit. A blank title reads "CVErt Ops".
func slackHeader(title, suffix string) string {
	if strings.TrimSpace(title) == "" {
		title = "CVErt Ops"
	}
	suffix = slackEscape(suffix)
	return slackEscapeWithin(title, slackHeaderMaxRunes-utf8.RuneCountInString(suffix)) + suffix
}

// slackCVESection returns the mrkdwn text of one CVE's section: the ID (linked when
// baseURL is set and the ID is a CVE ID), a line of severity, scores and markers, the
// reason when not empty, and the description.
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
		body += "\nReason: " + slackEscape(truncateRunes(reason, slackReasonMaxRunes))
	}
	if s.Description != "" {
		body += "\n" + slackEscape(truncateRunes(s.Description, slackDescriptionMaxRunes))
	}

	text := slackCVEID(s.CVEID, baseURL) + "\n" + body
	if utf8.RuneCountInString(text) > slackSectionMaxRunes {
		// Only an unusually long base URL gets here; the feed text is already limited.
		text = slackCVEID(s.CVEID, "") + "\n" + body
	}
	return text
}

// slackCVEID returns the bold CVE ID, linked to baseURL/cves/<id> when baseURL is set
// and the ID matches slackLinkableCVEID. Any other ID is escaped and not linked.
func slackCVEID(id, baseURL string) string {
	if baseURL != "" && slackLinkableCVEID.MatchString(id) {
		return "*<" + slackEscape(baseURL) + "/cves/" + id + "|" + id + ">*"
	}
	return "*" + slackEscape(truncateRunes(id, slackIDMaxRunes)) + "*"
}

// slackSeverity returns a coloured emoji and a label for a severity, compared
// case-insensitively because feeds send mixed case. An unrecognised severity is shown
// escaped after a white circle; a missing one reads "Unknown".
func slackSeverity(sev *string) string {
	if sev == nil || strings.TrimSpace(*sev) == "" {
		return ":white_circle: Unknown"
	}
	switch strings.ToLower(*sev) {
	case "critical":
		return ":red_circle: Critical"
	case "high":
		return ":large_orange_circle: High"
	case "medium":
		return ":large_yellow_circle: Medium"
	case "low":
		return ":large_green_circle: Low"
	default:
		return ":white_circle: " + slackEscape(truncateRunes(*sev, slackSeverityMaxRunes))
	}
}

// slackDigestRemainder returns the line that says how many matching CVEs a digest
// does not list, linked to baseURL when set, or "" when it lists them all.
func slackDigestRemainder(total, listed int, baseURL string) string {
	if total <= listed {
		return ""
	}
	text := fmt.Sprintf("and %d more CVEs not shown", total-listed)
	if listed == 0 {
		text = fmt.Sprintf("%d CVEs not shown", total)
	}
	if baseURL != "" {
		text += ". <" + slackEscape(baseURL) + "|View in CVErt Ops>"
	}
	return text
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

// slackEscapeWithin returns s escaped, cut at a rune of s when the escaped text is
// longer than maxRunes so that the result, with "…" appended, is at most maxRunes
// runes. An entity is never split.
func slackEscapeWithin(s string, maxRunes int) string {
	escaped := slackEscape(s)
	if utf8.RuneCountInString(escaped) <= maxRunes {
		return escaped
	}
	var b strings.Builder
	n := 0
	for _, r := range s {
		piece := slackEscape(string(r))
		pieceRunes := utf8.RuneCountInString(piece)
		if n+pieceRunes > maxRunes-1 {
			break
		}
		b.WriteString(piece)
		n += pieceRunes
	}
	b.WriteString("…")
	return b.String()
}

// truncateRunes returns s unchanged when it has at most maxRunes runes; otherwise its
// first maxRunes-1 runes followed by "…". It never splits a UTF-8 sequence.
func truncateRunes(s string, maxRunes int) string {
	if utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	count := 0
	for i := range s {
		if count == maxRunes-1 {
			return s[:i] + "…"
		}
		count++
	}
	return s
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
