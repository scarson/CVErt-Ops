// ABOUTME: Renders alert, resolution and digest deliveries as Slack Block Kit messages of at most 20 CVEs each.
// ABOUTME: Feed text is kept to its lines, cut by runes and escaped for Slack mrkdwn, so it cannot add mentions, links or markers.
package notify

import (
	"fmt"
	"strings"

	"github.com/scarson/cvert-ops/internal/textclean"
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

// slackMatchedItemsMaxLen is the limit on the escaped text of a CVE's matched packages. It is
// what a reason can take: no CVE has both.
const slackMatchedItemsMaxLen = 5 * slackReasonMaxRunes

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
// JSON body of each in send order. kind and payload are those parseMessageContent
// reads. title is the rule name (alert, resolution) or report name (digest). baseURL is
// the CVErt Ops external URL; when empty, CVE IDs are not linked. The same payload
// always gives the same messages, so a retry that resumes after the messages already
// sent sends the rest of the same split. An unknown kind or a payload that does not
// parse is an error.
func slackMessages(kind string, payload []byte, title, baseURL string) ([][]byte, error) {
	baseURL = strings.TrimRight(baseURL, "/")
	content, err := parseMessageContent(kind, payload)
	if err != nil {
		return nil, fmt.Errorf("slack: %w", err)
	}
	header, fallback := slackHeading(title, content.headingSuffix)
	sections := make([]string, 0, len(content.cves))
	for _, item := range content.cves {
		sections = append(sections, slackCVESection(item.cveSnapshot, item.Reason, baseURL))
	}
	if content.emptyText != "" {
		sections = []string{content.emptyText}
	}
	remainder := slackDigestRemainder(content.total, len(content.cves), baseURL)
	return slackChunks(header, fallback, content.introText, sections, remainder)
}

// slackChunks splits sections into messages of at most slackCVEsPerMessage sections,
// each starting with a header block of header and, when there is more than one
// message, ending with a "Message k of n" context line. fallback is each message's
// top-level text. intro, when not empty, is a context line below the header of the first
// message, and holds no character slackEscape changes. remainder, when not empty, is
// added to the context of the last message.
func slackChunks(header, fallback, intro string, sections []string, remainder string) ([][]byte, error) {
	n := max(1, (len(sections)+slackCVEsPerMessage-1)/slackCVEsPerMessage)
	bodies := make([][]byte, 0, n)
	for k := range n {
		start := k * slackCVEsPerMessage
		end := min(start+slackCVEsPerMessage, len(sections))

		msg := slackMessage{
			Text:   fallback,
			Blocks: []slackBlock{{Type: "header", Text: &slackText{Type: "plain_text", Text: header}}},
		}
		if k == 0 && intro != "" {
			msg.Blocks = append(msg.Blocks, slackBlock{Type: "context", Elements: []slackText{*slackMrkdwn(intro)}})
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
			context = append(context, *slackMrkdwn(messageNumberText(k+1, n)))
		}
		if k == n-1 && remainder != "" {
			context = append(context, *slackMrkdwn(remainder))
		}
		if len(context) > 0 {
			msg.Blocks = append(msg.Blocks, slackBlock{Type: "context", Elements: context})
		}

		body, err := encodeMessage(msg)
		if err != nil {
			return nil, fmt.Errorf("slack: %w", err)
		}
		bodies = append(bodies, body)
	}
	return bodies, nil
}

// slackHeading returns the header text and the fallback text for title followed by
// suffix. The title is put on one line and cut so the header fits Slack's header
// limit, measured on its escaped form: the header is within the limit whether Slack
// counts the characters as written or escaped. A blank title reads "CVErt Ops". The
// header block is plain_text, in which Slack renders no mentions or links, so it
// holds the title as written. The fallback is rendered like mrkdwn, so it holds the
// title escaped. suffix holds no character slackEscape changes.
func slackHeading(title, suffix string) (header, fallback string) {
	title = cutText(messageTitle(title), slackHeaderMaxLen-slackLen(suffix), slackEscapedRuneLen)
	return title + suffix, slackEscape(title) + suffix
}

// slackCVESection returns the mrkdwn text of one CVE's section: the ID (linked when
// baseURL is set and the ID is a CVE ID), a line of severity, scores and markers, the
// reason when not empty, the packages with a version that it matches, and the description, each on one line. The description is
// flattened to one labelled line so that, like every feed field, it cannot start a
// line of its own that imitates a marker line.
func slackCVESection(s cveSnapshot, reason, baseURL string) string {
	details := append([]string{slackSeverity(s.Severity)}, cveDetails(s, ":rotating_light: CISA KEV")...)
	body := strings.Join(details, " | ")
	if reason != "" {
		body += "\nReason: " + slackEscape(truncateRunes(textclean.ReplaceHidden(reason), slackReasonMaxRunes, ellipsis))
	}
	if matched := matchedItemsText(s.MatchedPackages, slackMatchedItemsMaxLen, slackEscapedRuneLen, textclean.OneLine); matched != "" {
		body += "\n" + matchedItemsLabel + slackEscape(matched)
	}
	if desc := textclean.OneLine(s.Description); desc != "" {
		body += "\nDescription: " + slackEscape(truncateRunes(desc, slackDescriptionMaxRunes, ellipsis))
	}

	text := slackCVEID(s.CVEID, baseURL) + "\n" + body
	if slackLen(text) > slackTextMaxLen {
		// Only an unusually long base URL gets here; the feed text is already limited.
		text = slackCVEID(s.CVEID, "") + "\n" + body
	}
	return text
}

// slackCVEID returns the bold CVE ID, linked to baseURL/cves/<id> when baseURL is set
// and the ID matches linkableCVEID. Any other ID is put on one line and not
// linked; an empty one reads "(no ID)". An ID that is not a CVE ID is shown in a code
// span, as an unrecognised severity is, so it cannot draw emoji such as the KEV marker
// or end the bold; a backtick, which would end the span, becomes a quote.
func slackCVEID(id, baseURL string) string {
	if baseURL != "" && linkableCVEID.MatchString(id) {
		return "*<" + cveDetailURL(slackLinkTarget(baseURL), id) + "|" + id + ">*"
	}
	label := strings.TrimSpace(textclean.ReplaceHidden(id))
	if label == "" {
		return "*(no ID)*"
	}
	if linkableCVEID.MatchString(label) {
		return "*" + label + "*"
	}
	label = strings.ReplaceAll(label, "`", "'")
	return "`" + slackEscape(truncateRunes(label, slackIDMaxRunes, ellipsis)) + "`"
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
	label := strings.TrimSpace(textclean.ReplaceHidden(*sev))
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
		return ":white_circle: `" + slackEscape(truncateRunes(label, slackSeverityMaxRunes, ellipsis)) + "`"
	}
}

// slackDigestRemainder returns the line that says how many matching CVEs a digest
// does not list, or "" when it lists them all. The line links to baseURL when set,
// unless the link would take it over Slack's text limit.
func slackDigestRemainder(total, listed int, baseURL string) string {
	text := notShownText(total, listed)
	if text != "" && baseURL != "" {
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

// slackLen returns the length of s in UTF-16 code units. That is never less than its
// rune count, so a text within a limit by this measure is within it by either count
// Slack may apply.
func slackLen(s string) int {
	return textLen(s, utf16RuneLen)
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
		return utf16RuneLen(r)
	}
}

// SlackTestMessage returns the body of the Slack message the channel test endpoint
// sends: a fallback text and one section block, with no feed text.
func SlackTestMessage() []byte {
	body, err := encodeMessage(slackMessage{
		Text:   testNotificationText,
		Blocks: []slackBlock{{Type: "section", Text: slackMrkdwn(testNotificationText)}},
	})
	if err != nil {
		// A message of fixed strings always encodes.
		panic(err)
	}
	return body
}
