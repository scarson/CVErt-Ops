// ABOUTME: Renders alert, resolution and digest deliveries as Microsoft Teams Adaptive Cards of at most 10 CVEs each.
// ABOUTME: Feed text goes only into text runs, which do not read Markdown, with link syntax broken in case a client does.
package notify

import (
	"fmt"
	"strings"

	"github.com/scarson/cvert-ops/internal/textclean"
)

// teamsCVEsPerMessage is the most CVEs one Teams message lists. With the text limits
// below, the largest message is under 25,000 bytes in UTF-8 and in UTF-16, which leaves
// room for what the workflow adds before the 28 KB limit of the step that posts the
// card. A card over the limit fails inside the workflow after the request was accepted,
// so CVErt Ops would not see it.
const teamsCVEsPerMessage = 10

// teamsDigestCVECap is the most CVEs a digest shows in Teams, like the email. The
// hundreds a digest payload can list would take minutes to post at the pace Teams allows.
const teamsDigestCVECap = 25

// Limits on the text of a card, measured with teamsRuneLen. teamsHeadingMaxLen includes
// the count after the rule or report name.
const (
	teamsHeadingMaxLen     = 150
	teamsIDMaxLen          = 64
	teamsSeverityMaxLen    = 32
	teamsReasonMaxLen      = 100
	teamsDescriptionMaxLen = 200
)

// teamsMatchedItemsMaxLen is the limit on the text of a CVE's matched packages. A CVE with such
// a text has no reason, and its description is cut further, so that all three together take no
// more room than a reason and a full description.
const teamsMatchedItemsMaxLen = matchedItemsMinRoom

// teamsBaseURLMaxLen is the longest base URL, in bytes after encoding, that CVE IDs are
// linked to. Every CVE of a message repeats it.
const teamsBaseURLMaxLen = 200

// teamsLinkTargetEncoder percent-encodes the characters of a base URL that would end
// the target of a Markdown link early.
var teamsLinkTargetEncoder = strings.NewReplacer("(", "%28", ")", "%29", " ", "%20")

// teamsLinkBreaker puts a space inside the "](" of a titled Markdown link.
var teamsLinkBreaker = strings.NewReplacer("](", "] (")

// teamsPlainText returns untrusted text, on one line already, as a text run shows it:
// cut to maxLen, and with no titled Markdown link in it. A text run does not read
// Markdown by its definition, but Teams on iOS and on tablets has rendered it there
// (https://techcommunity.microsoft.com/discussions/teamsdeveloper/teams-adaptive-card-textrun-is-rendering-markdown/4079224),
// and a titled link hides where it goes.
func teamsPlainText(s string, maxLen int) string {
	return cutText(teamsLinkBreaker.Replace(s), maxLen, teamsRuneLen)
}

// teamsOneLine returns untrusted text on one line, with no titled Markdown link in it.
func teamsOneLine(s string) string {
	return teamsLinkBreaker.Replace(textclean.OneLine(s))
}

// teamsMessage is the JSON body a Teams workflow reads: a message with one card
// attached.
type teamsMessage struct {
	Type        string            `json:"type"`
	Attachments []teamsAttachment `json:"attachments"`
}

// teamsAttachment holds the card. ContentURL is null for a card sent inline.
type teamsAttachment struct {
	ContentType string    `json:"contentType"`
	ContentURL  *string   `json:"contentUrl"`
	Content     teamsCard `json:"content"`
}

// teamsCard is an Adaptive Card. It has no field for msteams.entities: a mention needs
// an entry there, so "<at>name</at>" in feed text is shown as text.
type teamsCard struct {
	Schema  string         `json:"$schema"`
	Type    string         `json:"type"`
	Version string         `json:"version"`
	MSTeams teamsWidth     `json:"msteams"`
	Body    []teamsElement `json:"body"`
}

// teamsWidth is the Teams-specific part of a card.
type teamsWidth struct {
	Width string `json:"width"`
}

// teamsElement is a card element: a RichTextBlock carries Inlines, a Container carries
// Separator and Items, and a TextBlock carries Text, Weight and Wrap. Teams reads the
// text of a TextBlock as Markdown, so only a linked CVE ID (teamsCVEID) is one.
type teamsElement struct {
	Type      string         `json:"type"`
	Separator bool           `json:"separator,omitempty"`
	Items     []teamsElement `json:"items,omitempty"`
	Inlines   []teamsTextRun `json:"inlines,omitempty"`
	Text      string         `json:"text,omitempty"`
	Weight    string         `json:"weight,omitempty"`
	Wrap      bool           `json:"wrap,omitempty"`
}

// teamsTextRun is a piece of text in a RichTextBlock, which does not read Markdown.
type teamsTextRun struct {
	Type     string `json:"type"`
	Text     string `json:"text"`
	Weight   string `json:"weight,omitempty"`
	Size     string `json:"size,omitempty"`
	Color    string `json:"color,omitempty"`
	IsSubtle bool   `json:"isSubtle,omitempty"`
}

// teamsText returns a RichTextBlock of runs.
func teamsText(runs ...teamsTextRun) teamsElement {
	for i := range runs {
		runs[i].Type = "TextRun"
	}
	return teamsElement{Type: "RichTextBlock", Inlines: runs}
}

// teamsMessages renders a delivery's stored payload as Teams messages, returning the
// JSON body of each in send order. Its arguments and errors are those of slackMessages,
// and like there the same payload always gives the same messages. A digest shows the
// first teamsDigestCVECap CVEs of its payload; alerts and resolutions show every CVE.
func teamsMessages(kind string, payload []byte, title, baseURL string) ([][]byte, error) {
	content, err := parseMessageContent(kind, payload)
	if err != nil {
		return nil, fmt.Errorf("teams: %w", err)
	}
	cves := content.cves
	if kind == "digest" {
		cves = cves[:min(len(cves), teamsDigestCVECap)]
	}
	linkBase := teamsLinkBase(baseURL)
	name := teamsPlainText(messageTitle(title), teamsHeadingMaxLen-len(content.headingSuffix))
	heading := teamsText(teamsTextRun{Text: name + content.headingSuffix, Weight: "Bolder", Size: "Large"})

	n := max(1, (len(cves)+teamsCVEsPerMessage-1)/teamsCVEsPerMessage)
	bodies := make([][]byte, 0, n)
	for k := range n {
		elements := []teamsElement{heading}
		if k == 0 && content.introText != "" {
			elements = append(elements, teamsText(teamsTextRun{Text: content.introText}))
		}
		start := k * teamsCVEsPerMessage
		for _, item := range cves[start:min(start+teamsCVEsPerMessage, len(cves))] {
			elements = append(elements, teamsCVE(item, linkBase))
		}
		if content.emptyText != "" {
			elements = append(elements, teamsText(teamsTextRun{Text: content.emptyText}))
		}
		if n > 1 {
			elements = append(elements, teamsText(teamsTextRun{Text: messageNumberText(k+1, n), IsSubtle: true}))
		}
		if notShown := notShownText(content.total, len(cves)); k == n-1 && notShown != "" {
			elements = append(elements, teamsText(teamsTextRun{Text: notShown, IsSubtle: true}))
		}
		body, err := encodeTeamsCard(elements)
		if err != nil {
			return nil, err
		}
		bodies = append(bodies, body)
	}
	return bodies, nil
}

// encodeTeamsCard returns the JSON body of a message with one card of elements. The
// card is version 1.2, the first with RichTextBlock.
func encodeTeamsCard(elements []teamsElement) ([]byte, error) {
	body, err := encodeMessage(teamsMessage{
		Type: "message",
		Attachments: []teamsAttachment{{
			ContentType: "application/vnd.microsoft.card.adaptive",
			Content: teamsCard{
				Schema:  "http://adaptivecards.io/schemas/adaptive-card.json",
				Type:    "AdaptiveCard",
				Version: "1.2",
				MSTeams: teamsWidth{Width: "Full"},
				Body:    elements,
			},
		}},
	})
	if err != nil {
		return nil, fmt.Errorf("teams: %w", err)
	}
	return body, nil
}

// teamsCVE returns the container of one CVE: the ID, a line of severity, scores and
// markers, the reason when not empty, the packages with a version that it matches, and the description. Each text is on one labelled
// line, so feed text cannot start a line that imitates one CVErt Ops writes.
func teamsCVE(item resolutionSnapshot, linkBase string) teamsElement {
	details := []teamsTextRun{teamsSeverity(item.Severity)}
	if rest := cveDetails(item.cveSnapshot, "CISA KEV"); len(rest) > 0 {
		details = append(details, teamsTextRun{Text: " | " + strings.Join(rest, " | ")})
	}
	items := []teamsElement{teamsCVEID(item.CVEID, linkBase), teamsText(details...)}
	if item.Reason != "" {
		reason := teamsPlainText(textclean.ReplaceHidden(item.Reason), teamsReasonMaxLen)
		items = append(items, teamsText(teamsTextRun{Text: "Reason: " + reason}))
	}
	descriptionMaxLen := teamsDescriptionMaxLen
	if matched := matchedItemsText(item.MatchedPackages, teamsMatchedItemsMaxLen, teamsRuneLen, teamsOneLine); matched != "" {
		items = append(items, teamsText(teamsTextRun{Text: matchedItemsLabel + matched}))
		descriptionMaxLen -= teamsMatchedItemsMaxLen - teamsReasonMaxLen
	}
	if desc := textclean.OneLine(item.Description); desc != "" {
		desc = teamsPlainText(desc, descriptionMaxLen)
		items = append(items, teamsText(teamsTextRun{Text: "Description: " + desc}))
	}
	return teamsElement{Type: "Container", Separator: true, Items: items}
}

// teamsLinkBase returns baseURL ready to start a CVE's link target, or "" when CVE IDs
// are not to be linked: it is empty or longer than teamsBaseURLMaxLen.
func teamsLinkBase(baseURL string) string {
	base := teamsLinkTargetEncoder.Replace(strings.TrimRight(baseURL, "/"))
	if len(base) > teamsBaseURLMaxLen {
		return ""
	}
	return base
}

// teamsCVEID returns the bold CVE ID, linked to its page under linkBase when linkBase is
// set and the ID matches linkableCVEID. Any other ID is a text run on one line; an empty
// one reads "(no ID)".
func teamsCVEID(id, linkBase string) teamsElement {
	if linkBase != "" && linkableCVEID.MatchString(id) {
		return teamsElement{
			Type:   "TextBlock",
			Text:   "[" + id + "](" + cveDetailURL(linkBase, id) + ")",
			Weight: "Bolder",
			Wrap:   true,
		}
	}
	label := strings.TrimSpace(textclean.ReplaceHidden(id))
	if label == "" {
		label = "(no ID)"
	}
	return teamsText(teamsTextRun{Text: teamsPlainText(label, teamsIDMaxLen), Weight: "Bolder"})
}

// teamsSeverity returns a severity's label and colour, compared case-insensitively
// because feeds send mixed case. A missing or blank severity reads "Unknown". An
// unrecognised one is shown as sent, without a colour.
func teamsSeverity(sev *string) teamsTextRun {
	label := ""
	if sev != nil {
		label = strings.TrimSpace(textclean.ReplaceHidden(*sev))
	}
	run := teamsTextRun{Weight: "Bolder"}
	switch strings.ToLower(label) {
	case "":
		run.Text = "Unknown"
	case "critical":
		run.Text, run.Color = "Critical", "Attention"
	case "high":
		run.Text, run.Color = "High", "Attention"
	case "medium":
		run.Text, run.Color = "Medium", "Warning"
	case "low":
		run.Text, run.Color = "Low", "Good"
	default:
		run.Text = teamsPlainText(label, teamsSeverityMaxLen)
	}
	return run
}

// teamsRuneLen returns the UTF-16 code units r takes in a message's JSON text. '"' and
// '\' are escaped with a backslash. The characters JSON escapes at greater length are
// control characters and line separators, which textclean.ReplaceHidden removes.
func teamsRuneLen(r rune) int {
	if r == '"' || r == '\\' {
		return 2
	}
	return utf16RuneLen(r)
}

// TeamsTestMessage returns the body of the Teams message the channel test endpoint
// sends: a card with one text and no feed text.
func TeamsTestMessage() []byte {
	body, err := encodeTeamsCard([]teamsElement{teamsText(teamsTextRun{Text: testNotificationText})})
	if err != nil {
		// A message of fixed strings always encodes.
		panic(err)
	}
	return body
}
