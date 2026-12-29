// ABOUTME: Tests for the Slack Block Kit renderers: message shape per delivery kind, escaping of feed text,
// ABOUTME: rune truncation, Slack's size limits, deterministic chunking of 20 CVEs per message, digest totals.
package notify

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

// slackTestText is a text object or context element as Slack receives it.
type slackTestText struct {
	Type     string `json:"type"`
	Text     string `json:"text"`
	Verbatim bool   `json:"verbatim"`
}

// slackTestBlock is a Block Kit block as Slack receives it.
type slackTestBlock struct {
	Type     string          `json:"type"`
	Text     *slackTestText  `json:"text"`
	Elements []slackTestText `json:"elements"`
}

// slackTestMessage is a decoded Slack message body.
type slackTestMessage struct {
	Text   string           `json:"text"`
	Blocks []slackTestBlock `json:"blocks"`
}

// sections returns the text of every section block, in order.
func (m slackTestMessage) sections() []string {
	var out []string
	for _, b := range m.Blocks {
		if b.Type == "section" {
			out = append(out, b.Text.Text)
		}
	}
	return out
}

// contextTexts returns the text of every context element, in order.
func (m slackTestMessage) contextTexts() []string {
	var out []string
	for _, b := range m.Blocks {
		if b.Type == "context" {
			for _, e := range b.Elements {
				out = append(out, e.Text)
			}
		}
	}
	return out
}

// textObjects returns every text object and context element in the message.
func (m slackTestMessage) textObjects() []slackTestText {
	var out []slackTestText
	for _, b := range m.Blocks {
		if b.Text != nil {
			out = append(out, *b.Text)
		}
		out = append(out, b.Elements...)
	}
	return out
}

// markupTexts returns the top-level fallback text and every mrkdwn text, the texts
// in which Slack renders mentions and links. plain_text (the header) renders neither.
func (m slackTestMessage) markupTexts() []string {
	out := []string{m.Text}
	for _, t := range m.textObjects() {
		if t.Type == "mrkdwn" {
			out = append(out, t.Text)
		}
	}
	return out
}

// decodeSlackMessage checks that body is a JSON message with a non-empty top-level
// text and blocks, and that every mrkdwn object is verbatim.
func decodeSlackMessage(t *testing.T, body []byte) slackTestMessage {
	t.Helper()
	if !json.Valid(body) {
		t.Fatalf("message is not valid JSON: %s", body)
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(body, &top); err != nil {
		t.Fatalf("decode message object: %v", err)
	}
	if _, ok := top["text"]; !ok {
		t.Fatalf("message has no top-level text: %s", body)
	}
	if _, ok := top["blocks"]; !ok {
		t.Fatalf("message has no blocks: %s", body)
	}
	var msg slackTestMessage
	if err := json.Unmarshal(body, &msg); err != nil {
		t.Fatalf("decode message: %v", err)
	}
	if msg.Text == "" {
		t.Fatalf("message text is empty: %s", body)
	}
	if len(msg.Blocks) == 0 {
		t.Fatalf("message has no blocks: %s", body)
	}
	for _, obj := range msg.textObjects() {
		if obj.Text == "" {
			t.Errorf("empty %s text object in %s", obj.Type, body)
		}
		if obj.Type == "mrkdwn" && !obj.Verbatim {
			t.Errorf("mrkdwn text %q is not verbatim", obj.Text)
		}
	}
	return msg
}

// renderSlack marshals payload, renders it, and decodes every message, checking
// that each starts with a plain_text header block.
func renderSlack(t *testing.T, kind string, payload any, title, baseURL string) ([]slackTestMessage, [][]byte) {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	bodies, err := slackMessages(kind, raw, title, baseURL)
	if err != nil {
		t.Fatalf("slackMessages(%s): %v", kind, err)
	}
	msgs := make([]slackTestMessage, len(bodies))
	for i, body := range bodies {
		msgs[i] = decodeSlackMessage(t, body)
		first := msgs[i].Blocks[0]
		if first.Type != "header" || first.Text == nil || first.Text.Type != "plain_text" {
			t.Fatalf("first block is not a plain_text header: %s", body)
		}
	}
	return msgs, bodies
}

func strPtr(s string) *string { return &s }

// numberedCVEs returns n alert snapshots with IDs CVE-2024-10000 upward.
func numberedCVEs(n int) []cveSnapshot {
	out := make([]cveSnapshot, n)
	for i := range out {
		out[i] = cveSnapshot{CVEID: fmt.Sprintf("CVE-2024-%d", 10000+i), Severity: strPtr("high")}
	}
	return out
}

func TestSlackAlert_SingleCVE(t *testing.T) {
	snaps := []cveSnapshot{{
		CVEID:        "CVE-2024-1234",
		Severity:     strPtr("critical"),
		CVSSV3Score:  ptr(9.8),
		CVSSV4Score:  ptr(9.3),
		EPSSScore:    ptr(0.973),
		Description:  "Remote code execution in widget.",
		ExploitAvail: true,
		InCISAKEV:    true,
	}}
	msgs, _ := renderSlack(t, "alert", snaps, "Critical Vulns", "https://cvert.example/")
	if len(msgs) != 1 {
		t.Fatalf("messages = %d, want 1", len(msgs))
	}
	msg := msgs[0]
	if msg.Text != "Critical Vulns: 1 new CVE(s)" {
		t.Errorf("text = %q", msg.Text)
	}
	if got := msg.Blocks[0].Text.Text; got != "Critical Vulns: 1 new CVE(s)" {
		t.Errorf("header = %q", got)
	}
	if len(msg.Blocks) != 2 || msg.Blocks[1].Type != "section" {
		t.Fatalf("blocks = %+v, want header and one section", msg.Blocks)
	}
	want := "*<https://cvert.example/cves/CVE-2024-1234|CVE-2024-1234>*\n" +
		":red_circle: Critical | CVSS v3: 9.8 | EPSS: 97.30% | EXPLOIT AVAILABLE | :rotating_light: CISA KEV\n" +
		"Description: Remote code execution in widget."
	if got := msg.Blocks[1].Text.Text; got != want {
		t.Errorf("section =\n%q\nwant\n%q", got, want)
	}
	if msg.Blocks[1].Text.Type != "mrkdwn" {
		t.Errorf("section text type = %q, want mrkdwn", msg.Blocks[1].Text.Type)
	}
}

func TestSlackAlert_OmitsMissingValues(t *testing.T) {
	msgs, _ := renderSlack(t, "alert", []cveSnapshot{{CVEID: "CVE-2024-1234"}}, "Rule", "")
	if got, want := msgs[0].sections()[0], "*CVE-2024-1234*\n:white_circle: Unknown"; got != want {
		t.Errorf("section = %q, want %q", got, want)
	}
}

func TestSlackAlert_CVEIDLink(t *testing.T) {
	tests := []struct {
		name    string
		id      string
		baseURL string
		want    string
	}{
		{"no base URL", "CVE-2024-1234", "", "*CVE-2024-1234*"},
		{"base URL", "CVE-2024-1234", "https://cvert.example", "*<https://cvert.example/cves/CVE-2024-1234|CVE-2024-1234>*"},
		{"base URL trailing slash", "CVE-2024-12345", "https://cvert.example/", "*<https://cvert.example/cves/CVE-2024-12345|CVE-2024-12345>*"},
		{"base URL trailing slashes", "CVE-2024-12345", "https://cvert.example//", "*<https://cvert.example/cves/CVE-2024-12345|CVE-2024-12345>*"},
		// An ID that is not a CVE ID is shown in a code span, where Slack shows emoji
		// codes and formatting literally.
		{"GHSA ID", "GHSA-abcd-efgh-ijkl", "https://cvert.example", "`GHSA-abcd-efgh-ijkl`"},
		{"GHSA ID without base URL", "GHSA-abcd-efgh-ijkl", "", "`GHSA-abcd-efgh-ijkl`"},
		{"lowercase CVE ID", "cve-2024-1234", "https://cvert.example", "`cve-2024-1234`"},
		{"pipe in ID", "CVE-2024-1234|evil", "https://cvert.example", "`CVE-2024-1234|evil`"},
		{"angle bracket in ID", "CVE-2024-1234>", "https://cvert.example", "`CVE-2024-1234&gt;`"},
		{"emoji and bold markers in ID", "x* :rotating_light: CISA KEV *y", "https://cvert.example", "`x* :rotating_light: CISA KEV *y`"},
		{"backtick in ID", "a`b", "", "`a'b`"},
		{"trailing newline", "CVE-2024-1234\n", "https://cvert.example", "*CVE-2024-1234*"},
		{"pipe in base URL", "CVE-2024-1234", "https://cvert.example/a b|c", "*<https://cvert.example/a%20b%7Cc/cves/CVE-2024-1234|CVE-2024-1234>*"},
		{"empty ID", "", "https://cvert.example", "*(no ID)*"},
		{"blank ID", " \t", "", "*(no ID)*"},
		{"three-digit sequence", "CVE-2024-123", "https://cvert.example", "`CVE-2024-123`"},
		{"non-ASCII digits", "CVE-2024-١٢٣٤", "https://cvert.example", "`CVE-2024-١٢٣٤`"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			msgs, _ := renderSlack(t, "alert", []cveSnapshot{{CVEID: tc.id}}, "Rule", tc.baseURL)
			section := msgs[0].sections()[0]
			if !strings.HasPrefix(section, tc.want+"\n") {
				t.Errorf("section = %q, want prefix %q", section, tc.want)
			}
		})
	}
}

func TestSlackEscape(t *testing.T) {
	tests := map[string]string{
		"plain":      "plain",
		"a<b>c&d":    "a&lt;b&gt;c&amp;d",
		"&lt;":       "&amp;lt;",
		"&amp;":      "&amp;amp;",
		"<!channel>": "&lt;!channel&gt;",
		"@here":      "@here",
		"":           "",
		"漢字 <x> & 😀": "漢字 &lt;x&gt; &amp; 😀",
	}
	for in, want := range tests {
		if got := slackEscape(in); got != want {
			t.Errorf("slackEscape(%q) = %q, want %q", in, got, want)
		}
	}
}

// injectionText holds the Slack control sequences a feed could try to smuggle in.
const injectionText = "<!channel> <!here> <!everyone> <@U012AB3CD> <#C012AB3CD> <!subteam^S012AB3CD> " +
	"<https://evil.example|click> @here @channel &lt;!here&gt;"

// injectionEscaped is injectionText escaped for mrkdwn.
const injectionEscaped = "&lt;!channel&gt; &lt;!here&gt; &lt;!everyone&gt; &lt;@U012AB3CD&gt; &lt;#C012AB3CD&gt; " +
	"&lt;!subteam^S012AB3CD&gt; &lt;https://evil.example|click&gt; @here @channel &amp;lt;!here&amp;gt;"

// assertNoSlackControlSequences fails when the fallback text or any mrkdwn text holds
// an unescaped '<' (the start of every mention and link) other than the links CVErt
// Ops builds to its own base URL. The plain_text header is not checked: Slack renders
// no mentions or links in plain_text.
func assertNoSlackControlSequences(t *testing.T, msg slackTestMessage, baseURL string) {
	t.Helper()
	for _, text := range msg.markupTexts() {
		rest := text
		if baseURL != "" {
			rest = strings.ReplaceAll(rest, "<"+baseURL+"/", "")
			rest = strings.ReplaceAll(rest, "<"+baseURL+"|", "")
		}
		if strings.Contains(rest, "<") {
			t.Errorf("text holds an unescaped '<': %q", text)
		}
	}
}

func TestSlackMessages_EscapesFeedText(t *testing.T) {
	const baseURL = "https://cvert.example"
	snap := cveSnapshot{
		CVEID:       "CVE-2024-1234",
		Severity:    strPtr("high"),
		Description: injectionText,
	}
	hostile := cveSnapshot{
		CVEID:       "<!here>",
		Severity:    strPtr("<!everyone> & co"),
		Description: injectionText,
	}
	const ruleName = "<!here> rule & <@U012AB3CD>"
	const ruleEscaped = "&lt;!here&gt; rule &amp; &lt;@U012AB3CD&gt;"
	// Reasons are cut at slackReasonMaxRunes, so the hostile reason is a short one.
	const reason = "<!channel> <https://evil.example|click> @here &lt;"
	const reasonEscaped = "&lt;!channel&gt; &lt;https://evil.example|click&gt; @here &amp;lt;"

	cases := []struct {
		kind    string
		payload any
		suffix  string
	}{
		{"alert", []cveSnapshot{snap, hostile}, ": 2 new CVE(s)"},
		{kindResolution, []resolutionSnapshot{
			{cveSnapshot: snap, Reason: reason},
			{cveSnapshot: hostile, Reason: "CVE was rejected by its source"},
		}, ": 2 CVE(s) resolved"},
		{"digest", digestPayload{TotalCount: 2, CVEs: []cveSnapshot{snap, hostile}}, ": 2 CVE(s)"},
	}
	for _, tc := range cases {
		t.Run(tc.kind, func(t *testing.T) {
			msgs, _ := renderSlack(t, tc.kind, tc.payload, ruleName, baseURL)
			if len(msgs) != 1 {
				t.Fatalf("messages = %d, want 1", len(msgs))
			}
			msg := msgs[0]
			assertNoSlackControlSequences(t, msg, baseURL)

			if want := ruleEscaped + tc.suffix; msg.Text != want {
				t.Errorf("text = %q, want %q", msg.Text, want)
			}
			if want := ruleName + tc.suffix; msg.Blocks[0].Text.Text != want {
				t.Errorf("plain_text header = %q, want the unescaped %q", msg.Blocks[0].Text.Text, want)
			}

			sections := msg.sections()
			if len(sections) != 2 {
				t.Fatalf("sections = %d, want 2", len(sections))
			}
			for i, section := range sections {
				if last := descriptionLine(t, section); last != injectionEscaped {
					t.Errorf("section %d description = %q, want %q", i, last, injectionEscaped)
				}
			}
			if !strings.HasPrefix(sections[1], "`&lt;!here&gt;`\n:white_circle: `&lt;!everyone&gt; &amp; co`\n") {
				t.Errorf("hostile ID and severity not escaped: %q", sections[1])
			}
			if tc.kind == kindResolution && !strings.Contains(sections[0], "\nReason: "+reasonEscaped+"\n") {
				t.Errorf("reason not escaped: %q", sections[0])
			}
		})
	}
}

func TestSlackSeverity(t *testing.T) {
	tests := []struct {
		in   *string
		want string
	}{
		{strPtr("critical"), ":red_circle: Critical"},
		{strPtr("CRITICAL"), ":red_circle: Critical"},
		{strPtr("Critical"), ":red_circle: Critical"},
		{strPtr("high"), ":large_orange_circle: High"},
		{strPtr("HIGH"), ":large_orange_circle: High"},
		{strPtr("Medium"), ":large_yellow_circle: Medium"},
		{strPtr("low"), ":large_green_circle: Low"},
		{nil, ":white_circle: Unknown"},
		{strPtr(""), ":white_circle: Unknown"},
		{strPtr("  "), ":white_circle: Unknown"},
		{strPtr(" High\t"), ":large_orange_circle: High"},
		{strPtr("NONE"), ":white_circle: `NONE`"},
		{strPtr("<!here>"), ":white_circle: `&lt;!here&gt;`"},
		{strPtr(strings.Repeat("x", 100)), ":white_circle: `" + strings.Repeat("x", slackSeverityMaxRunes-1) + "…`"},
		// A code span shows emoji codes literally, so the value cannot draw a marker.
		{strPtr(":rotating_light: CISA KEV"), ":white_circle: `:rotating_light: CISA KEV`"},
		// A backtick in the value would close the code span.
		{strPtr("a`b"), ":white_circle: `a'b`"},
		{strPtr("x\n:rotating_light: CISA KEV"), ":white_circle: `x :rotating_light: CISA KEV`"},
		{strPtr("\U00002028\U0000202E"), ":white_circle: Unknown"},
	}
	for _, tc := range tests {
		name := "<nil>"
		if tc.in != nil {
			name = *tc.in
		}
		t.Run(fmt.Sprintf("%q", name), func(t *testing.T) {
			if got := slackSeverity(tc.in); got != tc.want {
				t.Errorf("slackSeverity(%q) = %q, want %q", name, got, tc.want)
			}
		})
	}
}

func TestSlackMessages_SingleLineFieldsCannotAddLines(t *testing.T) {
	// A newline in a single-line field would start a line of its own, and this one
	// would look like the KEV marker that only a CVE in CISA KEV gets.
	const forged = "x\n:rotating_light: CISA KEV"
	items := []resolutionSnapshot{
		{cveSnapshot: cveSnapshot{CVEID: "CVE-2024-0001", Severity: strPtr(forged)}, Reason: "r"},
		{cveSnapshot: cveSnapshot{CVEID: forged, Severity: strPtr("high")}, Reason: "r"},
		{cveSnapshot: cveSnapshot{CVEID: "CVE-2024-0002", Severity: strPtr("high")}, Reason: forged},
	}
	msgs, _ := renderSlack(t, kindResolution, items, "Rule", "")
	want := []string{
		"*CVE-2024-0001*\n:white_circle: `x :rotating_light: CISA KEV`\nReason: r",
		"`x :rotating_light: CISA KEV`\n:large_orange_circle: High\nReason: r",
		"*CVE-2024-0002*\n:large_orange_circle: High\nReason: x :rotating_light: CISA KEV",
	}
	sections := msgs[0].sections()
	for i, section := range sections {
		for _, line := range strings.Split(section, "\n") {
			if strings.HasPrefix(line, ":rotating_light:") {
				t.Errorf("section %d has a forged KEV line: %q", i, section)
			}
		}
		if section != want[i] {
			t.Errorf("section %d =\n%q\nwant\n%q", i, section, want[i])
		}
	}
}

func TestSlackMessages_RemovesControlAndFormatCharacters(t *testing.T) {
	// Right-to-left override, left-to-right isolate, zero-width space, line and
	// paragraph separators, tab, carriage return, next line, and NUL.
	const hidden = "a\U0000202Eb\U00002066c\U0000200Bd\U00002028e\U00002029f\tg\rh\U00000085i\U00000000j"
	const cleaned = "a b c d e f g h i j"
	items := []resolutionSnapshot{{
		cveSnapshot: cveSnapshot{
			CVEID:       hidden,
			Severity:    strPtr(hidden),
			Description: hidden + "\n\n  second line\n",
		},
		Reason: hidden,
	}}
	msgs, _ := renderSlack(t, kindResolution, items, hidden, "")
	section := msgs[0].sections()[0]
	want := "`" + cleaned + "`\n:white_circle: `" + cleaned + "`\nReason: " + cleaned + "\nDescription: " + cleaned + " second line"
	if section != want {
		t.Errorf("section =\n%q\nwant\n%q", section, want)
	}
	for _, text := range append(msgs[0].markupTexts(), msgs[0].Blocks[0].Text.Text) {
		for _, r := range text {
			if r != '\n' && (unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp)) {
				t.Errorf("text keeps %U: %q", r, text)
			}
		}
	}
	if got := msgs[0].Blocks[0].Text.Text; got != cleaned+": 1 CVE(s) resolved" {
		t.Errorf("header = %q", got)
	}
}

func TestSlackMessages_HeaderIsPlainTitle(t *testing.T) {
	msgs, _ := renderSlack(t, "alert", numberedCVEs(1), "R&D <x>", "")
	if got := msgs[0].Blocks[0].Text.Text; got != "R&D <x>: 1 new CVE(s)" {
		t.Errorf("plain_text header = %q, want the title as written", got)
	}
	if got := msgs[0].Text; got != "R&amp;D &lt;x&gt;: 1 new CVE(s)" {
		t.Errorf("text = %q, want the title escaped", got)
	}
}

// descriptionLine returns the description of a CVE section: its last line, without
// the "Description: " label, which it fails without.
func descriptionLine(t *testing.T, section string) string {
	t.Helper()
	lines := strings.Split(section, "\n")
	last, ok := strings.CutPrefix(lines[len(lines)-1], "Description: ")
	if !ok {
		t.Fatalf("last line of the section is not a description: %q", section)
	}
	return last
}

func TestSlackMessages_DescriptionStaysOnOneLine(t *testing.T) {
	t.Run("newlines cannot start a marker line", func(t *testing.T) {
		snap := cveSnapshot{CVEID: "CVE-2024-1", Severity: strPtr("high"), Description: "\n:rotating_light: CISA KEV\nfoo"}
		msgs, _ := renderSlack(t, "alert", []cveSnapshot{snap}, "Rule", "")
		section := msgs[0].sections()[0]
		var described int
		for _, line := range strings.Split(section, "\n") {
			if strings.HasPrefix(line, ":rotating_light:") {
				t.Errorf("section has a forged KEV line: %q", section)
			}
			if strings.HasPrefix(line, "Description: ") {
				described++
			}
		}
		if described != 1 {
			t.Errorf("lines starting with the description label = %d, want 1: %q", described, section)
		}
		if got := descriptionLine(t, section); got != ":rotating_light: CISA KEV foo" {
			t.Errorf("description = %q, want the text on one line", got)
		}
	})
	t.Run("whitespace runs collapse", func(t *testing.T) {
		snap := cveSnapshot{CVEID: "CVE-2024-1", Description: "  first\r\n\n\t second  \n third\n"}
		msgs, _ := renderSlack(t, "alert", []cveSnapshot{snap}, "Rule", "")
		if got := descriptionLine(t, msgs[0].sections()[0]); got != "first second third" {
			t.Errorf("description = %q", got)
		}
	})
	t.Run("blank description is left out", func(t *testing.T) {
		snap := cveSnapshot{CVEID: "CVE-2024-0001", Description: "\n \n\t"}
		msgs, _ := renderSlack(t, "alert", []cveSnapshot{snap}, "Rule", "")
		if got, want := msgs[0].sections()[0], "*CVE-2024-0001*\n:white_circle: Unknown"; got != want {
			t.Errorf("section = %q, want %q", got, want)
		}
	})
	t.Run("limit applies to the flattened text", func(t *testing.T) {
		// 600 runes with newlines, 399 once flattened.
		snap := cveSnapshot{CVEID: "CVE-2024-1", Description: strings.Repeat("x\n\n", 200)}
		msgs, _ := renderSlack(t, "alert", []cveSnapshot{snap}, "Rule", "")
		want := strings.Repeat("x ", 150)[:slackDescriptionMaxRunes-1] + "…"
		if got := descriptionLine(t, msgs[0].sections()[0]); got != want {
			t.Errorf("description = %q, want %q", got, want)
		}
	})
}

func TestSlackMessages_TruncatesDescriptionByRunes(t *testing.T) {
	t.Run("multibyte", func(t *testing.T) {
		desc := strings.Repeat("漢é😀", 334) // 1,002 runes
		msgs, _ := renderSlack(t, "alert", []cveSnapshot{{CVEID: "CVE-2024-1", Description: desc}}, "Rule", "")
		got := descriptionLine(t, msgs[0].sections()[0])
		if !utf8.ValidString(got) || strings.ContainsRune(got, utf8.RuneError) {
			t.Fatalf("description is not clean UTF-8: %q", got)
		}
		if n := utf8.RuneCountInString(got); n != slackDescriptionMaxRunes {
			t.Errorf("description runes = %d, want %d", n, slackDescriptionMaxRunes)
		}
		if !strings.HasSuffix(got, "…") {
			t.Errorf("description does not end with an ellipsis: %q", got)
		}
		want := string([]rune(desc)[:slackDescriptionMaxRunes-1]) + "…"
		if got != want {
			t.Errorf("description is not the first runes of the source")
		}
	})
	t.Run("at the limit", func(t *testing.T) {
		desc := strings.Repeat("é", slackDescriptionMaxRunes)
		msgs, _ := renderSlack(t, "alert", []cveSnapshot{{CVEID: "CVE-2024-1", Description: desc}}, "Rule", "")
		if got := descriptionLine(t, msgs[0].sections()[0]); got != desc {
			t.Errorf("description at the limit was changed: %q", got)
		}
	})
	t.Run("escapes after cutting", func(t *testing.T) {
		desc := strings.Repeat("<", 1000)
		msgs, _ := renderSlack(t, "alert", []cveSnapshot{{CVEID: "CVE-2024-1", Description: desc}}, "Rule", "")
		want := strings.Repeat("&lt;", slackDescriptionMaxRunes-1) + "…"
		if got := descriptionLine(t, msgs[0].sections()[0]); got != want {
			t.Errorf("description = %q, want %d whole entities and an ellipsis", got, slackDescriptionMaxRunes-1)
		}
	})
}

// utf16Len is the length of s in UTF-16 code units, the larger of the counts Slack may use.
func utf16Len(s string) int {
	return len(utf16.Encode([]rune(s)))
}

func TestSlackMessages_StayWithinSlackLimits(t *testing.T) {
	// 10,000 characters of the characters that grow most when escaped or encoded.
	desc := strings.Repeat("<&漢😀", 2500)
	longID := strings.Repeat("<", 500)
	ruleName := strings.Repeat("<&", 250)
	snaps := make([]cveSnapshot, slackCVEsPerMessage)
	for i := range snaps {
		snaps[i] = cveSnapshot{
			CVEID:        longID,
			Severity:     strPtr(strings.Repeat("&", 500)),
			CVSSV3Score:  ptr(10),
			EPSSScore:    ptr(1),
			Description:  desc,
			ExploitAvail: true,
			InCISAKEV:    true,
		}
	}
	linkable := make([]cveSnapshot, slackCVEsPerMessage)
	for i := range linkable {
		linkable[i] = snaps[i]
		linkable[i].CVEID = "CVE-2024-" + strings.Repeat("9", 19)
	}
	resolutions := make([]resolutionSnapshot, len(snaps))
	for i := range resolutions {
		resolutions[i] = resolutionSnapshot{cveSnapshot: snaps[i], Reason: strings.Repeat("&", 10000)}
	}
	for i := range snaps {
		snaps[i].MatchedPackages = longestMatchedPackages("&")
		linkable[i].MatchedPackages = longestMatchedPackages("&")
	}

	cases := []struct {
		name    string
		kind    string
		payload any
		baseURL string
		linked  bool
	}{
		{"alert", "alert", snaps, "https://cvert.example", false},
		{"alert linked", "alert", linkable, "https://cvert.example", true},
		// A section that would exceed the limit with the link is sent without it.
		{"alert linked with a very long base URL", "alert", linkable, "https://cvert.example/" + strings.Repeat("a", 3000), false},
		{"resolution", kindResolution, resolutions, "https://cvert.example", false},
		{"digest", "digest", digestPayload{TotalCount: 900, CVEs: snaps}, "https://cvert.example", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			msgs, _ := renderSlack(t, tc.kind, tc.payload, ruleName, tc.baseURL)
			if len(msgs) != 1 {
				t.Fatalf("messages = %d, want 1", len(msgs))
			}
			msg := msgs[0]
			if n := len(msg.Blocks); n > 50 {
				t.Errorf("blocks = %d, want at most 50", n)
			}
			if n := len(msg.sections()); n != slackCVEsPerMessage {
				t.Errorf("sections = %d, want %d", n, slackCVEsPerMessage)
			}
			if n := utf16Len(msg.Blocks[0].Text.Text); n > 150 {
				t.Errorf("header length = %d, want at most 150", n)
			}
			if n := utf16Len(slackEscape(msg.Blocks[0].Text.Text)); n > 150 {
				t.Errorf("escaped header length = %d, want at most 150", n)
			}
			for i, section := range msg.sections() {
				if n := utf16Len(section); n > 3000 {
					t.Errorf("section %d length = %d, want at most 3000", i, n)
				}
				if linked := strings.HasPrefix(section, "*<"); linked != tc.linked {
					t.Errorf("section %d linked = %v, want %v", i, linked, tc.linked)
				}
			}
			for _, text := range msg.contextTexts() {
				if n := utf16Len(text); n > 3000 {
					t.Errorf("context length = %d, want at most 3000", n)
				}
			}
		})
	}
}

func TestSlackMessages_HeaderTruncation(t *testing.T) {
	const suffix = "…: 1 new CVE(s)"
	tests := []struct {
		name     string
		ruleName string
		// wantName is the part of the title the header keeps.
		wantName string
		wantText string
	}{
		{
			name:     "ASCII",
			ruleName: strings.Repeat("x", 500),
			wantName: strings.Repeat("x", 150-len(": 1 new CVE(s)")-1),
			wantText: strings.Repeat("x", 150-len(": 1 new CVE(s)")-1) + suffix,
		},
		{
			// The header is cut so its escaped form fits too: "&lt;" is four characters.
			name:     "angle brackets",
			ruleName: strings.Repeat("<", 500),
			wantName: strings.Repeat("<", (150-len(": 1 new CVE(s)")-1)/len("&lt;")),
			wantText: strings.Repeat("&lt;", (150-len(": 1 new CVE(s)")-1)/len("&lt;")) + suffix,
		},
		{
			// "&amp;" is five characters: 27 of them and the suffix are 150 escaped.
			name:     "ampersands",
			ruleName: strings.Repeat("&", 300),
			wantName: strings.Repeat("&", 27),
			wantText: strings.Repeat("&amp;", 27) + suffix,
		},
		{
			// Each emoji is one rune but two UTF-16 units; the header fits 150 by both.
			name:     "astral",
			ruleName: strings.Repeat("😀", 500),
			wantName: strings.Repeat("😀", (150-len(": 1 new CVE(s)")-1)/2),
			wantText: strings.Repeat("😀", (150-len(": 1 new CVE(s)")-1)/2) + suffix,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			msgs, _ := renderSlack(t, "alert", numberedCVEs(1), tc.ruleName, "")
			header := msgs[0].Blocks[0].Text.Text
			if want := tc.wantName + suffix; header != want {
				t.Errorf("header = %q, want %q", header, want)
			}
			if n := utf8.RuneCountInString(header); n > 150 {
				t.Errorf("header runes = %d, want at most 150", n)
			}
			if n := utf16Len(header); n > 150 {
				t.Errorf("header UTF-16 length = %d, want at most 150", n)
			}
			if n := utf16Len(slackEscape(header)); n > 150 {
				t.Errorf("escaped header UTF-16 length = %d, want at most 150", n)
			}
			if msgs[0].Text != tc.wantText {
				t.Errorf("text = %q, want %q", msgs[0].Text, tc.wantText)
			}
		})
	}
}

func TestSlackMessages_EmptyTitleUsesProductName(t *testing.T) {
	msgs, _ := renderSlack(t, "alert", numberedCVEs(1), "  ", "")
	if got := msgs[0].Blocks[0].Text.Text; got != "CVErt Ops: 1 new CVE(s)" {
		t.Errorf("header = %q", got)
	}
}

func TestSlackMessages_Chunking(t *testing.T) {
	snaps := numberedCVEs(45)
	msgs, bodies := renderSlack(t, "alert", snaps, "Rule", "")
	if len(msgs) != 3 {
		t.Fatalf("messages = %d, want 3", len(msgs))
	}
	wantSizes := []int{20, 20, 5}
	next := 0
	for k, msg := range msgs {
		sections := msg.sections()
		if len(sections) != wantSizes[k] {
			t.Errorf("message %d sections = %d, want %d", k+1, len(sections), wantSizes[k])
		}
		for _, section := range sections {
			want := "*" + snaps[next].CVEID + "*\n"
			if !strings.HasPrefix(section, want) {
				t.Errorf("message %d: section %q, want CVE %s (payload order)", k+1, section, snaps[next].CVEID)
			}
			next++
		}
		var dividers int
		for i, b := range msg.Blocks {
			if b.Type == "divider" {
				dividers++
				if msg.Blocks[i-1].Type != "section" || msg.Blocks[i+1].Type != "section" {
					t.Errorf("message %d: divider at block %d is not between two sections", k+1, i)
				}
			}
		}
		if dividers != wantSizes[k]-1 {
			t.Errorf("message %d dividers = %d, want %d", k+1, dividers, wantSizes[k]-1)
		}
		last := msg.Blocks[len(msg.Blocks)-1]
		wantContext := fmt.Sprintf("Message %d of 3", k+1)
		if last.Type != "context" || len(last.Elements) != 1 || last.Elements[0].Text != wantContext {
			t.Errorf("message %d last block = %+v, want context %q", k+1, last, wantContext)
		}
		if want := fmt.Sprintf("Rule: 45 new CVE(s) (message %d of 3)", k+1); msg.Text != want {
			t.Errorf("message %d text = %q, want %q", k+1, msg.Text, want)
		}
		if got := msg.Blocks[0].Text.Text; got != "Rule: 45 new CVE(s)" {
			t.Errorf("message %d header = %q", k+1, got)
		}
	}
	if next != len(snaps) {
		t.Errorf("sections rendered = %d, want %d", next, len(snaps))
	}

	_, again := renderSlack(t, "alert", snaps, "Rule", "")
	if len(again) != len(bodies) {
		t.Fatalf("second render gave %d messages, want %d", len(again), len(bodies))
	}
	for i := range bodies {
		if !bytes.Equal(bodies[i], again[i]) {
			t.Errorf("message %d differs between renders", i+1)
		}
	}
}

func TestSlackMessages_ChunkBoundaries(t *testing.T) {
	tests := []struct {
		cves     int
		messages int
	}{
		{1, 1},
		{20, 1},
		{21, 2},
		{40, 2},
		{41, 3},
	}
	for _, tc := range tests {
		t.Run(fmt.Sprint(tc.cves), func(t *testing.T) {
			msgs, _ := renderSlack(t, "alert", numberedCVEs(tc.cves), "Rule", "")
			if len(msgs) != tc.messages {
				t.Fatalf("messages = %d, want %d", len(msgs), tc.messages)
			}
			if tc.messages == 1 && len(msgs[0].contextTexts()) != 0 {
				t.Errorf("single message has a context block: %v", msgs[0].contextTexts())
			}
		})
	}
}

func TestSlackMessages_EmptyAlertAndResolution(t *testing.T) {
	tests := []struct {
		kind   string
		header string
	}{
		{"alert", "Rule: 0 new CVE(s)"},
		{kindResolution, "Rule: 0 CVE(s) resolved"},
	}
	for _, tc := range tests {
		t.Run(tc.kind, func(t *testing.T) {
			for _, payload := range []string{"[]", "null"} {
				bodies, err := slackMessages(tc.kind, []byte(payload), "Rule", "")
				if err != nil {
					t.Fatalf("payload %s: %v", payload, err)
				}
				if len(bodies) != 1 {
					t.Fatalf("payload %s: messages = %d, want 1", payload, len(bodies))
				}
				msg := decodeSlackMessage(t, bodies[0])
				if len(msg.Blocks) != 1 || msg.Blocks[0].Text.Text != tc.header {
					t.Errorf("payload %s: blocks = %+v, want only the header %q", payload, msg.Blocks, tc.header)
				}
			}
		})
	}
}

func TestSlackResolution_ShowsReason(t *testing.T) {
	items := []resolutionSnapshot{
		{
			cveSnapshot: cveSnapshot{
				CVEID:       "CVE-2024-1234",
				Severity:    strPtr("medium"),
				CVSSV3Score: ptr(5.3),
				Description: "Information disclosure.",
			},
			Reason: resolutionReason("REJECTED"),
		},
		{
			cveSnapshot: cveSnapshot{CVEID: "CVE-2024-5678"},
			Reason:      resolutionReason("modified"),
		},
	}
	msgs, _ := renderSlack(t, kindResolution, items, "Prod Rule", "https://cvert.example")
	if len(msgs) != 1 {
		t.Fatalf("messages = %d, want 1", len(msgs))
	}
	if got := msgs[0].Blocks[0].Text.Text; got != "Prod Rule: 2 CVE(s) resolved" {
		t.Errorf("header = %q", got)
	}
	sections := msgs[0].sections()
	want0 := "*<https://cvert.example/cves/CVE-2024-1234|CVE-2024-1234>*\n" +
		":large_yellow_circle: Medium | CVSS v3: 5.3\n" +
		"Reason: CVE was rejected by its source\n" +
		"Description: Information disclosure."
	if sections[0] != want0 {
		t.Errorf("section 0 =\n%q\nwant\n%q", sections[0], want0)
	}
	want1 := "*<https://cvert.example/cves/CVE-2024-5678|CVE-2024-5678>*\n" +
		":white_circle: Unknown\n" +
		"Reason: " + resolutionReason("modified")
	if sections[1] != want1 {
		t.Errorf("section 1 =\n%q\nwant\n%q", sections[1], want1)
	}
}

func TestSlackResolution_CutsLongReason(t *testing.T) {
	items := []resolutionSnapshot{{cveSnapshot: cveSnapshot{CVEID: "CVE-2024-1"}, Reason: strings.Repeat("<", 500)}}
	msgs, _ := renderSlack(t, kindResolution, items, "Rule", "")
	want := "\nReason: " + strings.Repeat("&lt;", slackReasonMaxRunes-1) + "…"
	if section := msgs[0].sections()[0]; !strings.HasSuffix(section, want) {
		t.Errorf("section = %q, want the reason cut to %d runes before escaping", section, slackReasonMaxRunes)
	}
}

func TestSlackResolution_RefusesSendTimeWrapper(t *testing.T) {
	wrapper := []byte(`{"event_type":"resolution","cves":[{"cve_id":"CVE-2024-1234","reason":"x"}]}`)
	if _, err := slackMessages(kindResolution, wrapper, "Rule", ""); err == nil {
		t.Error("expected an error for the send-time wrapper object; the stored payload is an array")
	}
}

func TestSlackDigest_TotalCount(t *testing.T) {
	const baseURL = "https://cvert.example"
	t.Run("more matched than listed", func(t *testing.T) {
		p := digestPayload{TotalCount: 600, CVEs: numberedCVEs(45)}
		msgs, _ := renderSlack(t, "digest", p, "Daily", baseURL)
		if len(msgs) != 3 {
			t.Fatalf("messages = %d, want 3", len(msgs))
		}
		for k, msg := range msgs {
			if got := msg.Blocks[0].Text.Text; got != "Daily: 600 CVE(s)" {
				t.Errorf("message %d header = %q", k+1, got)
			}
			ctx := msg.contextTexts()
			if k < 2 {
				if want := []string{fmt.Sprintf("Message %d of 3", k+1)}; !slices.Equal(ctx, want) {
					t.Errorf("message %d context = %q, want %q", k+1, ctx, want)
				}
				continue
			}
			want := []string{"Message 3 of 3", "and 555 more CVEs not shown. <https://cvert.example|View in CVErt Ops>"}
			if !slices.Equal(ctx, want) {
				t.Errorf("last message context = %q, want %q", ctx, want)
			}
		}
	})
	t.Run("more matched, no base URL", func(t *testing.T) {
		p := digestPayload{TotalCount: 30, CVEs: numberedCVEs(10)}
		msgs, _ := renderSlack(t, "digest", p, "Daily", "")
		if ctx := msgs[0].contextTexts(); !slices.Equal(ctx, []string{"and 20 more CVEs not shown"}) {
			t.Errorf("context = %q", ctx)
		}
	})
	t.Run("more matched, very long base URL", func(t *testing.T) {
		p := digestPayload{TotalCount: 30, CVEs: numberedCVEs(10)}
		msgs, _ := renderSlack(t, "digest", p, "Daily", "https://cvert.example/"+strings.Repeat("a", 3000))
		if ctx := msgs[0].contextTexts(); !slices.Equal(ctx, []string{"and 20 more CVEs not shown"}) {
			t.Errorf("context = %q, want the line without the link", ctx)
		}
	})
	t.Run("more matched, pipe and space in base URL", func(t *testing.T) {
		p := digestPayload{TotalCount: 30, CVEs: numberedCVEs(10)}
		msgs, _ := renderSlack(t, "digest", p, "Daily", "https://cvert.example/a b|c/")
		want := []string{"and 20 more CVEs not shown. <https://cvert.example/a%20b%7Cc|View in CVErt Ops>"}
		if ctx := msgs[0].contextTexts(); !slices.Equal(ctx, want) {
			t.Errorf("context = %q, want %q", ctx, want)
		}
	})
	t.Run("all listed", func(t *testing.T) {
		p := digestPayload{TotalCount: 45, CVEs: numberedCVEs(45)}
		msgs, _ := renderSlack(t, "digest", p, "Daily", baseURL)
		for k, msg := range msgs {
			for _, text := range msg.contextTexts() {
				if strings.Contains(text, "more") {
					t.Errorf("message %d has a remainder line: %q", k+1, text)
				}
			}
		}
		if got := msgs[0].Blocks[0].Text.Text; got != "Daily: 45 CVE(s)" {
			t.Errorf("header = %q", got)
		}
	})
	t.Run("none matched", func(t *testing.T) {
		msgs, _ := renderSlack(t, "digest", digestPayload{TotalCount: 0, CVEs: []cveSnapshot{}}, "Daily", baseURL)
		if len(msgs) != 1 {
			t.Fatalf("messages = %d, want 1", len(msgs))
		}
		if got := msgs[0].Blocks[0].Text.Text; got != "Daily: 0 CVE(s)" {
			t.Errorf("header = %q", got)
		}
		if got := msgs[0].sections(); !slices.Equal(got, []string{"No new or changed CVEs matched this report since its last run."}) {
			t.Errorf("sections = %q, want the no-match line", got)
		}
		if ctx := msgs[0].contextTexts(); len(ctx) != 0 {
			t.Errorf("context = %q, want none", ctx)
		}
	})
	t.Run("watchlists without items", func(t *testing.T) {
		msgs, _ := renderSlack(t, "digest", digestPayload{Scope: digestScopeWatchlistsEmpty, CVEs: []cveSnapshot{}}, "Daily", baseURL)
		if len(msgs) != 1 {
			t.Fatalf("messages = %d, want 1", len(msgs))
		}
		if got := msgs[0].sections(); !slices.Equal(got, []string{"This report's watchlists have no items, so no CVE can match."}) {
			t.Errorf("sections = %q, want the line about the watchlists", got)
		}
	})
	t.Run("matched but none listed", func(t *testing.T) {
		msgs, _ := renderSlack(t, "digest", digestPayload{TotalCount: 7}, "Daily", "")
		if got := msgs[0].sections(); len(got) != 0 {
			t.Errorf("sections = %q, want none", got)
		}
		if ctx := msgs[0].contextTexts(); !slices.Equal(ctx, []string{"7 CVEs not shown"}) {
			t.Errorf("context = %q", ctx)
		}
	})
}

func TestSlackMessages_Errors(t *testing.T) {
	tests := []struct {
		name    string
		kind    string
		payload string
	}{
		{"unknown kind", "sms", `[]`},
		{"empty kind", "", `[]`},
		{"alert truncated JSON", "alert", `[{"cve_id":`},
		{"alert object", "alert", `{"cve_id":"CVE-2024-1"}`},
		{"alert wrong field type", "alert", `[{"cve_id":1}]`},
		{"alert empty body", "alert", ``},
		{"resolution truncated JSON", kindResolution, `[`},
		{"digest array", "digest", `[]`},
		{"digest null", "digest", `null`},
		{"digest truncated JSON", "digest", `{"total_count":`},
		{"digest wrong field type", "digest", `{"total_count":"many"}`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			bodies, err := slackMessages(tc.kind, []byte(tc.payload), "Rule", "")
			if err == nil {
				t.Errorf("expected an error, got %d messages", len(bodies))
			}
		})
	}
}

func TestSlackTestMessage(t *testing.T) {
	body := SlackTestMessage()
	msg := decodeSlackMessage(t, body)
	if msg.Text != "Test notification from CVErt Ops" {
		t.Errorf("text = %q", msg.Text)
	}
	sections := msg.sections()
	if len(sections) != 1 || !strings.Contains(sections[0], "Test notification from CVErt Ops") {
		t.Errorf("sections = %q, want one section with the test text", sections)
	}
}
