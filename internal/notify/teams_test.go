// ABOUTME: Tests for the Teams Adaptive Card renderer: card shape per delivery kind, feed text that stays plain,
// ABOUTME: CVE links, the size limit in UTF-8 and UTF-16 bytes, splitting at 10 CVEs per message, digest totals.
package notify

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/stretchr/testify/assert"
)

const teamsTestBaseURL = "https://cvert.example"

// renderTeams marshals payload and renders it as Teams message bodies.
func renderTeams(t *testing.T, kind string, payload any, title, baseURL string) [][]byte {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	bodies, err := teamsMessages(kind, raw, title, baseURL)
	if err != nil {
		t.Fatalf("teamsMessages(%s): %v", kind, err)
	}
	return bodies
}

// teamsTestCard wraps the card body elements in the message a Teams workflow reads.
func teamsTestCard(elements string) string {
	return `{"type":"message","attachments":[{
		"contentType":"application/vnd.microsoft.card.adaptive","contentUrl":null,"content":{
		"$schema":"http://adaptivecards.io/schemas/adaptive-card.json","type":"AdaptiveCard","version":"1.2",
		"msteams":{"width":"Full"},"body":[` + elements + `]}}]}`
}

// teamsTexts holds every text in a decoded message: those of TextBlock elements, which
// Teams reads as Markdown, and those of TextRun inlines, which it shows as written.
type teamsTexts struct {
	blocks []string
	runs   []string
}

// readTeamsTexts walks a message body, failing the test on an "entities" key, which
// would make a mention of the text it names, or on a text in any other element.
func readTeamsTexts(t *testing.T, body []byte) teamsTexts {
	t.Helper()
	var decoded any
	if err := json.Unmarshal(body, &decoded); err != nil {
		t.Fatalf("decode message: %v", err)
	}
	var texts teamsTexts
	var walk func(v any)
	walk = func(v any) {
		switch v := v.(type) {
		case []any:
			for _, item := range v {
				walk(item)
			}
		case map[string]any:
			if _, ok := v["entities"]; ok {
				t.Errorf("message has an entities key: %s", body)
			}
			if text, ok := v["text"].(string); ok {
				switch v["type"] {
				case "TextBlock":
					texts.blocks = append(texts.blocks, text)
				case "TextRun":
					texts.runs = append(texts.runs, text)
				default:
					t.Errorf("text %q in an element of type %v", text, v["type"])
				}
			}
			for _, item := range v {
				walk(item)
			}
		}
	}
	// No object of a message holds two lists, so the texts keep the card's order.
	walk(decoded)
	return texts
}

func TestTeamsMessages_Alert(t *testing.T) {
	bodies := renderTeams(t, "alert", []cveSnapshot{
		{
			CVEID: "CVE-2026-1234", Severity: strPtr("CRITICAL"), CVSSV3Score: ptr(9.8), EPSSScore: ptr(0.421),
			Description: "A buffer\noverflow.", ExploitAvail: true, InCISAKEV: true,
		},
		{CVEID: "GHSA-xxxx"},
	}, "Edge devices", teamsTestBaseURL+"/")
	if len(bodies) != 1 {
		t.Fatalf("messages = %d, want 1", len(bodies))
	}
	assert.JSONEq(t, teamsTestCard(`
		{"type":"RichTextBlock","inlines":[{"type":"TextRun","text":"Edge devices: 2 new CVE(s)","weight":"Bolder","size":"Large"}]},
		{"type":"Container","separator":true,"items":[
			{"type":"TextBlock","text":"[CVE-2026-1234](https://cvert.example/cves/CVE-2026-1234)","weight":"Bolder","wrap":true},
			{"type":"RichTextBlock","inlines":[
				{"type":"TextRun","text":"Critical","weight":"Bolder","color":"Attention"},
				{"type":"TextRun","text":" | CVSS v3: 9.8 | EPSS: 42.10% | EXPLOIT AVAILABLE | CISA KEV"}]},
			{"type":"RichTextBlock","inlines":[{"type":"TextRun","text":"Description: A buffer overflow."}]}]},
		{"type":"Container","separator":true,"items":[
			{"type":"RichTextBlock","inlines":[{"type":"TextRun","text":"GHSA-xxxx","weight":"Bolder"}]},
			{"type":"RichTextBlock","inlines":[{"type":"TextRun","text":"Unknown","weight":"Bolder"}]}]}`),
		string(bodies[0]))
}

func TestTeamsMessages_Resolution(t *testing.T) {
	bodies := renderTeams(t, kindResolution, []resolutionSnapshot{{
		cveSnapshot: cveSnapshot{CVEID: "CVE-2026-1234", Severity: strPtr("medium"), CVSSV3Score: ptr(5)},
		Reason:      "CVE was rejected by its source",
	}}, "Edge devices", teamsTestBaseURL)
	if len(bodies) != 1 {
		t.Fatalf("messages = %d, want 1", len(bodies))
	}
	assert.JSONEq(t, teamsTestCard(`
		{"type":"RichTextBlock","inlines":[{"type":"TextRun","text":"Edge devices: 1 CVE(s) resolved","weight":"Bolder","size":"Large"}]},
		{"type":"Container","separator":true,"items":[
			{"type":"TextBlock","text":"[CVE-2026-1234](https://cvert.example/cves/CVE-2026-1234)","weight":"Bolder","wrap":true},
			{"type":"RichTextBlock","inlines":[
				{"type":"TextRun","text":"Medium","weight":"Bolder","color":"Warning"},
				{"type":"TextRun","text":" | CVSS v3: 5.0"}]},
			{"type":"RichTextBlock","inlines":[{"type":"TextRun","text":"Reason: CVE was rejected by its source"}]}]}`),
		string(bodies[0]))
}

func TestTeamsMessages_Digest(t *testing.T) {
	bodies := renderTeams(t, "digest", digestPayload{TotalCount: 12, CVEs: numberedCVEs(11)}, "Weekly review", "")
	if len(bodies) != 2 {
		t.Fatalf("messages = %d, want 2", len(bodies))
	}
	const heading = `{"type":"RichTextBlock","inlines":[{"type":"TextRun","text":"Weekly review: 12 CVE(s)","weight":"Bolder","size":"Large"}]}`
	container := func(id string) string {
		return `{"type":"Container","separator":true,"items":[
			{"type":"RichTextBlock","inlines":[{"type":"TextRun","text":"` + id + `","weight":"Bolder"}]},
			{"type":"RichTextBlock","inlines":[{"type":"TextRun","text":"High","weight":"Bolder","color":"Attention"}]}]}`
	}
	first := []string{heading}
	for i := range 10 {
		first = append(first, container(fmt.Sprintf("CVE-2024-%d", 10000+i)))
	}
	first = append(first, `{"type":"RichTextBlock","inlines":[{"type":"TextRun","text":"Message 1 of 2","isSubtle":true}]}`)
	assert.JSONEq(t, teamsTestCard(strings.Join(first, ",")), string(bodies[0]))
	assert.JSONEq(t, teamsTestCard(heading+","+container("CVE-2024-10010")+`,
		{"type":"RichTextBlock","inlines":[{"type":"TextRun","text":"Message 2 of 2","isSubtle":true}]},
		{"type":"RichTextBlock","inlines":[{"type":"TextRun","text":"and 1 more CVEs not shown","isSubtle":true}]}`),
		string(bodies[1]))
}

func TestTeamsMessages_EmptyDigest(t *testing.T) {
	bodies := renderTeams(t, "digest", digestPayload{TotalCount: 0, CVEs: []cveSnapshot{}}, " \t", teamsTestBaseURL)
	if len(bodies) != 1 {
		t.Fatalf("messages = %d, want 1", len(bodies))
	}
	assert.JSONEq(t, teamsTestCard(`
		{"type":"RichTextBlock","inlines":[{"type":"TextRun","text":"CVErt Ops: 0 CVE(s)","weight":"Bolder","size":"Large"}]},
		{"type":"RichTextBlock","inlines":[{"type":"TextRun","text":"No new or changed CVEs matched this report since its last run."}]}`),
		string(bodies[0]))
}

// TestTeamsMessages_WeeklyDigest renders the stored payload of a weekly report, with a CVE
// and empty. The card names the report and the count. It names no period, because a run
// after an outage covers more than a week.
func TestTeamsMessages_WeeklyDigest(t *testing.T) {
	for _, tc := range []struct{ name, payload, want string }{
		{"one CVE", `{"frequency":"weekly","total_count":1,"cves":[{"cve_id":"CVE-2026-1234","severity":"HIGH","exploit_available":false,"in_cisa_kev":true,"description_primary":"A flaw."}]}`, `
			{"type":"RichTextBlock","inlines":[{"type":"TextRun","text":"Exposure: 1 CVE(s)","weight":"Bolder","size":"Large"}]},
			{"type":"Container","separator":true,"items":[
				{"type":"RichTextBlock","inlines":[{"type":"TextRun","text":"CVE-2026-1234","weight":"Bolder"}]},
				{"type":"RichTextBlock","inlines":[
					{"type":"TextRun","text":"High","weight":"Bolder","color":"Attention"},
					{"type":"TextRun","text":" | CISA KEV"}]},
				{"type":"RichTextBlock","inlines":[{"type":"TextRun","text":"Description: A flaw."}]}]}`},
		{"empty", `{"frequency":"weekly","total_count":0,"cves":[]}`, `
			{"type":"RichTextBlock","inlines":[{"type":"TextRun","text":"Exposure: 0 CVE(s)","weight":"Bolder","size":"Large"}]},
			{"type":"RichTextBlock","inlines":[{"type":"TextRun","text":"No new or changed CVEs matched this report since its last run."}]}`},
		{"watchlists without items", `{"frequency":"weekly","scope":"watchlists_empty","total_count":0,"cves":[]}`, `
			{"type":"RichTextBlock","inlines":[{"type":"TextRun","text":"Exposure: 0 CVE(s)","weight":"Bolder","size":"Large"}]},
			{"type":"RichTextBlock","inlines":[{"type":"TextRun","text":"This report's watchlists have no items, so no CVE can match."}]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bodies, err := teamsMessages("digest", []byte(tc.payload), "Exposure", "")
			if err != nil {
				t.Fatalf("teamsMessages: %v", err)
			}
			if len(bodies) != 1 {
				t.Fatalf("messages = %d, want 1", len(bodies))
			}
			assert.JSONEq(t, teamsTestCard(tc.want), string(bodies[0]))
		})
	}
}

// TestTeamsMessages_UntrustedText checks that feed text and a rule name holding
// Markdown, mention and workflow expression syntax reach the card only as plain text
// runs, on one line, with hidden characters replaced by spaces and the syntax of a titled
// Markdown link broken.
func TestTeamsMessages_UntrustedText(t *testing.T) {
	const hostile = "[x](https://evil.example) <at>everyone</at> **b** ${body()} @{triggerBody()}\nHigh\u202ex\u200by\u2028z"
	const shown = "[x] (https://evil.example) <at>everyone</at> **b** ${body()} @{triggerBody()} High x y z"
	bodies := renderTeams(t, kindResolution, []resolutionSnapshot{
		{cveSnapshot: cveSnapshot{CVEID: "CVE-2026-1234", Severity: strPtr("high"), Description: hostile}, Reason: hostile},
		{cveSnapshot: cveSnapshot{CVEID: hostile, Severity: strPtr(hostile), Description: hostile}, Reason: hostile},
	}, hostile, teamsTestBaseURL)
	if len(bodies) != 1 {
		t.Fatalf("messages = %d, want 1", len(bodies))
	}
	texts := readTeamsTexts(t, bodies[0])
	if want := []string{"[CVE-2026-1234](https://cvert.example/cves/CVE-2026-1234)"}; !slices.Equal(texts.blocks, want) {
		t.Errorf("TextBlock texts = %q, want %q", texts.blocks, want)
	}
	want := []string{
		shown + ": 2 CVE(s) resolved",
		"High", "Reason: " + shown, "Description: " + shown,
		// The ID and the severity are cut to their limits; the other fields fit theirs.
		shown[:63] + "…", shown[:31] + "…", "Reason: " + shown, "Description: " + shown,
	}
	if !slices.Equal(texts.runs, want) {
		t.Errorf("TextRun texts:\n%q\nwant\n%q", texts.runs, want)
	}
}

func TestTeamsMessages_ID(t *testing.T) {
	const id = "CVE-2026-1234"
	longBase := func(n int) string { return "https://" + strings.Repeat("a", n-len("https://")) }
	tests := []struct {
		name      string
		id        string
		baseURL   string
		wantBlock string // the linked ID, when there is a link
		wantRun   string // the plain ID otherwise
	}{
		{"linkable", id, teamsTestBaseURL, "[" + id + "](https://cvert.example/cves/" + id + ")", ""},
		{"19 digits", "CVE-2026-" + strings.Repeat("9", 19), teamsTestBaseURL, "[CVE-2026-" + strings.Repeat("9", 19) + "](https://cvert.example/cves/CVE-2026-" + strings.Repeat("9", 19) + ")", ""},
		{"20 digits", "CVE-2026-" + strings.Repeat("9", 20), teamsTestBaseURL, "", "CVE-2026-" + strings.Repeat("9", 20)},
		{"advisory ID", "GHSA-aaaa-bbbb-cccc", teamsTestBaseURL, "", "GHSA-aaaa-bbbb-cccc"},
		{"line break after the ID", id + "\n", teamsTestBaseURL, "", id},
		{"empty", "", teamsTestBaseURL, "", "(no ID)"},
		{"hidden characters only", "\u200b\n", teamsTestBaseURL, "", "(no ID)"},
		{"no base URL", id, "", "", id},
		{"base URL with parentheses and a space", id, "https://cvert.example/a(b) c", "[" + id + "](https://cvert.example/a%28b%29%20c/cves/" + id + ")", ""},
		{"base URL of 200 bytes", id, longBase(200), "[" + id + "](" + longBase(200) + "/cves/" + id + ")", ""},
		{"base URL of 200 bytes and a slash", id, longBase(200) + "/", "[" + id + "](" + longBase(200) + "/cves/" + id + ")", ""},
		{"base URL of 201 bytes", id, longBase(201), "", id},
		{"base URL of 201 bytes once encoded", id, longBase(198) + ")", "", id},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			texts := readTeamsTexts(t, renderTeams(t, "alert", []cveSnapshot{{CVEID: tc.id}}, "Rule", tc.baseURL)[0])
			// The runs are the heading, the ID when it is not a link, and the severity.
			wantBlocks, wantRuns := []string{tc.wantBlock}, []string{"Rule: 1 new CVE(s)", "Unknown"}
			if tc.wantBlock == "" {
				wantBlocks, wantRuns = nil, []string{"Rule: 1 new CVE(s)", tc.wantRun, "Unknown"}
			}
			if !slices.Equal(texts.blocks, wantBlocks) || !slices.Equal(texts.runs, wantRuns) {
				t.Errorf("TextBlocks %q, TextRuns %q; want %q, %q", texts.blocks, texts.runs, wantBlocks, wantRuns)
			}
		})
	}
}

func TestTeamsMessages_Severity(t *testing.T) {
	tests := []struct {
		severity  *string
		wantText  string
		wantColor string
	}{
		{strPtr("critical"), "Critical", "Attention"},
		{strPtr("HIGH"), "High", "Attention"},
		{strPtr(" Medium "), "Medium", "Warning"},
		{strPtr("low"), "Low", "Good"},
		{nil, "Unknown", ""},
		{strPtr(" "), "Unknown", ""},
		{strPtr("Moderate"), "Moderate", ""},
		{strPtr("Moderate\nCISA KEV\u202e"), "Moderate CISA KEV", ""},
	}
	for _, tc := range tests {
		run := teamsSeverity(tc.severity)
		if run.Text != tc.wantText || run.Color != tc.wantColor || run.Weight != "Bolder" {
			t.Errorf("severity %v: got %+v, want %q in colour %q", tc.severity, run, tc.wantText, tc.wantColor)
		}
	}
}

// TestTeamsMessages_Size checks that the largest messages stay at 25,000 bytes or less
// both in UTF-8 and in UTF-16, below the 28 KB Teams accepts, for text of the
// characters that take the most room in either, and of one that Go's JSON encoder escapes
// at six times its length unless told not to.
func TestTeamsMessages_Size(t *testing.T) {
	const maxBytes = 25_000
	// Enough CVEs for a four-digit count in the heading.
	const count = 1000
	baseURL := "https://" + strings.Repeat("a", teamsBaseURLMaxLen-len("https://"))
	for _, char := range []string{"😀", "漢", "a", `"`, `\`, "<"} {
		for _, linked := range []bool{true, false} {
			long := strings.Repeat(char, 300)
			snap := cveSnapshot{
				CVEID: long, Severity: strPtr(long), CVSSV3Score: ptr(10), EPSSScore: ptr(1),
				Description: long, ExploitAvail: true, InCISAKEV: true,
			}
			if linked {
				snap.CVEID = "CVE-2026-" + strings.Repeat("9", 19)
			}
			alerts := slices.Repeat([]cveSnapshot{snap}, count)
			resolutions := slices.Repeat([]resolutionSnapshot{{cveSnapshot: snap, Reason: long}}, count)
			for i := range alerts {
				alerts[i].MatchedPackages = longestMatchedPackages(char)
			}
			for _, tc := range []struct {
				kind    string
				payload any
				want    int
			}{
				{"alert", alerts, count / teamsCVEsPerMessage},
				{kindResolution, resolutions, count / teamsCVEsPerMessage},
				{"digest", digestPayload{DeletedWatchlists: 9999, TotalCount: 9999, CVEs: alerts[:500]}, 3},
			} {
				bodies := renderTeams(t, tc.kind, tc.payload, long, baseURL)
				if len(bodies) != tc.want {
					t.Fatalf("%s: messages = %d, want %d", tc.kind, len(bodies), tc.want)
				}
				if got := len(readTeamsTexts(t, bodies[0]).blocks) > 0; got != linked {
					t.Errorf("%s of %q: linked = %v, want %v", tc.kind, char, got, linked)
				}
				var largest8, largest16 int
				for _, body := range bodies {
					largest8 = max(largest8, len(body))
					largest16 = max(largest16, 2*len(utf16.Encode([]rune(string(body)))))
				}
				if largest8 > maxBytes || largest16 > maxBytes {
					t.Errorf("%s of %q, linked %v: largest message is %d UTF-8 bytes and %d UTF-16 bytes, want at most %d",
						tc.kind, char, linked, largest8, largest16, maxBytes)
				}
			}
		}
	}
}

// TestTeamsMessages_CutsText checks each limit at its boundary: a text of exactly the
// limit is shown whole, and one unit more is cut to the limit with an ellipsis. A '"'
// counts 2, as it takes in JSON.
func TestTeamsMessages_CutsText(t *testing.T) {
	const suffix = ": 1 CVE(s) resolved"
	limits := []struct {
		name   string
		max    int
		prefix string
		suffix string
		run    int // index among the message's text runs
		set    func(item *resolutionSnapshot, title *string, text string)
	}{
		{"title", 150 - len(suffix), "", suffix, 0, func(_ *resolutionSnapshot, title *string, text string) { *title = text }},
		{"ID", 64, "", "", 1, func(item *resolutionSnapshot, _ *string, text string) { item.CVEID = text }},
		{"severity", 32, "", "", 2, func(item *resolutionSnapshot, _ *string, text string) { item.Severity = &text }},
		{"reason", 100, "Reason: ", "", 3, func(item *resolutionSnapshot, _ *string, text string) { item.Reason = text }},
		{"description", 200, "Description: ", "", 4, func(item *resolutionSnapshot, _ *string, text string) { item.Description = text }},
	}
	for _, l := range limits {
		for _, char := range []struct {
			text  string
			units int
		}{{"x", 1}, {"漢", 1}, {`"`, 2}, {`\`, 2}, {"😀", 2}} {
			fits := strings.Repeat(char.text, l.max/char.units)
			if l.max%char.units != 0 {
				fits += "x"
			}
			cut := strings.Repeat(char.text, (l.max-1)/char.units) + "…"
			for text, want := range map[string]string{fits: fits, fits + char.text: cut} {
				item := resolutionSnapshot{cveSnapshot: cveSnapshot{CVEID: "ID", Description: "d"}, Reason: "r"}
				title := "Rule"
				l.set(&item, &title, text)
				runs := readTeamsTexts(t, renderTeams(t, kindResolution, []resolutionSnapshot{item}, title, "")[0]).runs
				if len(runs) != 5 || runs[l.run] != l.prefix+want+l.suffix {
					t.Errorf("%s of %d %q: runs %q, want run %d to be %q", l.name, len([]rune(text)), char.text, runs, l.run, l.prefix+want+l.suffix)
				}
			}
		}
	}
}

// TestTeamsMessages_BreaksLinkSyntax checks that no text run holds "](", at any place and
// however often it is repeated, and that the space put into it counts towards the limit.
func TestTeamsMessages_BreaksLinkSyntax(t *testing.T) {
	bodies := renderTeams(t, kindResolution, []resolutionSnapshot{{
		cveSnapshot: cveSnapshot{CVEID: "](", Severity: strPtr("a]("), Description: strings.Repeat("](", 200)},
		Reason:      "[a](b)[c]((d)]",
	}}, "x](", teamsTestBaseURL)
	want := []string{
		"x] (: 1 CVE(s) resolved", "] (", "a] (", "Reason: [a] (b)[c] ((d)]",
		"Description: " + strings.Repeat("] (", 66) + "]…",
	}
	if got := readTeamsTexts(t, bodies[0]).runs; !slices.Equal(got, want) {
		t.Errorf("TextRun texts:\n%q\nwant\n%q", got, want)
	}
}

func TestTeamsMessages_Split(t *testing.T) {
	for _, tc := range []struct{ cves, messages int }{{0, 1}, {1, 1}, {10, 1}, {11, 2}, {45, 5}} {
		bodies := renderTeams(t, "alert", numberedCVEs(tc.cves), "Rule", teamsTestBaseURL)
		if len(bodies) != tc.messages {
			t.Errorf("%d CVEs: messages = %d, want %d", tc.cves, len(bodies), tc.messages)
			continue
		}
		var links []string
		for k, body := range bodies {
			texts := readTeamsTexts(t, body)
			links = append(links, texts.blocks...)
			if want := fmt.Sprintf("Rule: %d new CVE(s)", tc.cves); texts.runs[0] != want {
				t.Errorf("%d CVEs, message %d: heading %q, want %q", tc.cves, k+1, texts.runs[0], want)
			}
			number := fmt.Sprintf("Message %d of %d", k+1, tc.messages)
			if got, want := slices.Contains(texts.runs, number), tc.messages > 1; got != want {
				t.Errorf("%d CVEs: message %d shows %q = %v, want %v", tc.cves, k+1, number, got, want)
			}
		}
		if len(links) != tc.cves {
			t.Fatalf("%d CVEs: %d links", tc.cves, len(links))
		}
		for i, link := range links {
			if !strings.HasPrefix(link, fmt.Sprintf("[CVE-2024-%d](", 10000+i)) {
				t.Errorf("%d CVEs: link %d is %q, out of order", tc.cves, i, link)
			}
		}
	}
}

func TestTeamsMessages_DigestTotals(t *testing.T) {
	for _, tc := range []struct {
		name          string
		listed, total int
		messages      int
		wantLast      string // the last text of the last message
	}{
		{"more than the cap", 500, 700, 3, "and 675 more CVEs not shown"},
		{"all of them listed in the payload", 40, 40, 3, "and 15 more CVEs not shown"},
		{"exactly the cap", 25, 25, 3, "Message 3 of 3"},
		{"none listed", 0, 5, 1, "5 CVEs not shown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bodies := renderTeams(t, "digest", digestPayload{TotalCount: tc.total, CVEs: numberedCVEs(tc.listed)}, "Report", teamsTestBaseURL)
			if len(bodies) != tc.messages {
				t.Fatalf("messages = %d, want %d", len(bodies), tc.messages)
			}
			links := 0
			for k, body := range bodies {
				texts := readTeamsTexts(t, body)
				links += len(texts.blocks)
				if want := fmt.Sprintf("Report: %d CVE(s)", tc.total); texts.runs[0] != want {
					t.Errorf("message %d heading = %q, want %q", k+1, texts.runs[0], want)
				}
				if last := texts.runs[len(texts.runs)-1]; (last == tc.wantLast) != (k == len(bodies)-1) {
					t.Errorf("message %d ends with %q; %q belongs only at the end of the last", k+1, last, tc.wantLast)
				}
			}
			if want := min(tc.listed, 25); links != want {
				t.Errorf("CVEs shown = %d, want %d", links, want)
			}
		})
	}
}

func TestTeamsTestMessage(t *testing.T) {
	assert.JSONEq(t, teamsTestCard(
		`{"type":"RichTextBlock","inlines":[{"type":"TextRun","text":"Test notification from CVErt Ops"}]}`),
		string(TeamsTestMessage()))
}

func TestTeamsMessages_Errors(t *testing.T) {
	for _, tc := range []struct{ name, kind, payload, wantErr string }{
		{"unknown kind", "sms", `[]`, `teams: unsupported delivery kind "sms"`},
		{"alert truncated", "alert", `[{"cve_id":`, "teams: parse alert payload: "},
		{"resolution object", kindResolution, `{}`, "teams: parse resolution payload: "},
		{"digest array", "digest", `[]`, "teams: parse digest payload: "},
		{"digest null", "digest", `null`, "teams: digest payload is null"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bodies, err := teamsMessages(tc.kind, []byte(tc.payload), "Rule", "")
			if err == nil || !strings.HasPrefix(err.Error(), tc.wantErr) {
				t.Errorf("got %d messages and error %v, want an error starting %q", len(bodies), err, tc.wantErr)
			}
		})
	}
}
