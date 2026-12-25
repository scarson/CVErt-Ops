// ABOUTME: Tests what alert, resolution and digest emails list and how they show text from outside.
// ABOUTME: At most emailCVECap CVEs with the full count, and feed text and names on one line.
package notify

import (
	"fmt"
	"strings"
	"testing"
)

// emailKind renders one kind of email from n CVEs like snap.
type emailKind struct {
	name    string
	viewAll string // where the "View all" link goes
	render  func(name string, snap cveSnapshot, n int) (subject, html, text string, err error)
}

const contentTestURL = "https://cvert.example.com"

func emailKinds() []emailKind {
	repeat := func(snap cveSnapshot, n int) []cveSnapshot {
		snaps := make([]cveSnapshot, n)
		for i := range snaps {
			snaps[i] = snap
			if snap.CVEID == "" {
				snaps[i].CVEID = fmt.Sprintf("CVE-2026-%d", 10000+i)
			}
		}
		return snaps
	}
	return []emailKind{
		{"alert", contentTestURL + "/alert-rules/rule-1", func(name string, snap cveSnapshot, n int) (string, string, string, error) {
			return RenderAlert(alertTemplateData(repeat(snap, n), name, "rule-1", contentTestURL+"/"))
		}},
		{"resolution", contentTestURL + "/alert-rules/rule-1", func(name string, snap cveSnapshot, n int) (string, string, string, error) {
			items := withoutReasons(repeat(snap, n))
			for i := range items {
				items[i].Reason = snap.Description
			}
			return RenderResolution(resolutionTemplateData(items, name, "rule-1", contentTestURL+"/"))
		}},
		{"digest", contentTestURL, func(name string, snap cveSnapshot, n int) (string, string, string, error) {
			payload := digestPayload{CVEs: repeat(snap, n), TotalCount: n}
			return RenderDigest(digestTemplateData(payload, name, name, contentTestURL))
		}},
	}
}

func TestEmails_ListAtMostCap(t *testing.T) {
	t.Parallel()
	for _, kind := range emailKinds() {
		for _, n := range []int{1, 25, 26, 300} {
			t.Run(fmt.Sprintf("%s of %d", kind.name, n), func(t *testing.T) {
				t.Parallel()
				subject, html, text, err := kind.render("Rule", cveSnapshot{}, n)
				if err != nil {
					t.Fatal(err)
				}
				if want := fmt.Sprintf("— %d CVE(s)", n); !strings.HasSuffix(subject, want) {
					t.Errorf("subject = %q, want it to end in %q", subject, want)
				}
				listed := min(n, 25)
				if got := strings.Count(text, "\nCVE: "); got != listed {
					t.Errorf("text lists %d CVEs, want %d", got, listed)
				}
				if got := strings.Count(html, `/cves/CVE-2026-`); got != listed {
					t.Errorf("HTML lists %d CVEs, want %d", got, listed)
				}
				if !strings.Contains(text, fmt.Sprintf(": %d\n", n)) || !strings.Contains(html, fmt.Sprintf("<strong>%d</strong>", n)) {
					t.Errorf("a body's heading lacks the full number %d:\n%s", n, text)
				}
				more := fmt.Sprintf("Showing 25 of %d CVEs.", n)
				wantMore := n > 25
				if strings.Contains(text, more+" View all: "+kind.viewAll+"\n") != wantMore {
					t.Errorf("text says how many are not listed = %v, want %v:\n%s", !wantMore, wantMore, text)
				}
				if (strings.Contains(html, more) && strings.Contains(html, `<a href="`+kind.viewAll+`" style="color:#0066cc">View all</a>`)) != wantMore {
					t.Errorf("HTML says how many are not listed = %v, want %v", !wantMore, wantMore)
				}
			})
		}
	}
}

// A word longer than the message is wide breaks, instead of stretching every line.
func TestEmails_BreakLongWords(t *testing.T) {
	t.Parallel()
	for _, kind := range emailKinds() {
		_, html, _, err := kind.render("Rule", cveSnapshot{Description: strings.Repeat("a", 280)}, 1)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(html, "word-break:break-word") {
			t.Errorf("%s: the HTML does not let long words break", kind.name)
		}
	}
}

// A rule that no longer exists has no page; the link then goes to the app.
func TestEmails_ViewAllWithoutRule(t *testing.T) {
	t.Parallel()
	if got := alertTemplateData(nil, "Alert Rule", "", contentTestURL).ViewAllURL; got != contentTestURL {
		t.Errorf("ViewAllURL without a rule = %q, want %q", got, contentTestURL)
	}
	if got := alertTemplateData(nil, "Alert Rule", "rule-1", "").ViewAllURL; got != "" {
		t.Errorf("ViewAllURL without EXTERNAL_URL = %q, want none", got)
	}
}

func TestEmails_ShowOutsideTextOnOneLine(t *testing.T) {
	t.Parallel()
	const raw = "one\r\ntwo\u2028three\u202efour\u200bfive\x1bsix\tseven"
	const shown = "one two three four five six seven"
	severity := raw
	snap := cveSnapshot{CVEID: "CVE-2026-1\nCVE: CVE-2026-2", Severity: &severity, Description: raw}
	for _, kind := range emailKinds() {
		t.Run(kind.name, func(t *testing.T) {
			t.Parallel()
			subject, html, text, err := kind.render(raw, snap, 1)
			if err != nil {
				t.Fatal(err)
			}
			for part, body := range map[string]string{"subject": subject, "HTML": html, "text": text} {
				if i := strings.IndexAny(body, "\r\u2028\u202e\u200b\x1b\t"); i >= 0 {
					t.Errorf("%s holds a hidden character: %q", part, body[max(0, i-40):i+4])
				}
				if part != "subject" && strings.Count(body, shown) < 2 {
					t.Errorf("%s does not show the name and the description as %q:\n%s", part, shown, body)
				}
			}
			if kind.name != "digest" && !strings.Contains(subject, shown) {
				t.Errorf("subject = %q, want the name as %q", subject, shown)
			}
			if got := strings.Count(text, "\nCVE: "); got != 1 {
				t.Errorf("text has %d lines that start a CVE, want 1:\n%s", got, text)
			}
			if want := contentTestURL + "/cves/CVE-2026-1%20CVE:%20CVE-2026-2"; !strings.Contains(text, "\nDetails: "+want+"\n") || !strings.Contains(html, `href="`+want+`"`) {
				t.Errorf("a body lacks the link %s:\n%s", want, text)
			}
		})
	}
}

// White space that is not shown does not use up the length of a description.
func TestSnapshotsToCVESummaries_CutsWhatIsShown(t *testing.T) {
	t.Parallel()
	snaps := []cveSnapshot{{CVEID: "CVE-2026-1", Description: strings.Repeat("\u200b\n", 300) + "text"}}
	if got := snapshotsToCVESummaries(snaps, "")[0].Description; got != "text" {
		t.Errorf("description = %q, want %q", got, "text")
	}
}
