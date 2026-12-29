// ABOUTME: Tests how each message format names the packages with a version that match a CVE.
// ABOUTME: Covers fixes, the mark on a match that is not confirmed, long lists and text from outside.
package notify

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/scarson/cvert-ops/internal/check"
	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/textclean"
)

func affectedPackage(name, version, fixed string) store.MatchedPackage {
	return store.MatchedPackage{Ecosystem: "npm", PackageName: name, Version: version, Verdict: check.VerdictAffected, FixedVersion: fixed}
}

// longestMatchedPackages returns the most packages a payload holds, each part a long run of char.
func longestMatchedPackages(char string) store.MatchedPackages {
	long := strings.Repeat(char, 255)
	p := store.MatchedPackage{Ecosystem: long, PackageName: long, Version: long, Verdict: check.VerdictAffected, FixedVersion: long}
	return store.MatchedPackages{Packages: []store.MatchedPackage{p, p, p, p}, Total: 10_000}
}

func TestMatchedItemsText(t *testing.T) {
	t.Parallel()
	lodash := affectedPackage("lodash", "4.17.20", "4.17.21")
	unsure := store.MatchedPackage{Ecosystem: "npm", PackageName: "fastify", Version: "5.0.0", Verdict: check.VerdictCannotEvaluate, Reason: "cna_cannot_clear"}
	django := store.MatchedPackage{Ecosystem: "PyPI", PackageName: "django", Version: "3.2.25", Verdict: check.VerdictCannotEvaluate, Reason: "version_not_assessed"}
	long := affectedPackage(strings.Repeat("n", 255), strings.Repeat("1", 256), strings.Repeat("2", 256))
	fits := affectedPackage(strings.Repeat("n", 23), "1.0.0", "1.0.1")
	fitsText := "npm/" + fits.PackageName + " 1.0.0 (fixed in 1.0.1)"
	wide := affectedPackage(strings.Repeat("w", 56), "1.0.0", "1.0.1")
	wideText := "npm/" + wide.PackageName + " 1.0.0 (fixed in 1.0.1)"
	long47 := affectedPackage(strings.Repeat("n", 47), "1.0.0", "2.0.0")
	long47Text := "npm/" + long47.PackageName + " 1.0.0 (fixed in 2.0.0)"
	for name, tc := range map[string]struct {
		matched store.MatchedPackages
		maxLen  int
		want    string
	}{
		"none":     {store.MatchedPackages{}, 500, ""},
		"fix":      {store.MatchedPackages{Packages: []store.MatchedPackage{lodash}, Total: 1}, 500, "npm/lodash 4.17.20 (fixed in 4.17.21)"},
		"no fix":   {store.MatchedPackages{Packages: []store.MatchedPackage{affectedPackage("left-pad", "1.0.0", "")}, Total: 1}, 500, "npm/left-pad 1.0.0"},
		"unsure":   {store.MatchedPackages{Packages: []store.MatchedPackage{lodash, unsure}, Total: 2}, 500, "npm/lodash 4.17.20 (fixed in 4.17.21), npm/fastify 5.0.0 (not confirmed)"},
		"django":   {store.MatchedPackages{Packages: []store.MatchedPackage{django}, Total: 1}, matchedItemsMinRoom, "PyPI/django 3.2.25 (version not assessed)"},
		"many":     {store.MatchedPackages{Packages: []store.MatchedPackage{unsure, unsure, unsure, unsure}, Total: 40}, 500, strings.Repeat("npm/fastify 5.0.0 (not confirmed), ", 2) + "npm/fastify 5.0.0 (not confirmed) and 37 more"},
		"no room":  {store.MatchedPackages{Packages: []store.MatchedPackage{lodash, long}, Total: 2}, matchedItemsMinRoom, "npm/lodash 4.17.20 (fixed in 4.17.21) and 1 more"},
		"one line": {store.MatchedPackages{Packages: []store.MatchedPackage{affectedPackage("a\nCVE: x", "1\u202e", "")}, Total: 1}, 500, `npm/"a CVE: x" 1`},
		// The version of an item and the fix in a feed are text that anyone may have written.
		"imitated fix": {store.MatchedPackages{Packages: []store.MatchedPackage{{Ecosystem: "npm", PackageName: "a", Version: `1 (fixed in 9), "b" 2`, Verdict: check.VerdictCannotEvaluate}}, Total: 1}, 500, `npm/a "1 (fixed in 9), 'b' 2" (not confirmed)`},
		"not ASCII":    {store.MatchedPackages{Packages: []store.MatchedPackage{affectedPackage("a\uff0cb", "1", "")}, Total: 1}, 500, "npm/\"a\uff0cb\" 1"},
		// Three packages of 160 in total: no room is kept for a count that is not needed.
		"just fits": {store.MatchedPackages{Packages: []store.MatchedPackage{fits, fits, fits}, Total: 3}, matchedItemsMinRoom, fitsText + ", " + fitsText + ", " + fitsText},
		// The third package takes less room than the count: 159 with it, 161 with " and 1 more".
		"short third":  {store.MatchedPackages{Packages: []store.MatchedPackage{long47, long47, affectedPackage("z", "1", "")}, Total: 3}, matchedItemsMinRoom, long47Text + ", " + long47Text + ", npm/z 1"},
		"short count":  {store.MatchedPackages{Packages: []store.MatchedPackage{fits, wide}, Total: 3}, 150, fitsText + ", " + wideText + " and 1 more"},
		"count needed": {store.MatchedPackages{Packages: []store.MatchedPackage{fits, fits, fits}, Total: 4}, matchedItemsMinRoom, fitsText + ", " + fitsText + " and 2 more"},
	} {
		if got := matchedItemsText(tc.matched, tc.maxLen, utf16RuneLen, textclean.OneLine); got != tc.want {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
	long.Ecosystem = strings.Repeat("e", 64)
	got := matchedItemsText(store.MatchedPackages{Packages: []store.MatchedPackage{long, long}, Total: 999_999}, matchedItemsMinRoom, utf16RuneLen, textclean.OneLine)
	if n := textLen(got, utf16RuneLen); n > matchedItemsMinRoom {
		t.Errorf("longest text is %d long, want at most %d: %q", n, matchedItemsMinRoom, got)
	}
	if !strings.HasSuffix(got, " and 999998 more") {
		t.Errorf("longest text %q does not end with the count of the others", got)
	}
}

// The space that breaks a Markdown link makes a text longer. It must not push a mark or the
// count out of the line.
func TestTeamsCVE_KeepsMarksOfPackagesWithLinks(t *testing.T) {
	t.Parallel()
	p := store.MatchedPackage{Ecosystem: "npm", PackageName: "w", Version: strings.Repeat("](", 128), Verdict: check.VerdictCannotEvaluate}
	card := teamsCVE(resolutionSnapshot{cveSnapshot: cveSnapshot{CVEID: "CVE-2026-0001", MatchedPackages: store.MatchedPackages{
		Packages: []store.MatchedPackage{p, p, p, p}, Total: 4,
	}}}, "")
	body, err := json.Marshal(card)
	if err != nil {
		t.Fatal(err)
	}
	text := string(body)
	shown := strings.Count(text, "npm/w")
	if marks := strings.Count(text, " (not confirmed)"); shown == 0 || marks != shown {
		t.Errorf("%d marks for %d packages: %s", marks, shown, text)
	}
	if want := fmt.Sprintf(" and %d more", 4-shown); !strings.Contains(text, want) {
		t.Errorf("the line does not end with %q: %s", want, text)
	}
	if strings.Contains(text, "](") {
		t.Errorf("the line holds a Markdown link: %s", text)
	}
}

func TestMessages_NameMatchedItems(t *testing.T) {
	t.Parallel()
	const want = "npm/<b>lodash 4.17.20 (fixed in 4.17.21)"
	snap := cveSnapshot{CVEID: "CVE-2026-0001", Description: "a flaw", MatchedPackages: store.MatchedPackages{
		Packages: []store.MatchedPackage{affectedPackage("<b>lodash", "4.17.20", "4.17.21")}, Total: 1,
	}}
	alert := []cveSnapshot{snap}
	digest := digestPayload{Frequency: DigestDaily, Scope: digestScopeWatchlists, TotalCount: 1, CVEs: alert}
	for kind, payload := range map[string]any{"alert": alert, "digest": digest} {
		body, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		slack, err := slackMessages(kind, body, "rule", "")
		if err != nil {
			t.Fatal(err)
		}
		var message slackMessage
		if err := json.Unmarshal(slack[0], &message); err != nil {
			t.Fatal(err)
		}
		found := false
		for _, block := range message.Blocks {
			found = found || block.Text != nil && strings.Contains(block.Text.Text, "\nMatched items: "+slackEscape(want)+"\nDescription: a flaw")
		}
		if !found {
			t.Errorf("Slack %s does not name the package: %s", kind, slack[0])
		}
		teams, err := teamsMessages(kind, body, "rule", "")
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(teams[0]), `"text":"Matched items: `+want+`"`) {
			t.Errorf("Teams %s does not name the package: %s", kind, teams[0])
		}
	}

	_, html, text, err := RenderAlert(alertTemplateData(alert, "rule", "", ""))
	if err != nil {
		t.Fatal(err)
	}
	checkEmail := func(kind, html, text string) {
		t.Helper()
		if !strings.Contains(html, "<strong>Matched items:</strong> npm/&lt;b&gt;lodash 4.17.20 (fixed in 4.17.21)<br>a flaw") {
			t.Errorf("%s email HTML does not name the package, escaped", kind)
		}
		if !strings.Contains(text, "\nMatched items: "+want+"\nDescription: a flaw\n") {
			t.Errorf("%s email text does not name the package: %s", kind, text)
		}
	}
	checkEmail("alert", html, text)
	if _, html, text, err = RenderDigest(digestTemplateData(digest, "report", "org", "")); err != nil {
		t.Fatal(err)
	}
	checkEmail("digest", html, text)

	snap.MatchedPackages = store.MatchedPackages{}
	if _, html, text, err = RenderAlert(alertTemplateData([]cveSnapshot{snap}, "rule", "", "")); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(html+text, "Matched items") {
		t.Error("the email of a CVE without a matched package has an empty line for it")
	}
}
