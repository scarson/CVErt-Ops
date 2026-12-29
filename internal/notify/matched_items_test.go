// ABOUTME: Tests how each message format names the packages with a version that match a CVE.
// ABOUTME: Covers fixes, the mark on a match that is not confirmed, long lists and text from outside.
package notify

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/scarson/cvert-ops/internal/check"
	"github.com/scarson/cvert-ops/internal/store"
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
	long := affectedPackage(strings.Repeat("n", 255), strings.Repeat("1", 256), strings.Repeat("2", 256))
	for name, tc := range map[string]struct {
		matched store.MatchedPackages
		maxLen  int
		want    string
	}{
		"none":     {store.MatchedPackages{}, 500, ""},
		"fix":      {store.MatchedPackages{Packages: []store.MatchedPackage{lodash}, Total: 1}, 500, "npm/lodash 4.17.20 (fixed in 4.17.21)"},
		"no fix":   {store.MatchedPackages{Packages: []store.MatchedPackage{affectedPackage("left-pad", "1.0.0", "")}, Total: 1}, 500, "npm/left-pad 1.0.0"},
		"unsure":   {store.MatchedPackages{Packages: []store.MatchedPackage{lodash, unsure}, Total: 2}, 500, "npm/lodash 4.17.20 (fixed in 4.17.21), npm/fastify 5.0.0 (not confirmed)"},
		"many":     {store.MatchedPackages{Packages: []store.MatchedPackage{unsure, unsure, unsure, unsure}, Total: 40}, 500, strings.Repeat("npm/fastify 5.0.0 (not confirmed), ", 2) + "npm/fastify 5.0.0 (not confirmed) and 37 more"},
		"no room":  {store.MatchedPackages{Packages: []store.MatchedPackage{lodash, long}, Total: 2}, matchedItemsMinRoom, "npm/lodash 4.17.20 (fixed in 4.17.21) and 1 more"},
		"one line": {store.MatchedPackages{Packages: []store.MatchedPackage{affectedPackage("a\nCVE: x", "1\u202e", "")}, Total: 1}, 500, "npm/a CVE: x 1"},
	} {
		if got := matchedItemsText(tc.matched, tc.maxLen, utf16RuneLen); got != tc.want {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
	long.Ecosystem = strings.Repeat("e", 64)
	got := matchedItemsText(store.MatchedPackages{Packages: []store.MatchedPackage{long, long}, Total: 999_999}, matchedItemsMinRoom, utf16RuneLen)
	if n := textLen(got, utf16RuneLen); n > matchedItemsMinRoom {
		t.Errorf("longest text is %d long, want at most %d: %q", n, matchedItemsMinRoom, got)
	}
	if !strings.HasSuffix(got, " and 999998 more") {
		t.Errorf("longest text %q does not end with the count of the others", got)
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
