// ABOUTME: Template data structs for alert and digest email rendering.
// ABOUTME: CVESummary is converted from cveSnapshot at render time with nil-safe accessors.
package notify

import (
	"net/url"
	"strings"
	"unicode/utf8"

	"github.com/scarson/cvert-ops/internal/textclean"
)

// CVESummary is the template-ready representation of a CVE for email rendering.
type CVESummary struct {
	CVEID        string
	Severity     string
	CVSSV3Score  *float64
	CVSSV4Score  *float64
	EPSSScore    *float64
	Description  string
	ExploitAvail bool
	InCISAKEV    bool
	DetailURL    string
	MatchedItems string // the packages with a version that match, unless empty
}

// AlertTemplateData is the context passed to alert email templates.
type AlertTemplateData struct {
	RuleName    string
	RuleID      string
	CVEs        []CVESummary
	TotalCount  int
	Truncated   bool // CVEs lists fewer than TotalCount
	ViewAllURL  string
	CVErtOpsURL string
}

// ResolutionSummary is a CVE in a resolution email, with why it stopped matching.
type ResolutionSummary struct {
	CVESummary
	Reason string
}

// ResolutionTemplateData is the context passed to resolution email templates.
type ResolutionTemplateData struct {
	RuleName    string
	RuleID      string
	CVEs        []ResolutionSummary
	TotalCount  int
	Truncated   bool // CVEs lists fewer than TotalCount
	ViewAllURL  string
	CVErtOpsURL string
}

// DigestTemplateData is the context passed to digest email templates.
type DigestTemplateData struct {
	Title       string // "Daily Digest" or "Weekly Digest"
	OrgName     string
	ReportName  string
	Date        string
	CVEs        []CVESummary
	TotalCount  int
	Truncated   bool
	DeletedText string // says how many of the report's watchlists were deleted, unless empty
	EmptyText   string // shown when CVEs is empty
	EmptyNote   string // shown below EmptyText, unless empty
	ViewAllURL  string
	AISummary   string
	CVErtOpsURL string
}

// emailCVECap is the most CVEs one alert, resolution or digest email lists (PLAN.md §12.1).
const emailCVECap = 25

// emailMatchedItemsMaxLen is the limit on the text of a CVE's matched packages in an email. It
// has room for matchedItemsShown packages of any length.
const emailMatchedItemsMaxLen = 500

// alertTemplateData builds an alert email's template data from a delivery's payload.
func alertTemplateData(snaps []cveSnapshot, ruleName, ruleID, externalURL string) AlertTemplateData {
	listed := snaps[:min(len(snaps), emailCVECap)]
	return AlertTemplateData{
		RuleName:    ruleName,
		RuleID:      ruleID,
		CVEs:        snapshotsToCVESummaries(listed, externalURL),
		TotalCount:  len(snaps),
		Truncated:   len(snaps) > len(listed),
		ViewAllURL:  ruleURL(externalURL, ruleID),
		CVErtOpsURL: externalURL,
	}
}

// resolutionTemplateData builds a resolution email's template data from a delivery's payload.
func resolutionTemplateData(items []resolutionSnapshot, ruleName, ruleID, externalURL string) ResolutionTemplateData {
	listed := items[:min(len(items), emailCVECap)]
	return ResolutionTemplateData{
		RuleName:    ruleName,
		RuleID:      ruleID,
		CVEs:        resolutionsToSummaries(listed, externalURL),
		TotalCount:  len(items),
		Truncated:   len(items) > len(listed),
		ViewAllURL:  ruleURL(externalURL, ruleID),
		CVErtOpsURL: externalURL,
	}
}

// ruleURL returns the URL of an alert rule's page in the CVErt Ops UI under baseURL, or
// baseURL when there is no rule or no base URL.
func ruleURL(baseURL, ruleID string) string {
	if baseURL == "" || ruleID == "" {
		return baseURL
	}
	return strings.TrimRight(baseURL, "/") + "/alert-rules/" + ruleID
}

// resolutionsToSummaries converts resolution payload items to template-ready summaries.
func resolutionsToSummaries(items []resolutionSnapshot, baseURL string) []ResolutionSummary {
	snaps := make([]cveSnapshot, len(items))
	for i, item := range items {
		snaps[i] = item.cveSnapshot
	}
	out := make([]ResolutionSummary, len(items))
	for i, summary := range snapshotsToCVESummaries(snaps, baseURL) {
		out[i] = ResolutionSummary{CVESummary: summary, Reason: textclean.OneLine(items[i].Reason)}
	}
	return out
}

// snapshotsToCVESummaries converts delivery payload snapshots to template-ready summaries.
// Puts text from the feeds on one line, truncates descriptions to 280 runes and constructs
// detail URLs.
func snapshotsToCVESummaries(snaps []cveSnapshot, baseURL string) []CVESummary {
	out := make([]CVESummary, len(snaps))
	for i, s := range snaps {
		sev := ""
		if s.Severity != nil {
			sev = textclean.OneLine(*s.Severity)
		}
		desc := truncateRunes(textclean.OneLine(s.Description), 280, "...")
		cveID := textclean.OneLine(s.CVEID)
		var detailURL string
		if baseURL != "" {
			detailURL = cveDetailURL(baseURL, cveID)
		}
		out[i] = CVESummary{
			CVEID:        cveID,
			Severity:     sev,
			CVSSV3Score:  s.CVSSV3Score,
			CVSSV4Score:  s.CVSSV4Score,
			EPSSScore:    s.EPSSScore,
			Description:  desc,
			ExploitAvail: s.ExploitAvail,
			InCISAKEV:    s.InCISAKEV,
			DetailURL:    detailURL,
			MatchedItems: matchedItemsText(s.MatchedPackages, emailMatchedItemsMaxLen, utf16RuneLen, textclean.OneLine),
		}
	}
	return out
}

// cveDetailURL returns the URL of a CVE's page in the CVErt Ops UI under baseURL.
// Trailing slashes on baseURL are dropped, so the path has one slash before "cves".
func cveDetailURL(baseURL, cveID string) string {
	return strings.TrimRight(baseURL, "/") + "/cves/" + url.PathEscape(cveID)
}

// truncateRunes returns s unchanged when it has at most maxRunes runes; otherwise the
// longest prefix of whole runes that, followed by suffix, is maxRunes runes long. It
// never splits a UTF-8 sequence. When maxRunes is less than the suffix's length, the
// result is the suffix alone.
func truncateRunes(s string, maxRunes int, suffix string) string {
	if utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	keep := max(0, maxRunes-utf8.RuneCountInString(suffix))
	count := 0
	for i := range s {
		if count == keep {
			return s[:i] + suffix
		}
		count++
	}
	return s
}
