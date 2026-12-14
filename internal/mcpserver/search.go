// ABOUTME: The search_advisories tool: GET /cves with the tool's filters, each entry projected with a
// ABOUTME: cleaned summary, and smaller pages from the same cursor when a page does not fit the budget.
package mcpserver

import (
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/jsonschema-go/jsonschema"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/scarson/cvert-ops/internal/apiclient"
	"github.com/scarson/cvert-ops/internal/apiclient/gen"
)

// Search page sizes and the summary cut.
const (
	searchDefaultLimit = 20
	searchMaxLimit     = 50
	// searchSummaryChars is where an entry's cleaned description is cut, in characters.
	searchSummaryChars = 300
)

// Input bounds of search_advisories, in characters.
const (
	searchMaxQuery      = 1_000
	searchMaxSeverities = 10
	searchMaxSeverity   = 32
	searchMaxEcosystem  = 128
	searchMaxPackage    = 512
	searchMaxCWE        = 32
	searchMaxDate       = 64
	searchMaxCursor     = 2_048
)

const searchDescription = `Search the global CVE corpus (GET /api/v1/cves). It spends no request of the org's rate limit. Every input is optional, and filters combine.

Inputs:
- query: full-text search; quoted phrases and negation are supported.
- severity: a list of severities. Each is compared, without regard to case, with the severity stored for the CVE. The documented values are critical, high, medium, low and none. Values are not checked against a list, so a value no CVE holds matches nothing; unknown matches only a CVE whose stored severity is the text unknown; no value selects a CVE that has no severity. The stored severity can come from the CVSS v3 rating while min_cvss compares the v4 score, so the two filters can disagree for one CVE.
- in_cisa_kev: true or false.
- kev_ransomware_use: true, or false (which includes CVEs not in CISA KEV).
- kev_added_since: a date YYYY-MM-DD, read as 00:00 UTC; CVEs added to CISA KEV on or after it. It excludes CVEs not in KEV.
- ecosystem: an OSV ecosystem name; a name without a release matches every release. An unknown name is refused with status 422.
- package_name: an affected package name within ecosystem; it needs ecosystem.
- cwe_id: such as CWE-79.
- modified_since: keep CVEs whose modified time is at or after this point: a date YYYY-MM-DD (00:00 UTC that day) or an RFC 3339 timestamp with a UTC offset (2026-12-01T12:00:00Z).
- min_cvss: 0 to 10. It compares the CVSS v4 score where the CVE has one, and the CVSS v3 score otherwise; a CVE with neither does not match.
- min_epss: an EPSS probability from 0 to 1 (0.05 means 5 percent, not a percentage). A CVE with no EPSS score does not match.
- limit: entries per page, 1 to 50, default 20.
- cursor: the next_cursor of an earlier call. Send it with the same filters.

Result:
- items: one entry per CVE record:
  - id: the record's ID, usually a CVE ID; pass it to get_advisory, which takes IDs of up to 256 characters (a longer ID cannot be read with it).
  - url: the record's page in the web UI.
  - status: the record's stored status, such as PUBLISHED or REJECTED (compare without regard to case); null when none is stored.
  - severity: the severity stored for the record (compare without regard to case); null when none is stored.
  - cvss_v3, cvss_v4: base scores from 0 to 10; null when the record has none.
  - epss: the EPSS probability from 0 to 1; null when not scored.
  - in_cisa_kev, exploit_available: true or false.
  - modified: the record's date_modified (RFC 3339, UTC), which modified_since compares.
  - summary: the description, cut at 300 characters, with HTML tags removed, ordinary inline markdown links reduced to their text, and control and format characters other than tabs and newlines removed (other markup can remain, a link with nested brackets included); absent when the record has none. summary_truncated is true when it was cut.
- next_cursor: present when another page follows; absent on the last page. When a page does not fit this tool's result budget, the tool asks again from the same cursor for a page of half as many entries, so a page can hold fewer entries than limit while next_cursor is present. Pass next_cursor as given: it continues after the last entry shown, so these smaller pages skip no entry. The corpus can change between requests: a record modified between two pages can move out of the pages that remain, so paging is not a snapshot.
- continuation_unavailable: true, with no next_cursor, when the server's cursor for the next page is longer than the 2,048 characters this tool accepts as cursor. More entries may follow, and this tool cannot page to them; narrow the filters instead.

A cursor the server cannot decode is refused with type urn:cvert:error:invalid_cursor: search again from the first page. A filter value that does not parse is refused with status 422.

` + untrustedTextNote + " " + failureNote

// searchInput is search_advisories' input. Pointers tell an absent filter from an explicit
// zero or false, which is sent.
type searchInput struct {
	Query            *string  `json:"query,omitempty"`
	Severity         []string `json:"severity,omitempty"`
	InCISAKEV        *bool    `json:"in_cisa_kev,omitempty"`
	KEVRansomwareUse *bool    `json:"kev_ransomware_use,omitempty"`
	KEVAddedSince    *string  `json:"kev_added_since,omitempty"`
	Ecosystem        *string  `json:"ecosystem,omitempty"`
	PackageName      *string  `json:"package_name,omitempty"`
	CWEID            *string  `json:"cwe_id,omitempty"`
	ModifiedSince    *string  `json:"modified_since,omitempty"`
	MinCVSS          *float64 `json:"min_cvss,omitempty"`
	MinEPSS          *float64 `json:"min_epss,omitempty"`
	Limit            *int64   `json:"limit,omitempty"`
	Cursor           *string  `json:"cursor,omitempty"`
}

// searchSchema is search_advisories' input schema.
var searchSchema = func() *jsonschema.Schema {
	severity := boundedString(searchMaxSeverity, "A severity, compared without regard to case.")
	// A comma would split the value: the API reads severity as a comma-separated list.
	severity.Pattern = "^[^,]+$"
	s := closedObject(map[string]*jsonschema.Schema{
		"query": boundedString(searchMaxQuery, "Full-text search query."),
		"severity": {Type: "array", Items: severity, MinItems: intPtr(1), MaxItems: intPtr(searchMaxSeverities),
			Description: "Severities to match."},
		"in_cisa_kev":        {Type: "boolean"},
		"kev_ransomware_use": {Type: "boolean"},
		"kev_added_since": {Type: "string", Pattern: `^\d{4}-\d{2}-\d{2}$`, MaxLength: intPtr(10),
			Description: "A date, YYYY-MM-DD."},
		"ecosystem":    boundedString(searchMaxEcosystem, "An OSV ecosystem name."),
		"package_name": boundedString(searchMaxPackage, "An affected package name; needs ecosystem."),
		"cwe_id":       boundedString(searchMaxCWE, "A CWE ID such as CWE-79."),
		"modified_since": {Type: "string", MaxLength: intPtr(searchMaxDate),
			Pattern:     `^\d{4}-\d{2}-\d{2}([Tt]\d{2}:\d{2}:\d{2}(\.\d+)?([Zz]|[+-]\d{2}:\d{2}))?$`,
			Description: "A date YYYY-MM-DD or an RFC 3339 timestamp with a UTC offset."},
		"min_cvss": boundedNumber(0, 10, "Lowest CVSS base score, 0 to 10."),
		"min_epss": boundedNumber(0, 1, "Lowest EPSS probability, 0 to 1."),
		"limit": {Type: "integer", Minimum: floatPtr(1), Maximum: floatPtr(searchMaxLimit),
			Description: "Entries per page, 1 to 50, default 20."},
		"cursor": boundedString(searchMaxCursor, "The next_cursor of an earlier call."),
	})
	s.DependentRequired = map[string][]string{"package_name": {"ecosystem"}}
	return s
}()

func floatPtr(v float64) *float64 { return &v }

func searchAdvisoriesTool() toolDef {
	return toolDef{
		tool: &mcp.Tool{
			Name:        ToolSearchAdvisories,
			Description: searchDescription,
			InputSchema: searchSchema,
			Annotations: readOnlyAnnotations(),
		},
		routes: []apiRoute{{operation: apiclient.OpListCVEs, minRole: "viewer", watch: true}},
		add:    addTool((*Catalog).searchAdvisories),
	}
}

// params returns the API's query parameters for one page of limit entries from cursor.
func (in searchInput) params(limit int64) *gen.ListCvesParams {
	p := &gen.ListCvesParams{
		Q:                in.Query,
		KevAddedSince:    in.KEVAddedSince,
		Ecosystem:        in.Ecosystem,
		PackageName:      in.PackageName,
		CweId:            in.CWEID,
		DateFrom:         in.ModifiedSince,
		Cursor:           in.Cursor,
		Limit:            &limit,
		InCisaKev:        formatBool(in.InCISAKEV),
		KevRansomwareUse: formatBool(in.KEVRansomwareUse),
		CvssMin:          formatFloat(in.MinCVSS),
		EpssMin:          formatFloat(in.MinEPSS),
	}
	if len(in.Severity) > 0 {
		severity := in.Severity
		p.Severity = &severity
	}
	return p
}

func formatBool(b *bool) *string {
	if b == nil {
		return nil
	}
	s := strconv.FormatBool(*b)
	return &s
}

// formatFloat writes a number in plain decimal, the form the API parses.
func formatFloat(v *float64) *string {
	if v == nil {
		return nil
	}
	s := strconv.FormatFloat(*v, 'f', -1, 64)
	return &s
}

// searchEntry is one projected search result.
type searchEntry struct {
	ID               string   `json:"id"`
	URL              string   `json:"url"`
	Status           *string  `json:"status"`
	Severity         *string  `json:"severity"`
	CVSSv3           *float64 `json:"cvss_v3"`
	CVSSv4           *float64 `json:"cvss_v4"`
	EPSS             *float64 `json:"epss"`
	InCISAKEV        bool     `json:"in_cisa_kev"`
	ExploitAvailable bool     `json:"exploit_available"`
	Modified         string   `json:"modified"`
	Summary          string   `json:"summary,omitempty"`
	SummaryTruncated bool     `json:"summary_truncated"`
}

// searchResult is search_advisories' result.
type searchResult struct {
	Items []searchEntry `json:"items"`
	// NextCursor is the presented page's cursor exactly as the server gave it.
	NextCursor *string `json:"next_cursor,omitempty"`
	// ContinuationUnavailable is true when the server's cursor is longer than this tool's
	// cursor input accepts, so it is not returned.
	ContinuationUnavailable bool `json:"continuation_unavailable,omitempty"`
}

func (c *Catalog) searchPage(body gen.ListCVEsBody) searchResult {
	out := searchResult{Items: make([]searchEntry, 0, len(body.Items)), NextCursor: body.NextCursor}
	// A cursor the next call could not send is not returned: the schema would refuse it.
	if out.NextCursor != nil && utf8.RuneCountInString(*out.NextCursor) > searchMaxCursor {
		out.NextCursor, out.ContinuationUnavailable = nil, true
	}
	for _, item := range body.Items {
		e := searchEntry{
			ID:               item.CveId,
			URL:              c.advisoryURL(item.CveId),
			Status:           item.Status,
			Severity:         item.Severity,
			CVSSv3:           item.CvssV3Score,
			CVSSv4:           item.CvssV4Score,
			EPSS:             item.EpssScore,
			InCISAKEV:        item.InCisaKev,
			ExploitAvailable: item.ExploitAvailable,
			Modified:         item.DateModified.UTC().Format(time.RFC3339),
		}
		if item.DescriptionPrimary != nil {
			e.Summary, e.SummaryTruncated = cleanText(*item.DescriptionPrimary, searchSummaryChars)
		}
		out.Items = append(out.Items, e)
	}
	return out
}

// searchAdvisories fetches a page and, while it does not fit the budget, the page of half
// the limit from the same cursor with the same filters, so the cursor returned is that of
// the page shown and no entry is skipped. A single entry that does not fit has its summary
// cut further; one whose other fields alone do not fit is refused with result_too_large.
func (c *Catalog) searchAdvisories(exec *apiclient.Execution, call Call, in searchInput) (*mcp.CallToolResult, outcome) {
	limit := int64(searchDefaultLimit)
	if in.Limit != nil {
		limit = *in.Limit
	}
	for {
		res, err := call.Client.ListCVEs(exec, in.params(limit))
		if err != nil {
			return errorOutcome(c.describeCallError(exec.Context(), err))
		}
		page := c.searchPage(res.Value)
		if encodedLen(page) <= ResultBudget {
			return renderOutcome(page)
		}
		if len(page.Items) > 1 && limit > 1 {
			// A short page is halved from what it held, not from the limit asked for.
			limit = min(limit, int64(len(page.Items))) / 2
			continue
		}
		return fitOneSearchEntry(page)
	}
}

// fitOneSearchEntry cuts the summary of a page's one entry until the page fits.
func fitOneSearchEntry(page searchResult) (*mcp.CallToolResult, outcome) {
	if encodedLen(page) <= ResultBudget {
		return renderOutcome(page)
	}
	if len(page.Items) == 0 {
		return errorOutcome(errorBody{Kind: kindResultTooLarge, Operation: string(apiclient.OpListCVEs), Message: fmt.Sprintf(
			"The search page holds no entry but is larger than this tool's result budget of %d characters.", ResultBudget)})
	}
	e := &page.Items[0]
	summary, wasCut := e.Summary, e.SummaryTruncated
	if summary == "" {
		return entryTooLarge(e.ID)
	}
	// The page does not fit with the whole summary, so the summary is cut: measure the base
	// with the flag it will carry.
	e.Summary, e.SummaryTruncated = "", true
	base := encodedLen(page)
	if base > ResultBudget {
		return entryTooLarge(e.ID)
	}
	// The summary member adds its name, quotes and comma to the escaped text.
	room := ResultBudget - base - len(`,"summary":""`)
	if room > 0 {
		var cut bool
		e.Summary, cut = cutEscaped(summary, room)
		if !cut && !wasCut {
			// The whole summary fits only with the shorter flag; it is cut by one more unit.
			e.Summary, _ = cutEscaped(summary, room-1)
		}
	}
	return renderOutcome(page)
}

// entryTooLarge is the error for a search entry whose fields other than its summary do not
// fit the budget. It names get_advisory only for an ID that tool's schema admits.
func entryTooLarge(id string) (*mcp.CallToolResult, outcome) {
	advice := "read it with get_advisory"
	if utf8.RuneCountInString(id) > advisoryMaxID || strings.ContainsAny(id, "/ \t\n\r\v\f") {
		advice = fmt.Sprintf("its ID is not one get_advisory takes (at most %d characters, with no space or slash), so it cannot be read with get_advisory", advisoryMaxID)
	}
	return errorOutcome(errorBody{Kind: kindResultTooLarge, Operation: string(apiclient.OpListCVEs), Message: fmt.Sprintf(
		"The search entry %s is larger than this tool's result budget of %d characters even without its summary; %s.",
		boundedID(id), ResultBudget, advice)})
}

// boundedID is an ID quoted in a message, cut so that the message stays short.
func boundedID(id string) string {
	cut, truncated := cutEscaped(id, 128)
	if truncated {
		return fmt.Sprintf("%q (cut)", cut)
	}
	return fmt.Sprintf("%q", cut)
}
