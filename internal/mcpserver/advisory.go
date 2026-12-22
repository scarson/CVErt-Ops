// ABOUTME: The get_advisory tool: GET /cves/{id}, projected with its description cleaned and its lists
// ABOUTME: capped, then shortened in a fixed order with omitted counts until the result fits the budget.
package mcpserver

import (
	"fmt"
	"regexp"
	"time"
	"unicode/utf8"

	"github.com/google/jsonschema-go/jsonschema"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/scarson/cvert-ops/internal/apiclient"
	"github.com/scarson/cvert-ops/internal/apiclient/gen"
)

// Caps of get_advisory's lists, and its description cut, in characters.
const (
	advisoryMaxPackages     = 50
	advisoryMaxCPEMatches   = 50
	advisoryMaxCNAEntries   = 20
	advisoryMaxCNAVersions  = 20
	advisoryMaxReferences   = 20
	advisoryDescriptionChar = 4_000
	advisoryMaxID           = 256
)

var getAdvisoryDescription = `Read one stored CVE or advisory record (GET /api/v1/cves/{id}). id may be an advisory ID that is not a CVE ID, such as an advisory_id that check_components lists. ` + corpusRateNote + ` An ID the corpus does not hold is a tool error with status 404.

Result:
- id, url, status, severity, cvss_v3, cvss_v4, epss, in_cisa_kev, exploit_available, modified: as search_advisories gives them.
- kev_ransomware_use: CISA KEV records known use in ransomware campaigns; false when the CVE is not in KEV.
- kev_date_added: the calendar date CISA added the CVE to KEV, YYYY-MM-DD with no time; null when it is not in KEV.
- kev_due_date: the calendar date by which CISA requires US federal agencies to remediate it, YYYY-MM-DD with no time; null when it is not in KEV.
- published: when the record was published (RFC 3339, UTC); null when no source gives a date.
- description: cut at 4,000 characters, with HTML tags removed, ordinary inline markdown links reduced to their text, and control and format characters other than tabs and newlines removed (other markup can remain, a link with nested brackets included); absent when there is none. description_truncated is true when it was cut.
- cwe_ids: the record's CWE IDs.
- affected_packages: package ranges as {ecosystem, package, namespace, range_type, introduced, fixed, last_affected}. introduced is the lower bound, inclusive; fixed is the upper bound, exclusive; last_affected is the upper bound, inclusive: the last version known to be affected. A range usually has fixed or last_affected, not both. A bound, the range type and the namespace are null when the range has none.
- cpe_matches: NVD's affected CPEs with their version ranges, one entry per range, as {cpe, version_start_including, version_start_excluding, version_end_including, version_end_excluding}; a bound is null when absent, and a CPE that carries its version in the string has none. Empty until an NVD record with configurations is ingested.
- cna_affected: products and versions as the CVE Numbering Authority published them, as {vendor, product, package_name, default_status, versions}. default_status (affected, unaffected or unknown) is the status of versions that the CNA's complete versions list, as the server holds it, does not mention. When versions_omitted is greater than 0, this tool left versions out, and a version not shown must never be classified from default_status: it may be in the part left out. Each version entry is as the CNA wrote it: version, less_than, less_than_or_equal, status (affected, unaffected or unknown), version_type and changes. When the CVE record does not name Microsoft, the list also holds the products Microsoft's own advisory names as affected, with an upper bound where it gives one and never a lower bound. Empty until a record carrying this data is ingested, so an empty list does not mean the CNA published none.
- references: {url, tags}.

The record has no list of CVE IDs: advisory IDs and CVE IDs differ, and check_components gives each listed advisory's cve_ids. Lists hold at most 50 affected_packages, 50 cpe_matches, 20 cna_affected entries of at most 20 versions each, and 20 references. Each list has a count of the entries this tool left out (affected_packages_omitted, cpe_matches_omitted, cna_affected_omitted with versions_omitted on each entry, references_omitted). When the result would exceed this tool's budget it leaves out more, from the end of each list: references first, then CNA entries, then CPE matches, then package ranges. An entry left out says nothing about the component it would name. Identifiers, CPEs and version strings are returned as the server gave them; only the description is cleaned.

` + untrustedTextNote + " " + failureNote

// getAdvisoryInput is get_advisory's input.
type getAdvisoryInput struct {
	ID string `json:"id"`
}

// advisoryIDPattern is the pattern of get_advisory's id: a slash or a space would name
// another route or no record.
const advisoryIDPattern = `^[^\s/]+$`

// advisoryIDRegexp is advisoryIDPattern compiled as the SDK's schema validator compiles a
// pattern, with Go's regexp.
var advisoryIDRegexp = regexp.MustCompile(advisoryIDPattern)

var getAdvisorySchema = func() *jsonschema.Schema {
	id := boundedString(advisoryMaxID, "A CVE ID or another advisory ID.")
	id.Pattern = advisoryIDPattern
	return closedObject(map[string]*jsonschema.Schema{"id": id}, "id")
}()

// advisoryIDAdmitted reports whether get_advisory reads id: its input schema admits 1 to
// advisoryMaxID characters matching advisoryIDPattern, and the client refuses an ID with a
// RecordIDFault.
func advisoryIDAdmitted(id string) bool {
	n := utf8.RuneCountInString(id)
	return n >= 1 && n <= advisoryMaxID && advisoryIDRegexp.MatchString(id) && apiclient.RecordIDFault(id) == ""
}

func getAdvisoryTool() toolDef {
	return toolDef{
		tool: &mcp.Tool{
			Name:        ToolGetAdvisory,
			Description: getAdvisoryDescription,
			InputSchema: getAdvisorySchema,
			Annotations: readOnlyAnnotations(),
		},
		routes: []apiRoute{{operation: apiclient.OpGetCVE, minRole: "viewer", watch: true}},
		add:    addTool((*Catalog).getAdvisory),
	}
}

type advisoryPackage struct {
	Ecosystem    string  `json:"ecosystem"`
	Package      string  `json:"package"`
	Namespace    *string `json:"namespace"`
	RangeType    *string `json:"range_type"`
	Introduced   *string `json:"introduced"`
	Fixed        *string `json:"fixed"`
	LastAffected *string `json:"last_affected"`
}

type advisoryCPEMatch struct {
	CPE                   string  `json:"cpe"`
	VersionStartIncluding *string `json:"version_start_including"`
	VersionStartExcluding *string `json:"version_start_excluding"`
	VersionEndIncluding   *string `json:"version_end_including"`
	VersionEndExcluding   *string `json:"version_end_excluding"`
}

type advisoryCNA struct {
	Vendor          *string                  `json:"vendor"`
	Product         *string                  `json:"product"`
	PackageName     *string                  `json:"package_name"`
	DefaultStatus   *string                  `json:"default_status"`
	Versions        []gen.CNAVersionResponse `json:"versions"`
	VersionsOmitted int                      `json:"versions_omitted"`
}

type advisoryReference struct {
	URL  string   `json:"url"`
	Tags []string `json:"tags"`
}

// advisoryResult is get_advisory's result.
type advisoryResult struct {
	ID                      string              `json:"id"`
	URL                     string              `json:"url"`
	Status                  *string             `json:"status"`
	Severity                *string             `json:"severity"`
	CVSSv3                  *float64            `json:"cvss_v3"`
	CVSSv4                  *float64            `json:"cvss_v4"`
	EPSS                    *float64            `json:"epss"`
	InCISAKEV               bool                `json:"in_cisa_kev"`
	KEVRansomwareUse        bool                `json:"kev_ransomware_use"`
	KEVDateAdded            *string             `json:"kev_date_added"`
	KEVDueDate              *string             `json:"kev_due_date"`
	ExploitAvailable        bool                `json:"exploit_available"`
	Published               *string             `json:"published"`
	Modified                string              `json:"modified"`
	Description             string              `json:"description,omitempty"`
	DescriptionTruncated    bool                `json:"description_truncated"`
	CWEIDs                  []string            `json:"cwe_ids"`
	AffectedPackages        []advisoryPackage   `json:"affected_packages"`
	AffectedPackagesOmitted int                 `json:"affected_packages_omitted"`
	CPEMatches              []advisoryCPEMatch  `json:"cpe_matches"`
	CPEMatchesOmitted       int                 `json:"cpe_matches_omitted"`
	CNAAffected             []advisoryCNA       `json:"cna_affected"`
	CNAAffectedOmitted      int                 `json:"cna_affected_omitted"`
	References              []advisoryReference `json:"references"`
	ReferencesOmitted       int                 `json:"references_omitted"`
}

func (c *Catalog) getAdvisory(exec *apiclient.Execution, call Call, in getAdvisoryInput) (*mcp.CallToolResult, outcome) {
	res, err := call.Client.GetCVE(exec, in.ID)
	if err != nil {
		return errorOutcome(c.describeCallError(exec.Context(), err))
	}
	out := c.projectAdvisory(res.Value)
	if !fitAdvisory(&out) {
		return errorOutcome(errorBody{Kind: kindResultTooLarge, Operation: string(apiclient.OpGetCVE), RequestID: res.RequestID,
			Message: fmt.Sprintf("The record %s is larger than this tool's result budget of %d characters even with every list left out.",
				boundedID(out.ID), ResultBudget)})
	}
	return renderOutcome(out)
}

// projectAdvisory projects d with each list capped at its limit.
func (c *Catalog) projectAdvisory(d gen.CVEDetail) advisoryResult {
	out := advisoryResult{
		ID:               d.CveId,
		URL:              c.advisoryURL(d.CveId),
		Status:           d.Status,
		Severity:         d.Severity,
		CVSSv3:           d.CvssV3Score,
		CVSSv4:           d.CvssV4Score,
		EPSS:             d.EpssScore,
		InCISAKEV:        d.InCisaKev,
		KEVRansomwareUse: d.KevRansomwareUse,
		ExploitAvailable: d.ExploitAvailable,
		Modified:         d.DateModified.UTC().Format(time.RFC3339),
		CWEIDs:           d.CweIds,
	}
	if out.CWEIDs == nil {
		out.CWEIDs = []string{}
	}
	if d.KevDateAdded != nil {
		s := d.KevDateAdded.Format(time.DateOnly)
		out.KEVDateAdded = &s
	}
	if d.KevDueDate != nil {
		s := d.KevDueDate.Format(time.DateOnly)
		out.KEVDueDate = &s
	}
	if d.DatePublished != nil {
		s := d.DatePublished.UTC().Format(time.RFC3339)
		out.Published = &s
	}
	if d.DescriptionPrimary != nil {
		out.Description, out.DescriptionTruncated = cleanText(*d.DescriptionPrimary, advisoryDescriptionChar)
	}

	out.AffectedPackages = make([]advisoryPackage, 0, min(len(d.AffectedPackages), advisoryMaxPackages))
	for _, p := range d.AffectedPackages[:min(len(d.AffectedPackages), advisoryMaxPackages)] {
		out.AffectedPackages = append(out.AffectedPackages, advisoryPackage{Ecosystem: p.Ecosystem, Package: p.PackageName,
			Namespace: p.Namespace, RangeType: p.RangeType, Introduced: p.Introduced, Fixed: p.Fixed, LastAffected: p.LastAffected})
	}
	out.AffectedPackagesOmitted = len(d.AffectedPackages) - len(out.AffectedPackages)

	out.CPEMatches = make([]advisoryCPEMatch, 0, min(len(d.AffectedCpeMatches), advisoryMaxCPEMatches))
	for _, m := range d.AffectedCpeMatches[:min(len(d.AffectedCpeMatches), advisoryMaxCPEMatches)] {
		out.CPEMatches = append(out.CPEMatches, advisoryCPEMatch{CPE: m.Cpe, VersionStartIncluding: m.VersionStartIncluding,
			VersionStartExcluding: m.VersionStartExcluding, VersionEndIncluding: m.VersionEndIncluding, VersionEndExcluding: m.VersionEndExcluding})
	}
	out.CPEMatchesOmitted = len(d.AffectedCpeMatches) - len(out.CPEMatches)

	out.CNAAffected = make([]advisoryCNA, 0, min(len(d.CnaAffected), advisoryMaxCNAEntries))
	for _, a := range d.CnaAffected[:min(len(d.CnaAffected), advisoryMaxCNAEntries)] {
		versions := a.Versions[:min(len(a.Versions), advisoryMaxCNAVersions)]
		if versions == nil {
			versions = []gen.CNAVersionResponse{}
		}
		out.CNAAffected = append(out.CNAAffected, advisoryCNA{Vendor: a.Vendor, Product: a.Product, PackageName: a.PackageName,
			DefaultStatus: a.DefaultStatus, Versions: versions, VersionsOmitted: len(a.Versions) - len(versions)})
	}
	out.CNAAffectedOmitted = len(d.CnaAffected) - len(out.CNAAffected)

	out.References = make([]advisoryReference, 0, min(len(d.References), advisoryMaxReferences))
	for _, r := range d.References[:min(len(d.References), advisoryMaxReferences)] {
		tags := r.Tags
		if tags == nil {
			tags = []string{}
		}
		out.References = append(out.References, advisoryReference{URL: r.Url, Tags: tags})
	}
	out.ReferencesOmitted = len(d.References) - len(out.References)
	return out
}

// fitAdvisory leaves out entries from the end of the lists, references first, then CNA
// entries, CPE matches and package ranges, until out fits ResultBudget, counting each in its
// list's omitted count. It reports false when out does not fit with every list empty.
func fitAdvisory(out *advisoryResult) bool {
	for encodedLen(out) > ResultBudget {
		switch {
		case len(out.References) > 0:
			out.References = out.References[:len(out.References)-1]
			out.ReferencesOmitted++
		case len(out.CNAAffected) > 0:
			out.CNAAffected = out.CNAAffected[:len(out.CNAAffected)-1]
			out.CNAAffectedOmitted++
		case len(out.CPEMatches) > 0:
			out.CPEMatches = out.CPEMatches[:len(out.CPEMatches)-1]
			out.CPEMatchesOmitted++
		case len(out.AffectedPackages) > 0:
			out.AffectedPackages = out.AffectedPackages[:len(out.AffectedPackages)-1]
			out.AffectedPackagesOmitted++
		default:
			return false
		}
	}
	return true
}
