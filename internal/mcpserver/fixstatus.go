// ABOUTME: The get_fix_status tool: GET /cves/{id}/fix-status with every release summary kept and package
// ABOUTME: entries cut to the budget: an entry that explains each release first, then whole packages round-robin.
package mcpserver

import (
	"fmt"
	"strings"
	"time"

	"github.com/google/jsonschema-go/jsonschema"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/scarson/cvert-ops/internal/apiclient"
	"github.com/scarson/cvert-ops/internal/apiclient/gen"
	"github.com/scarson/cvert-ops/internal/ecosystem"
)

// Value lists the get_fix_status description names, as openapi.json declares them.
var (
	fixReleaseStatuses = []string{"affected_no_fix", "under_investigation", "fix_deferred", "will_not_fix", "out_of_support",
		"fixed_version_unknown", "fixed", "not_affected"}
	fixPackageStatuses = []string{"fixed", "fixed_version_unknown", "affected_no_fix", "not_affected", "fix_deferred",
		"will_not_fix", "out_of_support", "under_investigation"}
	fixPackageKinds       = []string{"source", "unknown"}
	fixSources            = []string{"osv", "redhat"}
	fixSourcesUnavailable = []string{"osv", "redhat"}
	fixFixedAtSources     = []string{"distribution_advisory", "first_seen", "unknown"}
)

var getFixStatusDescription = `Has each Linux distribution release shipped a fix for a CVE (GET /api/v1/cves/{cve_id}/fix-status)? Data comes from OSV distribution advisories and per-CVE tracker records, and from the Red Hat Security Data API. ` + corpusRateNote + ` A CVE the corpus does not hold is a tool error with status 404.

Result:
- cve_id; cve_status: the CVE's status as its sources state it, such as PUBLISHED or REJECTED; null when no source states one. A rejected or withdrawn CVE has no releases.
- published: when the CVE was published (RFC 3339, UTC); null when no source gives a date.
- sources_unavailable: sources (` + strings.Join(fixSourcesUnavailable, ", ") + `) some of whose stored data for this CVE could not be read; the rest of the answer is still given, without the entries of the data that could not be read.
- releases: one entry per distribution release with data about the CVE. A release that is not listed was not returned: it may have no data, its source data may be unreadable (see sources_unavailable), or the CVE is rejected or withdrawn, which gives no releases at all. Its absence is not a statement that it is unaffected. Each release:
  - ecosystem: the OSV ecosystem name of the release, which names the release stream, such as Debian:12, Ubuntu:22.04:LTS, Ubuntu:Pro:FIPS-updates:22.04:LTS or Red Hat:enterprise_linux:9. Releases from the Red Hat Security Data API are separate from OSV's Red Hat releases, which name a repository stream.
  - status: the worst of its package entries' statuses, worst first: ` + strings.Join(fixReleaseStatuses, ", ") + `.
  - lists_fixes_only: true when this release's data lists only issued fixes, so a package it does not list is not shown to be unaffected.
  - days_unfixed: whole days since publication for a release whose status is affected_no_fix, under_investigation or fix_deferred; null otherwise, or when the CVE has no published date.
  - package_entry_count: how many package entries the release has (entries, not package names: one package can have a statement from each source).
  - packages: package entries as {name, package_kind, source, status, fixed_version, fixed_at, fixed_at_source}, in the server's order (by package name).
    - package_kind: source (the entry names a source package) or unknown (the kind is not known). Values: ` + strings.Join(fixPackageKinds, ", ") + `.
    - source: osv (OSV distribution advisories and tracker records) or redhat (the Red Hat Security Data API). Values: ` + strings.Join(fixSources, ", ") + `.
    - status, one of: ` + strings.Join(fixPackageStatuses, ", ") + `. fixed: a fix has shipped, at fixed_version. fixed_version_unknown: the distribution states which versions are affected and not which version fixes it, or its version range could not be read; this does not say whether a fix has shipped. affected_no_fix: affected with no fix. not_affected, fix_deferred, will_not_fix, out_of_support and under_investigation are Red Hat's package states.
    - fixed_version: null unless status is fixed, and null for a Red Hat fix whose package names no version. A Red Hat RPM version includes the epoch, as 1:3.0.7-27.el9; a Red Hat container image fix gives the image digest or tag, with the image repository as name.
    - fixed_at: when the fix appeared (RFC 3339, UTC); null unless status is fixed, and null when its date is unknown. fixed_at_source, null unless status is fixed, says where it comes from: ` + strings.Join(fixFixedAtSources, ", ") + `.
  - packages_omitted: how many of the release's package entries this tool left out to fit its result budget.
- packages_omitted_total: the package entries left out over all releases.

Every release summary is kept. When package entries must be left out, each release keeps first, when it fits, an entry whose status is the release's status; then whole packages (every entry of one package name, compared without regard to case as the server sorts them) are kept round-robin across releases. A release can show no entry at all, with every entry counted in packages_omitted. An omitted package's status cannot be inferred from its release's status. The REST operation GET /api/v1/cves/{cve_id}/fix-status returns the whole inventory. When the release summaries alone do not fit, the result is a tool error of kind result_too_large with the release count.

Package names, ecosystems and versions are returned as the server gave them. ` + untrustedTextNote + " " + failureNote

// getFixStatusInput is get_fix_status' input.
type getFixStatusInput struct {
	CVEID string `json:"cve_id"`
}

var getFixStatusSchema = closedObject(map[string]*jsonschema.Schema{
	"cve_id": {Type: "string", Pattern: `^CVE-\d{4}-\d{4,}$`, MaxLength: intPtr(32), Description: "A CVE ID, such as CVE-2024-3094."},
}, "cve_id")

func getFixStatusTool() toolDef {
	return toolDef{
		tool: &mcp.Tool{
			Name:        ToolGetFixStatus,
			Description: getFixStatusDescription,
			InputSchema: getFixStatusSchema,
			Annotations: readOnlyAnnotations(),
		},
		routes: []apiRoute{{operation: apiclient.OpGetCVEFixStatus, minRole: "viewer", watch: true}},
		add:    addTool((*Catalog).getFixStatus),
	}
}

type fixPackage struct {
	Name          string  `json:"name"`
	PackageKind   string  `json:"package_kind"`
	Source        string  `json:"source"`
	Status        string  `json:"status"`
	FixedVersion  *string `json:"fixed_version"`
	FixedAt       *string `json:"fixed_at"`
	FixedAtSource *string `json:"fixed_at_source"`
}

type fixRelease struct {
	Ecosystem         string       `json:"ecosystem"`
	Status            string       `json:"status"`
	ListsFixesOnly    bool         `json:"lists_fixes_only"`
	DaysUnfixed       *int64       `json:"days_unfixed"`
	PackageEntryCount int          `json:"package_entry_count"`
	Packages          []fixPackage `json:"packages"`
	PackagesOmitted   int          `json:"packages_omitted"`
}

// fixStatusResult is get_fix_status' result.
type fixStatusResult struct {
	CVEID                string       `json:"cve_id"`
	CVEStatus            *string      `json:"cve_status"`
	Published            *string      `json:"published"`
	SourcesUnavailable   []string     `json:"sources_unavailable"`
	Releases             []fixRelease `json:"releases"`
	PackagesOmittedTotal int          `json:"packages_omitted_total"`
	// UnsupportedValues counts enum values the client does not know; each is shown as received.
	UnsupportedValues int `json:"unsupported_values,omitempty"`
}

func (c *Catalog) getFixStatus(exec *apiclient.Execution, call Call, in getFixStatusInput) (*mcp.CallToolResult, outcome) {
	res, err := call.Client.GetCVEFixStatus(exec, in.CVEID)
	if err != nil {
		return errorOutcome(c.describeCallError(exec.Context(), err))
	}
	out, ok := fitFixStatus(res.Value, len(res.Unsupported))
	if !ok {
		return errorOutcome(errorBody{Kind: kindResultTooLarge, Operation: string(apiclient.OpGetCVEFixStatus), RequestID: res.RequestID,
			Message: fmt.Sprintf("The fix status of %s has %d releases, whose summaries alone are larger than this tool's result budget of %d characters; "+
				"no partial inventory is given. GET /api/v1/cves/%s/fix-status returns the whole answer.",
				boundedID(res.Value.CveId), len(res.Value.Releases), ResultBudget, res.Value.CveId)})
	}
	return renderOutcome(out)
}

func projectFixPackage(p gen.CVEFixStatusPackage) fixPackage {
	out := fixPackage{Name: p.Name, PackageKind: string(p.PackageKind), Source: string(p.Source), Status: string(p.Status),
		FixedVersion: p.FixedVersion}
	if p.FixedAt != nil {
		s := p.FixedAt.UTC().Format(time.RFC3339)
		out.FixedAt = &s
	}
	if p.FixedAtSource != nil {
		s := string(*p.FixedAtSource)
		out.FixedAtSource = &s
	}
	return out
}

// fitFixStatus projects fs with every release summary and as many package entries as fit
// ResultBudget, chosen in this order: for each release in order, the first entry whose status
// is the release's status, when it fits; then, round-robin across releases, the next whole
// package (every entry of one name) that fits, a release stopping at the first that does
// not. Kept entries are shown in the server's order. It reports false when the release
// summaries alone do not fit.
func fitFixStatus(fs gen.CVEFixStatus, unsupported int) (fixStatusResult, bool) {
	out := fixStatusResult{CVEID: fs.CveId, CVEStatus: fs.CveStatus, SourcesUnavailable: make([]string, 0, len(fs.SourcesUnavailable)),
		Releases: make([]fixRelease, len(fs.Releases)), UnsupportedValues: unsupported}
	if fs.Published != nil {
		s := fs.Published.UTC().Format(time.RFC3339)
		out.Published = &s
	}
	for _, s := range fs.SourcesUnavailable {
		out.SourcesUnavailable = append(out.SourcesUnavailable, string(s))
	}
	projected := make([][]fixPackage, len(fs.Releases))
	for i, rel := range fs.Releases {
		out.Releases[i] = fixRelease{Ecosystem: rel.Ecosystem, Status: string(rel.Status), ListsFixesOnly: rel.ListsFixesOnly,
			DaysUnfixed: rel.DaysUnfixed, PackageEntryCount: len(rel.Packages), Packages: []fixPackage{}, PackagesOmitted: len(rel.Packages)}
		out.PackagesOmittedTotal += len(rel.Packages)
		projected[i] = make([]fixPackage, len(rel.Packages))
		for j, p := range rel.Packages {
			projected[i][j] = projectFixPackage(p)
		}
	}
	// The base holds every summary, no entry, and each omitted count at its largest, so
	// every count shown later has at most as many digits.
	room := ResultBudget - encodedLen(out)
	if room < 0 {
		return fixStatusResult{}, false
	}
	kept := make([][]bool, len(fs.Releases))
	keptAny := make([]bool, len(fs.Releases))
	take := func(i int, entries []int) bool {
		cost := 0
		for k, j := range entries {
			cost += encodedLen(projected[i][j])
			if k > 0 || keptAny[i] {
				cost++ // the comma before it
			}
		}
		if cost > room {
			return false
		}
		room -= cost
		for _, j := range entries {
			kept[i][j] = true
		}
		keptAny[i] = keptAny[i] || len(entries) > 0
		return true
	}
	for i := range fs.Releases {
		kept[i] = make([]bool, len(projected[i]))
		for j, p := range projected[i] {
			if p.Status == out.Releases[i].Status {
				take(i, []int{j})
				break
			}
		}
	}
	// Each release's packages, as runs of entries of one package in the server's order. The
	// server sorts by the folded name, so the statements of two sources about one package,
	// spelt with different case, sit together.
	groups := make([][][]int, len(fs.Releases))
	for i, pkgs := range projected {
		eco := fs.Releases[i].Ecosystem
		for j := 0; j < len(pkgs); {
			k := j
			for k < len(pkgs) && ecosystem.FoldPackageName(eco, pkgs[k].Name) == ecosystem.FoldPackageName(eco, pkgs[j].Name) {
				k++
			}
			run := make([]int, 0, k-j)
			for x := j; x < k; x++ {
				run = append(run, x)
			}
			groups[i] = append(groups[i], run)
			j = k
		}
	}
	next := make([]int, len(fs.Releases))
	done := make([]bool, len(fs.Releases))
	for progress := true; progress; {
		progress = false
		for i := range fs.Releases {
			if done[i] || next[i] >= len(groups[i]) {
				continue
			}
			var missing []int
			for _, j := range groups[i][next[i]] {
				if !kept[i][j] {
					missing = append(missing, j)
				}
			}
			if !take(i, missing) {
				done[i] = true
				continue
			}
			next[i]++
			progress = true
		}
	}
	for i := range out.Releases {
		for j, p := range projected[i] {
			if kept[i][j] {
				out.Releases[i].Packages = append(out.Releases[i].Packages, p)
			}
		}
		n := len(out.Releases[i].Packages)
		out.Releases[i].PackagesOmitted -= n
		out.PackagesOmittedTotal -= n
	}
	return out, true
}
