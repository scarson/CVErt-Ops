// ABOUTME: Per-field precedence resolution for the CVE merge pipeline.
// ABOUTME: Selects the best value for each CVE field from multiple source rows by source priority.
package merge

import (
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/scarson/cvert-ops/internal/check"
	"github.com/scarson/cvert-ops/internal/feed"
	generated "github.com/scarson/cvert-ops/internal/store/generated"
)

// Source name constants match the source_name values written by each feed
// adapter into cve_sources. They are exported so adapters can reference them
// when composing CanonicalPatch values.
const (
	SourceMITRE  = "mitre"
	SourceNVD    = "nvd"
	SourceOSV    = "osv"
	SourceGHSA   = "ghsa"
	SourceKEV    = "kev"
	SourceEPSS   = "epss"
	SourceMSRC   = "msrc"
	SourceRedHat = "redhat"
)

// Priority lists per field group (PLAN.md §5.1). Elements are ordered
// highest-precedence first.
var (
	// statusPriority governs: Status, IsWithdrawn, and Description.
	statusPriority = []string{SourceMITRE, SourceNVD, SourceOSV, SourceGHSA, SourceMSRC, SourceRedHat}

	// cvssPriority governs: CVSS v3/v4 scores + vectors, and Severity.
	cvssPriority = []string{SourceNVD, SourceOSV, SourceGHSA, SourceMITRE, SourceMSRC, SourceRedHat}

	// pkgPriority governs: affected package version ranges.
	pkgPriority = []string{SourceOSV, SourceGHSA, SourceNVD, SourceMITRE, SourceRedHat, SourceMSRC}
)

// ResolvedReference is a reference URL with a pre-computed canonical form
// for storage in cve_references.url_canonical.
type ResolvedReference struct {
	URL          string
	URLCanonical string
	Tags         []string
}

// ResolvedCVE is the output of the merge resolver: a single canonical CVE
// record assembled from all source patches using per-field source precedence
// rules (PLAN.md §5.1 + §5.2).
type ResolvedCVE struct {
	// Scalar fields mapped to the cves table.
	Status                string
	DatePublished         *time.Time
	DateModifiedSourceMax *time.Time // max source_date_modified across all sources
	DescriptionPrimary    *string
	Severity              string
	CVSSv3Score           *float64
	CVSSv3Vector          string
	CVSSv3Source          string // source_name that provided the winning v3 CVSS
	CVSSv4Score           *float64
	CVSSv4Vector          string
	CVSSv4Source          string // source_name that provided the winning v4 CVSS
	CVSSScoreDiverges     bool
	CWEIDs                []string // sorted, deduped union across all sources
	ExploitAvailable      bool
	InCISAKEV             bool
	KEVRansomwareUse      bool       // false whenever InCISAKEV is false
	KEVDateAdded          *time.Time // nil whenever InCISAKEV is false
	KEVDueDate            *time.Time // nil whenever InCISAKEV is false
	IsWithdrawn           bool

	// Child table data.
	References         []ResolvedReference
	AffectedPackages   []feed.AffectedPackage
	UnassessedVersions map[string]string
	AffectedCPEs       []feed.AffectedCPE
	CPEMatches         []feed.CPEMatch    // not a material_hash input
	CNAAffected        []feed.CNAAffected // not a material_hash input

	// leftOut lists the sources' values that no field above covers because they are too
	// long to index.
	leftOut []leftOutValue
}

// resolve builds a ResolvedCVE from the given cve_sources rows by applying
// per-field source precedence (PLAN.md §5.1). Sources not in the named
// priority lists contribute to union fields (CWEs, references, packages, CPEs)
// but never win scalar precedence over the named sources.
func resolve(sources []generated.CveSource) (ResolvedCVE, error) {
	rows := make([]sourceRow, 0, len(sources))
	var leftOut []leftOutValue
	var latestModified *time.Time

	for _, src := range sources {
		var p feed.CanonicalPatch
		if err := json.Unmarshal(src.NormalizedJson, &p); err != nil {
			// Malformed normalized_json: skip this source. The merge continues
			// with remaining well-formed sources rather than failing the whole CVE.
			continue
		}
		row := sourceRow{name: src.SourceName, id: src.SourceID, patch: p}
		var dropped []leftOutValue
		row.patch, dropped = dropUnindexable(row)
		leftOut = append(leftOut, dropped...)
		rows = append(rows, row)
		if src.SourceDateModified.Valid {
			t := src.SourceDateModified.Time
			if latestModified == nil || t.After(*latestModified) {
				tCopy := t
				latestModified = &tCopy
			}
		}
	}

	patches, allWithdrawn := collapseSources(rows)

	r := ResolvedCVE{leftOut: leftOut}
	r.DateModifiedSourceMax = latestModified

	// --- Status (MITRE > NVD > OSV > GHSA, then unknown sources) ---
	r.Status = firstStr(patches, func(p feed.CanonicalPatch) string { return p.Status }, statusPriority)

	// --- IsWithdrawn: read from the status, so that the tombstone, the hash and
	//     every reader of cves.status agree. A CVE whose rows are all withdrawn
	//     has a status that says so. A withdrawn advisory beside a live row is
	//     absent from patches, so its status cannot reach this check. ---
	if allWithdrawn && !check.IsRetracted(r.Status) {
		r.Status = "withdrawn"
	}
	r.IsWithdrawn = check.IsRetracted(r.Status)

	// --- Description (MITRE > NVD > OSV > GHSA, then unknown sources) ---
	r.DescriptionPrimary = firstStrPtr(patches, func(p feed.CanonicalPatch) *string { return p.DescriptionPrimary }, statusPriority)

	// --- DatePublished: earliest non-nil across all sources ---
	for _, p := range patches {
		if p.DatePublished != nil {
			if r.DatePublished == nil || p.DatePublished.Before(*r.DatePublished) {
				tCopy := *p.DatePublished
				r.DatePublished = &tCopy
			}
		}
	}

	// --- CVSS v3 (NVD > OSV > GHSA > MITRE, then unknown sources) ---
	for _, src := range slices.Concat(cvssPriority, otherSources(patches, cvssPriority)) {
		p, ok := patches[src]
		if !ok || p.CVSSv3Score == nil {
			continue
		}
		r.CVSSv3Score = p.CVSSv3Score
		r.CVSSv3Source = src
		if p.CVSSv3Vector != nil {
			r.CVSSv3Vector = *p.CVSSv3Vector
		}
		break
	}

	// --- CVSS v4 (same priority as v3) ---
	for _, src := range slices.Concat(cvssPriority, otherSources(patches, cvssPriority)) {
		p, ok := patches[src]
		if !ok || p.CVSSv4Score == nil {
			continue
		}
		r.CVSSv4Score = p.CVSSv4Score
		r.CVSSv4Source = src
		if p.CVSSv4Vector != nil {
			r.CVSSv4Vector = *p.CVSSv4Vector
		}
		break
	}

	// --- Severity (CVSS priority first, then status priority as fallback) ---
	r.Severity = firstStr(patches, func(p feed.CanonicalPatch) string {
		if p.Severity != nil {
			return *p.Severity
		}
		return ""
	}, cvssPriority)
	if r.Severity == "" {
		r.Severity = firstStr(patches, func(p feed.CanonicalPatch) string {
			if p.Severity != nil {
				return *p.Severity
			}
			return ""
		}, statusPriority)
	}

	// --- cvss_score_diverges ---
	r.CVSSScoreDiverges = computeScoreDiverges(patches)

	// --- CISA KEV: any source asserting in_cisa_kev wins ---
	for _, p := range patches {
		if p.InCISAKEV != nil && *p.InCISAKEV {
			r.InCISAKEV = true
			break
		}
	}

	// --- KEV ransomware use and dates: ransomware use if any source asserts
	//     it; the earliest date added and the latest due date. All three follow
	//     in_cisa_kev, so a CVE not in KEV carries none of them. ---
	if r.InCISAKEV {
		for _, p := range patches {
			if p.KEVRansomwareUse != nil && *p.KEVRansomwareUse {
				r.KEVRansomwareUse = true
			}
			r.KEVDateAdded = earliest(r.KEVDateAdded, p.KEVDateAdded)
			r.KEVDueDate = latest(r.KEVDueDate, p.KEVDueDate)
		}
	}

	// --- Exploit available: any source asserting it wins ---
	for _, p := range patches {
		if p.ExploitAvailable != nil && *p.ExploitAvailable {
			r.ExploitAvailable = true
			break
		}
	}

	// --- CWE IDs: sorted, deduped union across all sources ---
	cweSet := make(map[string]struct{})
	for _, p := range patches {
		for _, id := range p.CWEIDs {
			if id != "" {
				cweSet[id] = struct{}{}
			}
		}
	}
	r.CWEIDs = make([]string, 0, len(cweSet))
	for id := range cweSet {
		r.CWEIDs = append(r.CWEIDs, id)
	}
	sort.Strings(r.CWEIDs)

	// --- References: union, deduped by url_canonical; each keeps the first
	//     source's spelling of the URL and the tags of every source ---
	refIndex := make(map[string]int)
	for _, src := range slices.Sorted(maps.Keys(patches)) {
		for _, ref := range patches[src].References {
			canon := canonicalizeURL(ref.URL)
			i, seen := refIndex[canon]
			if !seen {
				i = len(r.References)
				refIndex[canon] = i
				r.References = append(r.References, ResolvedReference{URL: ref.URL, URLCanonical: canon})
			}
			r.References[i].Tags = append(r.References[i].Tags, ref.Tags...)
		}
	}
	for i := range r.References {
		tags := r.References[i].Tags
		slices.Sort(tags)
		r.References[i].Tags = slices.Compact(tags)
	}

	// --- Affected packages: union of whole ranges ---
	r.AffectedPackages = unionPackages(patches)
	r.UnassessedVersions = packageStatements(rows, r.AffectedPackages)

	// --- Affected CPEs: union, deduped by cpe_normalized ---
	cpeSeen := make(map[string]struct{})
	for _, src := range slices.Sorted(maps.Keys(patches)) {
		for _, cpe := range patches[src].AffectedCPEs {
			norm := cpe.CPENormalized
			if norm == "" {
				norm = strings.ToLower(cpe.CPE)
			}
			if _, seen := cpeSeen[norm]; seen {
				continue
			}
			cpeSeen[norm] = struct{}{}
			r.AffectedCPEs = append(r.AffectedCPEs, feed.AffectedCPE{
				CPE:           cpe.CPE,
				CPENormalized: norm,
			})
		}
	}

	r.CPEMatches = unionCPEMatches(patches)

	var err error
	if r.CNAAffected, err = resolveCNAAffected(patches); err != nil {
		return ResolvedCVE{}, err
	}

	return r, nil
}

// unionCPEMatches returns every distinct CPE match across all sources, sorted so
// the result does not depend on map iteration. NVD repeats whole entries across
// configurations, and two entries that differ in any field are both kept.
func unionCPEMatches(patches map[string]feed.CanonicalPatch) []feed.CPEMatch {
	seen := make(map[feed.CPEMatch]struct{})
	var matches []feed.CPEMatch
	for _, p := range patches {
		for _, m := range p.CPEMatches {
			if _, ok := seen[m]; ok {
				continue
			}
			seen[m] = struct{}{}
			matches = append(matches, m)
		}
	}
	slices.SortFunc(matches, func(a, b feed.CPEMatch) int {
		return cmp.Or(
			cmp.Compare(a.CPENormalized, b.CPENormalized),
			cmp.Compare(a.CPE, b.CPE),
			cmp.Compare(a.VersionStartIncluding, b.VersionStartIncluding),
			cmp.Compare(a.VersionStartExcluding, b.VersionStartExcluding),
			cmp.Compare(a.VersionEndIncluding, b.VersionEndIncluding),
			cmp.Compare(a.VersionEndExcluding, b.VersionEndExcluding),
			cmp.Compare(boolRank(a.Vulnerable), boolRank(b.Vulnerable)),
		)
	})
	return matches
}

func boolRank(b bool) int {
	if b {
		return 1
	}
	return 0
}

// resolveCNAAffected returns the distinct CNA affected entries of every source,
// ordered by their JSON form. CNAs repeat whole entries within one record, and the
// MITRE copy and NVD's relay can differ. CNA data can only report a version as
// affected or unresolved, so keeping a stale copy is the safe direction.
//
// The product names MSRC sends are left out when another source's entries name
// Microsoft. Both are then Microsoft's list of the same products, and MSRC's has no
// lower bounds and one entry for each processor architecture and edition.
func resolveCNAAffected(patches map[string]feed.CanonicalPatch) ([]feed.CNAAffected, error) {
	recordNamesMicrosoft := false
	for source, p := range patches {
		if source != SourceMSRC && slices.ContainsFunc(p.CNAAffected, namesMicrosoft) {
			recordNamesMicrosoft = true
		}
	}
	byKey := make(map[string]feed.CNAAffected)
	for source, p := range patches {
		if source == SourceMSRC && recordNamesMicrosoft {
			continue
		}
		for _, a := range p.CNAAffected {
			key, err := json.Marshal(a)
			if err != nil {
				return nil, fmt.Errorf("marshal CNA affected entry: %w", err)
			}
			byKey[string(key)] = a
		}
	}
	if len(byKey) == 0 {
		return nil, nil
	}
	entries := make([]feed.CNAAffected, 0, len(byKey))
	for _, key := range slices.Sorted(maps.Keys(byKey)) {
		entries = append(entries, byKey[key])
	}
	return entries, nil
}

// namesMicrosoft reports whether an affected entry's vendor is Microsoft.
func namesMicrosoft(a feed.CNAAffected) bool {
	return strings.EqualFold(a.Vendor, "microsoft")
}

// firstStr returns the first non-empty string produced by field() when
// iterating patches in priority order, then falling back to any source
// not in priority.
func firstStr(patches map[string]feed.CanonicalPatch, field func(feed.CanonicalPatch) string, priority []string) string {
	for _, src := range priority {
		if p, ok := patches[src]; ok {
			if v := field(p); v != "" {
				return v
			}
		}
	}
	for _, src := range otherSources(patches, priority) {
		if p, ok := patches[src]; ok {
			if v := field(p); v != "" {
				return v
			}
		}
	}
	return ""
}

// firstStrPtr returns the first non-nil *string produced by field() when
// iterating patches in priority order, then falling back to other sources.
func firstStrPtr(patches map[string]feed.CanonicalPatch, field func(feed.CanonicalPatch) *string, priority []string) *string {
	for _, src := range priority {
		if p, ok := patches[src]; ok {
			if v := field(p); v != nil {
				return v
			}
		}
	}
	for _, src := range otherSources(patches, priority) {
		if p, ok := patches[src]; ok {
			if v := field(p); v != nil {
				return v
			}
		}
	}
	return nil
}

// otherSources returns source names present in patches but not in priority.
// Results are sorted for deterministic iteration order.
func otherSources(patches map[string]feed.CanonicalPatch, priority []string) []string {
	known := make(map[string]struct{}, len(priority))
	for _, s := range priority {
		known[s] = struct{}{}
	}
	var others []string
	for s := range patches {
		if _, ok := known[s]; !ok {
			others = append(others, s)
		}
	}
	sort.Strings(others)
	return others
}

// computeScoreDiverges returns true when CVSSv3 scores from different sources
// differ by 2.0 or more (PLAN.md §5.1 cvss_score_diverges definition).
func computeScoreDiverges(patches map[string]feed.CanonicalPatch) bool {
	var min, max float64
	first := true
	for _, p := range patches {
		if p.CVSSv3Score == nil {
			continue
		}
		s := *p.CVSSv3Score
		if first {
			min, max, first = s, s, false
		} else {
			if s < min {
				min = s
			}
			if s > max {
				max = s
			}
		}
	}
	return max-min >= 2.0
}

// canonicalizeURL normalizes a reference URL for deduplication across sources.
// Scheme and host are lowercased; fragment is stripped; trailing path slash is
// removed; query parameters are lexicographically sorted. A query that does not
// parse, such as gitweb's "p=repo;a=commit;h=<hash>", is kept as sent: Go drops the
// parameters it cannot parse, so different commit links would become one reference.
func canonicalizeURL(rawURL string) string {
	rawURL = strings.TrimSpace(rawURL)
	u, err := url.Parse(rawURL)
	if err != nil {
		return strings.ToLower(rawURL)
	}
	u.Scheme = strings.ToLower(u.Scheme)
	u.Host = strings.ToLower(u.Host)
	u.Fragment = ""
	u.Path = strings.TrimRight(u.Path, "/")
	if u.Path == "" {
		u.Path = "/"
	}
	if query, err := url.ParseQuery(u.RawQuery); err == nil {
		u.RawQuery = query.Encode()
	}
	return u.String()
}
