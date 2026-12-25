// ABOUTME: Builds the fix-status view of one CVE, per distribution release, from its stored OSV rows,
// ABOUTME: Red Hat enrichment and first-seen rows. A pure function: the caller reads the rows and passes the time.
package fixstatus

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/scarson/cvert-ops/internal/check"
	"github.com/scarson/cvert-ops/internal/ecosystem"
	"github.com/scarson/cvert-ops/internal/feed"
	"github.com/scarson/cvert-ops/internal/merge"
)

// Source is the feed a package entry comes from. It is also the name reported
// in sources_unavailable when that feed's stored data cannot be parsed.
type Source string

// Sources of package entries.
const (
	// SourceOSV: OSV advisories, stored as cve_sources rows.
	SourceOSV Source = "osv"
	// SourceRedHat: the Red Hat Security Data API, stored as the Red Hat
	// cve_vendor_enrichment row.
	SourceRedHat Source = "redhat"
)

// PackageKind says whether a package entry names a source package, or that
// this is not known.
type PackageKind string

// Package kinds. Red Hat names RPMs by their source package: an affected_release
// package that is a NEVRA (splitRedHatPackage), and a package_state name without
// a "/" (redHatStateKind), are source; Red Hat's container images and other
// strings are unknown. OSV records name source packages for the distros
// ecosystem.NamesSourcePackages lists; for other distros the kind is not known.
const (
	PackageKindSource  PackageKind = "source"
	PackageKindUnknown PackageKind = "unknown"
)

// DateSource says where a fix date comes from.
type DateSource string

// Fix date sources, in the order they are tried.
const (
	// DateSourceDistributionAdvisory: the published date of a distribution fix
	// advisory (check.IsFixAdvisory), or Red Hat's release_date.
	DateSourceDistributionAdvisory DateSource = "distribution_advisory"
	// DateSourceFirstSeen: the time CVErt Ops first stored the fix.
	DateSourceFirstSeen DateSource = "first_seen"
	// DateSourceUnknown: no date, including a fix stored before first-seen
	// tracking began.
	DateSourceUnknown DateSource = "unknown"
)

// Input is the stored data of one CVE that its fix-status view is built from.
type Input struct {
	CVEID string
	// CVEStatus is cves.status; nil when the column is NULL.
	CVEStatus *string
	// Published is cves.date_published; nil when the column is NULL.
	Published *time.Time
	// OSVSources are the osv feed's cve_sources rows of the CVE and of its
	// per-CVE tracker records (check.TrackerIDsFor), withdrawn rows included.
	OSVSources []SourceRow
	// RedHatSources are the redhat feed's cve_sources rows of the CVE, withdrawn
	// rows included. They decide whether RedHatEnrichment is used
	// (liveRedHatEnrichment).
	RedHatSources []SourceRow
	// RedHatEnrichment is the Red Hat cve_vendor_enrichment row's enrichment
	// JSON; nil or empty when the CVE has no such row.
	RedHatEnrichment []byte
	// FirstSeen are the cve_fix_first_seen rows of the CVE and of its tracker
	// records.
	FirstSeen []FirstSeenRow
}

// SourceRow is one cve_sources row.
type SourceRow struct {
	// SourceID is the row's source_id: the advisory ID.
	SourceID string
	// NormalizedJSON is the row's normalized_json, a marshalled feed.CanonicalPatch.
	NormalizedJSON []byte
}

// FirstSeenRow is one cve_fix_first_seen row.
type FirstSeenRow struct {
	Ecosystem    string
	PackageName  string
	FixedVersion string
	// FirstSeenAt is nil when the fix was stored before tracking began.
	FirstSeenAt *time.Time
}

// Response is the fix-status view of one CVE.
type Response struct {
	CVEID              string     `json:"cve_id"`
	CVEStatus          *string    `json:"cve_status"`
	Published          *time.Time `json:"published"`
	Releases           []Release  `json:"releases"`
	SourcesUnavailable []string   `json:"sources_unavailable"`
	// UnparsedSourceIDs are the source_ids of the OSV and Red Hat cve_sources
	// rows whose JSON could not be parsed, or that hold an entry too long for the
	// merge to store, sorted and without duplicates, for the endpoint to log. It is not part of the response body. A Red Hat enrichment
	// that cannot be parsed is not listed here: the CVE has one such row, and
	// sources_unavailable names it.
	UnparsedSourceIDs []string `json:"-"`
}

// Release is the fix status of one distribution release, one ecosystem such as
// "Debian:12" or "Ubuntu:Pro:FIPS-updates:22.04:LTS".
type Release struct {
	// Distribution is the ecosystem before its first colon.
	Distribution string `json:"distribution"`
	// Release is the ecosystem after its first colon; "" when it has none.
	Release   string `json:"release"`
	Ecosystem string `json:"ecosystem"`
	// Status is the worst of the packages' statuses (Worst).
	Status Status `json:"status"`
	// ListsFixesOnly is true for a release whose data lists only issued fixes,
	// so a package it does not list is not shown to be unaffected: a release of
	// a distribution whose OSV feed lists only fixes (ecosystem.ListsFixesOnly)
	// with no Red Hat Security Data API entry, since that API also lists
	// unfixed and not affected packages.
	ListsFixesOnly bool      `json:"lists_fixes_only"`
	Packages       []Package `json:"packages"`
	// DaysUnfixed is the number of whole days from the CVE's publication to
	// now, for a release whose status is affected_no_fix, under_investigation
	// or fix_deferred; null otherwise or when the CVE has no published date.
	DaysUnfixed *int `json:"days_unfixed"`
}

// Package is one package entry of a release: one source's statement about one
// package with one status and fixed version.
type Package struct {
	Name        string      `json:"name"`
	PackageKind PackageKind `json:"package_kind"`
	Source      Source      `json:"source"`
	Status      Status      `json:"status"`
	// FixedVersion, FixedAt and FixedAtSource are null unless Status is fixed.
	// FixedVersion is also null for a Red Hat fix whose package names no
	// version. FixedAt is null with FixedAtSource "unknown" when a fix has no
	// date.
	FixedVersion  *string     `json:"fixed_version"`
	FixedAt       *time.Time  `json:"fixed_at"`
	FixedAtSource *DateSource `json:"fixed_at_source"`
	// AdvisoryIDs are the advisories that state this entry, sorted.
	AdvisoryIDs []string `json:"advisory_ids"`
}

// redHatEnrichment is the part of the Red Hat adapter's stored enrichment JSON
// that gives fix status (internal/feed/redhat buildVendorEnrichment).
type redHatEnrichment struct {
	AffectedRelease []struct {
		ProductName string `json:"product_name"`
		Advisory    string `json:"advisory"`
		CPE         string `json:"cpe"`
		Package     string `json:"package"`
		// ReleaseDate is Red Hat's string as sent, parsed with
		// feed.ParseTimePtr; the key is absent when Red Hat sent no date.
		ReleaseDate string `json:"release_date"`
	} `json:"affected_release"`
	PackageState []struct {
		ProductName string `json:"product_name"`
		CPE         string `json:"cpe"`
		PackageName string `json:"package_name"`
		FixState    string `json:"fix_state"`
	} `json:"package_state"`
}

// redHatCPEPrefixes are the CPE prefixes of Red Hat products. The rest of the
// CPE is the product and release, written in the form OSV's Red Hat ecosystems
// use after "Red Hat:". Red Hat API CPEs usually lack OSV's repository stream
// ("enterprise_linux:8", where OSV has "enterprise_linux:8::appstream"), so
// their entries form releases separate from OSV's, and first-seen rows, which
// the merge records from OSV ranges, rarely match them. The releases are kept
// separate rather than grouped.
var redHatCPEPrefixes = []string{"cpe:/o:redhat:", "cpe:/a:redhat:"}

// entryKey identifies one package entry. Entries from different sources are
// never merged, even for one package name.
type entryKey struct {
	ecosystem string
	source    Source
	// kind follows from the source and the package string, so it never splits
	// one package's statements.
	kind         PackageKind
	foldedName   string
	status       Status
	fixedVersion string
}

// entry collects the statements that make one package entry.
type entry struct {
	// name is the bytewise smallest spelling the sources used, so the
	// answer does not depend on row order.
	name        string
	advisoryIDs map[string]bool
	// fixDate is the earliest distribution advisory date of the fix.
	fixDate *time.Time
}

type entries map[entryKey]*entry

// add records one statement. advisoryID "" adds no advisory; fixDate nil adds
// no date.
func (es entries) add(key entryKey, name, advisoryID string, fixDate *time.Time) {
	e, ok := es[key]
	if !ok {
		e = &entry{name: name, advisoryIDs: map[string]bool{}}
		es[key] = e
	}
	e.name = min(e.name, name)
	if advisoryID != "" {
		e.advisoryIDs[advisoryID] = true
	}
	if fixDate != nil && (e.fixDate == nil || fixDate.Before(*e.fixDate)) {
		e.fixDate = fixDate
	}
}

// Assemble returns the fix-status view of a CVE from its stored data. now is
// the time days_unfixed counts to.
//
// A rejected or withdrawn CVE has no releases. Otherwise each distribution
// ecosystem in the OSV rows or Red Hat enrichment gives one release; other
// ecosystems are ignored. Withdrawn OSV rows contribute nothing, and the Red Hat
// enrichment is dropped when every Red Hat row is withdrawn, as in the merge. A
// source whose stored JSON (a cve_sources row, or the Red Hat enrichment) cannot
// be parsed is named in sources_unavailable, and the rest of the answer is still
// returned. Releases
// are ordered by distribution, then release, bytewise; packages by folded name,
// so one package's entries from both sources sit together, then by name,
// source, status and fixed version.
func Assemble(in Input, now time.Time) Response {
	resp := Response{
		CVEID:              in.CVEID,
		CVEStatus:          in.CVEStatus,
		Published:          in.Published,
		Releases:           []Release{},
		SourcesUnavailable: []string{},
		UnparsedSourceIDs:  []string{},
	}
	if in.CVEStatus != nil && check.IsRetracted(*in.CVEStatus) {
		return resp
	}

	es := entries{}
	unparsedOSV := addOSV(es, in.OSVSources)
	if len(unparsedOSV) > 0 {
		resp.SourcesUnavailable = append(resp.SourcesUnavailable, string(SourceOSV))
	}
	enrichment, unparsedRedHat := liveRedHatEnrichment(in.RedHatSources, in.RedHatEnrichment)
	enrichmentRead := addRedHat(es, enrichment)
	if len(unparsedRedHat) > 0 || !enrichmentRead {
		resp.SourcesUnavailable = append(resp.SourcesUnavailable, string(SourceRedHat))
	}
	slices.Sort(resp.SourcesUnavailable)
	resp.UnparsedSourceIDs = append(unparsedOSV, unparsedRedHat...)
	slices.Sort(resp.UnparsedSourceIDs)
	resp.UnparsedSourceIDs = slices.Compact(resp.UnparsedSourceIDs)

	firstSeen := indexFirstSeen(in.FirstSeen)
	byEcosystem := map[string][]foldedPackage{}
	for key, e := range es {
		byEcosystem[key.ecosystem] = append(byEcosystem[key.ecosystem], foldedPackage{key.foldedName, buildPackage(key, e, firstSeen)})
	}

	for eco, folded := range byEcosystem {
		slices.SortFunc(folded, comparePackages)
		pkgs := make([]Package, len(folded))
		statuses := make([]Status, len(folded))
		hasRedHat := false
		for i, fp := range folded {
			pkgs[i] = fp.pkg
			statuses[i] = fp.pkg.Status
			hasRedHat = hasRedHat || fp.pkg.Source == SourceRedHat
		}
		status := Worst(statuses)
		dist, rel := splitEcosystem(eco)
		resp.Releases = append(resp.Releases, Release{
			Distribution:   dist,
			Release:        rel,
			Ecosystem:      eco,
			Status:         status,
			ListsFixesOnly: ecosystem.ListsFixesOnly(eco) && !hasRedHat,
			Packages:       pkgs,
			DaysUnfixed:    daysUnfixed(status, in.Published, now),
		})
	}
	slices.SortFunc(resp.Releases, func(a, b Release) int {
		return cmp.Or(
			strings.Compare(a.Distribution, b.Distribution),
			strings.Compare(a.Release, b.Release),
			strings.Compare(a.Ecosystem, b.Ecosystem),
		)
	})
	return resp
}

// addOSV adds the distribution ranges of the live OSV rows. It returns the
// source_ids of the rows whose JSON is not a readable object (decodeObject),
// sorted and without duplicates, never nil; the other rows are still added.
//
// A GIT range gives no entry: its bounds are source commits, not shipped package
// versions. A range with only an introduced version gives no entry in an
// ecosystem whose feed lists only fixes (ecosystem.ListsFixesOnly): such a feed
// does not state that a package has no fix. An entry that is too long for the merge to
// store as sent (merge.StoresPackage) gives no entry either, and its row is returned with
// the unparsed ones, so that the answer says some of the source's data is not shown.
//
// A row's published date dates a fix only when the row is a distribution fix
// advisory (check.IsFixAdvisory). A per-CVE tracker record or a CVE record
// carries the CVE's date, not the fix's, so it never dates a fix.
func addOSV(es entries, rows []SourceRow) []string {
	unparsed := []string{}
	for _, row := range rows {
		var patch feed.CanonicalPatch
		if err := decodeObject(row.NormalizedJSON, &patch); err != nil {
			unparsed = append(unparsed, row.SourceID)
			continue
		}
		if patch.IsWithdrawn {
			continue
		}
		isFixAdvisory := check.IsFixAdvisory(row.SourceID)
		for _, ap := range patch.AffectedPackages {
			// A GIT range holds source commits, not shipped package versions.
			if !ecosystem.IsDistro(ap.Ecosystem) || ap.RangeType == "GIT" {
				continue
			}
			if !merge.StoresPackage(ap) {
				unparsed = append(unparsed, row.SourceID)
				continue
			}
			status := FromRange(ap.Introduced, ap.Fixed, ap.LastAffected)
			// A fixes-only feed's range with no fix and no last affected version
			// does not say a fix is missing, so it states nothing here.
			if status == StatusAffectedNoFix && ecosystem.ListsFixesOnly(ap.Ecosystem) {
				continue
			}
			key := entryKey{
				ecosystem:  ap.Ecosystem,
				source:     SourceOSV,
				kind:       osvKind(ap.Ecosystem),
				foldedName: ecosystem.FoldPackageName(ap.Ecosystem, ap.PackageName),
				status:     status,
			}
			var fixDate *time.Time
			if status == StatusFixed {
				key.fixedVersion = ap.Fixed
				if isFixAdvisory {
					fixDate = patch.DatePublished
				}
			}
			es.add(key, ap.PackageName, row.SourceID, fixDate)
		}
	}
	slices.Sort(unparsed)
	return slices.Compact(unparsed)
}

// addRedHat adds the Red Hat enrichment's affected_release and package_state
// entries. It returns false if the JSON is not a readable object (decodeObject),
// JSON null included. raw empty means the CVE has no Red Hat row.
//
// An entry is put under the release its Red Hat product CPE names, else under
// the one CPE the record gives its product name, else under its product name
// (redHatEcosystem); an entry with neither a CPE nor a name is skipped, since it
// names no release. An affected_release entry is a shipped fix, whatever
// its package string (splitRedHatPackage gives its name and fixed version); its
// release_date dates it whatever the advisory type (RHSA, RHBA, RHEA). The date
// is parsed with the feed layouts (feed.ParseTimePtr: RFC 3339, date only and
// others) and converted to UTC, and a date that does not parse counts as no date.
func addRedHat(es entries, raw []byte) bool {
	if len(raw) == 0 {
		return true
	}
	var rh redHatEnrichment
	if err := decodeObject(raw, &rh); err != nil {
		return false
	}
	byProduct := redHatProductEcosystems(rh)
	for _, ar := range rh.AffectedRelease {
		eco, ok := redHatEcosystem(ar.CPE, ar.ProductName, byProduct)
		if !ok {
			continue
		}
		name, fixed, kind := splitRedHatPackage(ar.Package)
		es.add(redHatKey(eco, name, kind, StatusFixed, fixed), name, ar.Advisory, feed.ParseTimePtr(ar.ReleaseDate))
	}
	for _, ps := range rh.PackageState {
		eco, ok := redHatEcosystem(ps.CPE, ps.ProductName, byProduct)
		if !ok {
			continue
		}
		key := redHatKey(eco, ps.PackageName, redHatStateKind(ps.PackageName), FromRedHatFixState(ps.FixState), "")
		es.add(key, ps.PackageName, "", nil)
	}
	return true
}

// liveRedHatEnrichment returns the Red Hat enrichment JSON to use, given the
// CVE's Red Hat cve_sources rows, and the source_ids of the rows whose JSON
// cannot be parsed as an object (decodeObject), sorted and without duplicates, never
// nil. The enrichment is nil when there are rows and every one is withdrawn: the
// merge leaves withdrawn rows out, and the merge writes the enrichment whether or
// not the row is withdrawn. A row whose JSON cannot be parsed is not known to be
// withdrawn, so it keeps the enrichment. With no rows the enrichment is returned
// unchanged.
func liveRedHatEnrichment(rows []SourceRow, enrichment []byte) ([]byte, []string) {
	unparsed := []string{}
	allWithdrawn := len(rows) > 0
	for _, row := range rows {
		var patch feed.CanonicalPatch
		if err := decodeObject(row.NormalizedJSON, &patch); err != nil {
			unparsed = append(unparsed, row.SourceID)
			allWithdrawn = false
			continue
		}
		allWithdrawn = allWithdrawn && patch.IsWithdrawn
	}
	slices.Sort(unparsed)
	unparsed = slices.Compact(unparsed)
	if allWithdrawn {
		return nil, unparsed
	}
	return enrichment, unparsed
}

// errNotObject is decodeObject's error for JSON that is not an object.
var errNotObject = errors.New("stored JSON is not an object")

// decodeObject decodes stored JSON that must be an object into v. Empty input,
// JSON null and any other non-object value are errors: json.Unmarshal accepts
// null without error and leaves v zero, which would read as a live row or an
// enrichment with no data.
func decodeObject(raw []byte, v any) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return errNotObject
	}
	return json.Unmarshal(trimmed, v)
}

// redHatKey returns the entry key of a Red Hat statement about package name.
func redHatKey(eco, name string, kind PackageKind, status Status, fixedVersion string) entryKey {
	return entryKey{
		ecosystem:    eco,
		source:       SourceRedHat,
		kind:         kind,
		foldedName:   ecosystem.FoldPackageName(eco, name),
		status:       status,
		fixedVersion: fixedVersion,
	}
}

// redHatCPEEcosystem maps a Red Hat product CPE to the ecosystem OSV's Red Hat
// data would name it by: "cpe:/o:redhat:enterprise_linux:9" gives
// "Red Hat:enterprise_linux:9". A CPE without a Red Hat prefix, or with nothing
// after it, gives false.
func redHatCPEEcosystem(cpe string) (string, bool) {
	for _, prefix := range redHatCPEPrefixes {
		if rest, ok := strings.CutPrefix(cpe, prefix); ok && rest != "" {
			return "Red Hat:" + rest, true
		}
	}
	return "", false
}

// redHatProductEcosystems maps each product name in a Red Hat record to the
// ecosystems its entries' Red Hat CPEs give, sorted and without duplicates.
func redHatProductEcosystems(rh redHatEnrichment) map[string][]string {
	byProduct := map[string][]string{}
	note := func(cpe, product string) {
		if eco, ok := redHatCPEEcosystem(cpe); ok && product != "" {
			byProduct[product] = append(byProduct[product], eco)
		}
	}
	for _, ar := range rh.AffectedRelease {
		note(ar.CPE, ar.ProductName)
	}
	for _, ps := range rh.PackageState {
		note(ps.CPE, ps.ProductName)
	}
	for product, ecos := range byProduct {
		slices.Sort(ecos)
		byProduct[product] = slices.Compact(ecos)
	}
	return byProduct
}

// redHatEcosystem returns the ecosystem of a Red Hat entry from its product CPE
// and product name. A Red Hat product CPE gives redHatCPEEcosystem's ecosystem.
// An entry without one (no CPE, another vendor's, or nothing after the Red Hat
// prefix) takes the ecosystem of its product name's CPE when the record's other
// entries (byProduct, from redHatProductEcosystems) give that name exactly one,
// so one product stays one release. Otherwise it is named by its product name as
// Red Hat sends it: "Red Hat Quay 3.12" gives "Red Hat:Red Hat Quay 3.12". An
// entry with neither a Red Hat CPE nor a product name gives false.
func redHatEcosystem(cpe, productName string, byProduct map[string][]string) (string, bool) {
	if eco, ok := redHatCPEEcosystem(cpe); ok {
		return eco, true
	}
	if productName == "" {
		return "", false
	}
	if ecos := byProduct[productName]; len(ecos) == 1 {
		return ecos[0], true
	}
	return "Red Hat:" + productName, true
}

// splitRedHatPackage splits a Red Hat affected_release package into the package
// name, the fixed version ("" when the string names none) and the package kind,
// which is source only for an RPM (a NEVRA) and unknown otherwise:
//   - name-epoch:version-release (parseNEVRA) with no "/": the name and
//     epoch:version-release. A string with a "/" is a container image.
//   - a container image with "@": the repository before it and the digest after
//     it, as "openshift4/ose-cli-rhel9" and "sha256:0123abcd".
//   - otherwise, with a ":" after the last "/": the repository before the first
//     such ":" and the rest after it. This reads a tag ("ubi9/ubi:9.4") and Red
//     Hat's "quay/quay-rhel8:sha256:<digest>" form, which writes the digest after
//     a colon, and keeps a registry port ("host:5000/ubi9/ubi:9.4") in the name.
//   - otherwise the whole string is the name.
func splitRedHatPackage(pkg string) (name, fixedVersion string, kind PackageKind) {
	// An RPM name never holds a "/", so a string with one is an image even when
	// its tag looks like epoch:version-release ("quay/image-0:9.4-minimal").
	if !strings.Contains(pkg, "/") {
		if name, fixed, ok := parseNEVRA(pkg); ok {
			return name, fixed, PackageKindSource
		}
	}
	if repo, digest, ok := strings.Cut(pkg, "@"); ok {
		return repo, digest, PackageKindUnknown
	}
	lastSlash := strings.LastIndex(pkg, "/")
	if colon := strings.Index(pkg[lastSlash+1:], ":"); colon >= 0 {
		at := lastSlash + 1 + colon
		return pkg[:at], pkg[at+1:], PackageKindUnknown
	}
	return pkg, "", PackageKindUnknown
}

// redHatStateKind returns the package kind of a Red Hat package_state entry:
// unknown for a name with a "/", which is a container image repository such as
// "rhoai/odh-mlflow-rhel9", and source otherwise, since Red Hat names RPMs by
// their source package.
func redHatStateKind(packageName string) PackageKind {
	if strings.Contains(packageName, "/") {
		return PackageKindUnknown
	}
	return PackageKindSource
}

// osvKind returns the package kind of an OSV entry of a distribution ecosystem
// (ecosystem.NamesSourcePackages).
func osvKind(eco string) PackageKind {
	if ecosystem.NamesSourcePackages(eco) {
		return PackageKindSource
	}
	return PackageKindUnknown
}

// parseNEVRA splits a Red Hat affected_release package, "name-epoch:version-release"
// such as "webkit2gtk3-0:2.50.4-1.el8_10", into the name and the fixed version
// "epoch:version-release". The epoch stays in the version because OSV's Red Hat
// ranges spell fixed versions with it ("1:3.0.7-27.el9"), so first-seen rows
// recorded from OSV can match. A string without a numeric epoch, version and
// release gives false.
func parseNEVRA(pkg string) (name, fixedVersion string, ok bool) {
	last := strings.LastIndex(pkg, "-")
	if last < 0 {
		return "", "", false
	}
	secondLast := strings.LastIndex(pkg[:last], "-")
	if secondLast <= 0 {
		return "", "", false
	}
	epoch, ver, hasEpoch := strings.Cut(pkg[secondLast+1:last], ":")
	release := pkg[last+1:]
	if !hasEpoch || !isDigits(epoch) || ver == "" || release == "" {
		return "", "", false
	}
	return pkg[:secondLast], pkg[secondLast+1:], true
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// firstSeenKey identifies the fix a cve_fix_first_seen row records, compared as
// the table's key compares it: package names folded.
type firstSeenKey struct {
	ecosystem, foldedName, fixedVersion string
}

// firstSeenFix is what the first-seen rows say about one fix.
type firstSeenFix struct {
	// earliest is the earliest first_seen_at among the rows with one.
	earliest *time.Time
	// predatesTracking is true when any row has no first_seen_at: the fix was
	// stored before tracking began, so no recorded time is when it appeared.
	predatesTracking bool
}

// indexFirstSeen groups first-seen rows by fix. The CVE and its tracker records
// can each hold a row for one fix.
func indexFirstSeen(rows []FirstSeenRow) map[firstSeenKey]firstSeenFix {
	index := map[firstSeenKey]firstSeenFix{}
	for _, r := range rows {
		key := firstSeenKey{r.Ecosystem, ecosystem.FoldPackageName(r.Ecosystem, r.PackageName), r.FixedVersion}
		fix := index[key]
		switch {
		case r.FirstSeenAt == nil:
			fix.predatesTracking = true
		case fix.earliest == nil || r.FirstSeenAt.Before(*fix.earliest):
			fix.earliest = r.FirstSeenAt
		}
		index[key] = fix
	}
	return index
}

// buildPackage returns the package entry for one collected entry.
func buildPackage(key entryKey, e *entry, firstSeen map[firstSeenKey]firstSeenFix) Package {
	ids := make([]string, 0, len(e.advisoryIDs))
	for id := range e.advisoryIDs {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	p := Package{Name: e.name, PackageKind: key.kind, Source: key.source, Status: key.status, AdvisoryIDs: ids}
	if key.status != StatusFixed {
		return p
	}
	// A Red Hat fix whose package names no version has no fixed version. An
	// OSV range is fixed only with a fixed version (FromRange).
	if key.fixedVersion != "" {
		fixed := key.fixedVersion
		p.FixedVersion = &fixed
	}
	at, source := fixedAt(key, e, firstSeen)
	p.FixedAt = at
	p.FixedAtSource = &source
	return p
}

// fixedAt returns the date of a fix and its source: the earliest distribution
// advisory date, else the earliest first_seen_at, else none. A first-seen row
// with no first_seen_at means the fix predates tracking, so a later recorded
// time for the same fix is not when it appeared, and the date is unknown.
func fixedAt(key entryKey, e *entry, firstSeen map[firstSeenKey]firstSeenFix) (*time.Time, DateSource) {
	if e.fixDate != nil {
		t := *e.fixDate
		return &t, DateSourceDistributionAdvisory
	}
	fix := firstSeen[firstSeenKey{key.ecosystem, key.foldedName, key.fixedVersion}]
	if fix.predatesTracking || fix.earliest == nil {
		return nil, DateSourceUnknown
	}
	t := *fix.earliest
	return &t, DateSourceFirstSeen
}

// foldedPackage is a package entry with its folded name, the first sort key of
// a release's packages.
type foldedPackage struct {
	foldedName string
	pkg        Package
}

// comparePackages orders entries by folded name, so OSV "OpenSSL" and Red Hat
// "openssl" sit together, then by name, source, status and fixed version.
func comparePackages(a, b foldedPackage) int {
	return cmp.Or(
		strings.Compare(a.foldedName, b.foldedName),
		strings.Compare(a.pkg.Name, b.pkg.Name),
		strings.Compare(string(a.pkg.Source), string(b.pkg.Source)),
		strings.Compare(string(a.pkg.Status), string(b.pkg.Status)),
		strings.Compare(stringOrEmpty(a.pkg.FixedVersion), stringOrEmpty(b.pkg.FixedVersion)),
	)
}

func stringOrEmpty(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// splitEcosystem returns the distribution (before the first colon) and release
// (after it, "" when there is none) of a distribution ecosystem.
func splitEcosystem(eco string) (distribution, release string) {
	distribution, release, _ = strings.Cut(eco, ":")
	return distribution, release
}

// daysUnfixed returns the whole days from published to now for a release that
// is unfixed (affected_no_fix, under_investigation or fix_deferred), and nil for
// any other status or when published is nil. A published date after now gives
// zero.
func daysUnfixed(status Status, published *time.Time, now time.Time) *int {
	switch status {
	case StatusAffectedNoFix, StatusUnderInvestigation, StatusFixDeferred:
	default:
		return nil
	}
	if published == nil {
		return nil
	}
	days := max(int(now.Sub(*published)/(24*time.Hour)), 0)
	return &days
}
