// ABOUTME: Tests Evaluate: item status from advisory verdicts, limits, retraction, listing, feeds and the response shape.
// ABOUTME: Rows are placed at the keys KeysFor gives, as the store reads them; no database is used.
package check

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/scarson/cvert-ops/internal/ecosystem"
	"github.com/scarson/cvert-ops/internal/version"
)

func parseItems(raws ...RawItem) []Item {
	items := make([]Item, len(raws))
	for i, raw := range raws {
		items[i] = ParseItem(i, raw)
	}
	return items
}

// testRows places rows at the keys KeysFor gives for a request's items, as the
// store would return them. Each method fails the test when the key is missing.
type testRows struct {
	t    *testing.T
	keys Keys
	data Candidates
}

func rowsFor(t *testing.T, items []Item) *testRows {
	t.Helper()
	keys := KeysFor(items)
	return &testRows{t: t, keys: keys, data: Candidates{
		Packages:       make([]KeyRows[PackageRow], len(keys.Packages)),
		CPEs:           make([]KeyRows[CPERow], len(keys.CPEPrefixes)),
		CNANames:       make([]KeyRows[CNARow], len(keys.CNANames)),
		CNAPackageKeys: make([]KeyRows[CNARow], len(keys.CNAPackageKeys)),
		CNANear:        make([]KeyRows[CNANearRow], len(keys.CNANear)),
	}}
}

func (r *testRows) found(kind string, i int) int {
	r.t.Helper()
	if i < 0 {
		r.t.Fatalf("KeysFor gave no %s key", kind)
	}
	return i
}

func (r *testRows) packageKey(eco, name string) int {
	r.t.Helper()
	return r.found("package", slices.Index(r.keys.Packages, PackageKey{Ecosystem: eco, Name: ecosystem.FoldPackageName(eco, name)}))
}

func (r *testRows) packages(eco, name string, rows ...PackageRow) *testRows {
	r.t.Helper()
	i := r.packageKey(eco, name)
	for _, row := range rows {
		row.Ecosystem, row.PackageName = eco, name
		r.data.Packages[i].Rows = append(r.data.Packages[i].Rows, row)
	}
	return r
}

func (r *testRows) overflowPackages(eco, name string) *testRows {
	r.t.Helper()
	r.data.Packages[r.packageKey(eco, name)].Overflow = true
	return r
}

// cpeKeys returns the index of every key of the product: one per item version.
func (r *testRows) cpeKeys(vendor, product string) []int {
	r.t.Helper()
	lo := "cpe:2.3:a:" + vendor + ":" + product + ":"
	var found []int
	for i, k := range r.keys.CPEPrefixes {
		if k.Lo == lo {
			found = append(found, i)
		}
	}
	if len(found) == 0 {
		r.t.Fatalf("KeysFor gave no CPE key")
	}
	return found
}

// cpes adds rows at every key of the product, as the product's stored rows are
// read for each item version.
func (r *testRows) cpes(vendor, product string, rows ...CPERow) *testRows {
	r.t.Helper()
	for _, i := range r.cpeKeys(vendor, product) {
		r.data.CPEs[i].Rows = append(r.data.CPEs[i].Rows, rows...)
	}
	return r
}

func (r *testRows) overflowCPEs(vendor, product string) *testRows {
	r.t.Helper()
	for _, i := range r.cpeKeys(vendor, product) {
		r.data.CPEs[i].Overflow = true
	}
	return r
}

// cnaNameKey returns the index of the exact CNA name key for vendor and
// product, or of the prefix key when prefix is set.
func (r *testRows) cnaNameKey(vendor, product string, prefix bool) int {
	r.t.Helper()
	return r.found("CNA name", slices.IndexFunc(r.keys.CNANames, func(k CNANameKey) bool {
		if prefix {
			return k.FullVendor == vendor && k.FullProduct == "" && k.Lo == product
		}
		return k.FullVendor == vendor && k.FullProduct == product
	}))
}

// cnaName adds rows at the exact CNA name key for vendor and product, or at the
// prefix key when prefix is set.
func (r *testRows) cnaName(vendor, product string, prefix bool, rows ...CNARow) *testRows {
	r.t.Helper()
	i := r.cnaNameKey(vendor, product, prefix)
	r.data.CNANames[i].Rows = append(r.data.CNANames[i].Rows, rows...)
	return r
}

func (r *testRows) overflowCNAName(vendor, product string, prefix bool) *testRows {
	r.t.Helper()
	r.data.CNANames[r.cnaNameKey(vendor, product, prefix)].Overflow = true
	return r
}

func (r *testRows) cnaPackage(key string, rows ...CNARow) *testRows {
	r.t.Helper()
	i := r.found("CNA package", slices.Index(r.keys.CNAPackageKeys, key))
	r.data.CNAPackageKeys[i].Rows = append(r.data.CNAPackageKeys[i].Rows, rows...)
	return r
}

func (r *testRows) near(vendor string, rows ...CNANearRow) *testRows {
	r.t.Helper()
	i := r.found("nearby-name", slices.IndexFunc(r.keys.CNANear, func(k CNANearKey) bool { return k.FullVendor == vendor }))
	r.data.CNANear[i].Rows = append(r.data.CNANear[i].Rows, rows...)
	return r
}

// nearFragment adds rows at the nearby-name key for vendor and fragment.
func (r *testRows) nearFragment(vendor, fragment string, rows ...CNANearRow) *testRows {
	r.t.Helper()
	i := r.found("nearby-name", slices.IndexFunc(r.keys.CNANear, func(k CNANearKey) bool {
		return k.FullVendor == vendor && k.Fragment == fragment
	}))
	r.data.CNANear[i].Rows = append(r.data.CNANear[i].Rows, rows...)
	return r
}

// cnaStored adds row at every CNA name key and nearby-name key the store would
// return it from, for a CVE with no cve_cpe_matches row: an exact name key whose
// vendor and product equal the row's in lower case, a prefix key whose product
// starts the row's, and a nearby-name key whose vendor equals the row's and whose
// fragment the row's product contains.
func (r *testRows) cnaStored(row CNARow) *testRows {
	vendor, product := strings.ToLower(row.Vendor), strings.ToLower(row.Product)
	for i, k := range r.keys.CNANames {
		if k.FullVendor == vendor && (k.FullProduct == product || k.FullProduct == "" && strings.HasPrefix(product, k.Lo)) {
			r.data.CNANames[i].Rows = append(r.data.CNANames[i].Rows, row)
		}
	}
	for i, k := range r.keys.CNANear {
		if k.FullVendor == vendor && strings.Contains(product, k.Fragment) {
			near := nearAt(row.CVEID, row.Vendor, row.Product)
			near.Status = row.Status
			r.data.CNANear[i].Rows = append(r.data.CNANear[i].Rows, near)
		}
	}
	return r
}

// nearStored adds row at every nearby-name key the store would return it from,
// for a CVE whose cve_cpe_matches rows are nvdCPEs: a key whose vendor equals
// the row's in lower case, whose fragment the row's product contains, and none
// of whose vendor ranges holds one of nvdCPEs.
func (r *testRows) nearStored(row CNANearRow, nvdCPEs ...string) *testRows {
	vendor, product := strings.ToLower(row.Vendor), strings.ToLower(row.Product)
	for i, k := range r.keys.CNANear {
		analysed := slices.ContainsFunc(k.VendorRanges, func(vr CPEKey) bool {
			return slices.ContainsFunc(nvdCPEs, func(cpe string) bool { return cpe >= vr.Lo && cpe < vr.Hi })
		})
		if k.FullVendor == vendor && strings.Contains(product, k.Fragment) && !analysed {
			r.data.CNANear[i].Rows = append(r.data.CNANear[i].Rows, row)
		}
	}
	return r
}

func pkgAt(cve, introduced, fixed string) PackageRow {
	return PackageRow{CVEID: cve, RangeType: "ECOSYSTEM", Introduced: introduced, Fixed: fixed}
}

// For npm version 1.5.0: a row that contains it, one that excludes it, and one
// that cannot be compared (no introduced bound).
func affectedPkg(cve string) PackageRow { return pkgAt(cve, "1.0.0", "2.0.0") }
func clearPkg(cve string) PackageRow    { return pkgAt(cve, "2.0.0", "3.0.0") }
func cannotPkg(cve string) PackageRow   { return pkgAt(cve, "", "3.0.0") }

func withStatus(row PackageRow, status string) PackageRow {
	row.Status = status
	return row
}

func cpeAt(cve, cpe, startIncluding, endExcluding string) CPERow {
	return CPERow{CVEID: cve, CPE: cpe, VersionStartIncluding: startIncluding, VersionEndExcluding: endExcluding}
}

func cnaAt(cve, vendor, product string, versions ...CNAVersion) CNARow {
	return CNARow{CVEID: cve, Vendor: vendor, Product: product, Versions: versions}
}

func nearAt(cve, vendor, product string) CNANearRow {
	return CNANearRow{CVEID: cve, Vendor: vendor, Product: product}
}

func feedsWith(complete bool) map[string]FeedStatus {
	return map[string]FeedStatus{
		"ghsa": {Name: "ghsa", Complete: complete},
		"osv":  {Name: "osv", Complete: complete},
		"nvd":  {Name: "nvd", Complete: complete},
	}
}

func run(t *testing.T, items []Item, r *testRows) Results {
	t.Helper()
	return runWith(t, newWorkMeter(context.Background()), items, r, feedsWith(true), nil, DefaultLimits)
}

func runWith(t *testing.T, m *workMeter, items []Item, r *testRows, feeds map[string]FeedStatus,
	enrichment map[string]CVEEnrichment, limits Limits) Results {
	t.Helper()
	got, err := evaluateItems(m, items, r.data, feeds, enrichment, limits, DefaultEPSSThreshold, "")
	if err != nil {
		t.Fatalf("evaluateItems: %v", err)
	}
	if len(got.Results) != len(items) {
		t.Fatalf("results = %d, want one per item (%d)", len(got.Results), len(items))
	}
	return got
}

// summary is the part of an item result the status tests compare. reason is
// "null" when the item's reason is null.
type summary struct {
	status   string
	reason   string
	warnings []string
	counts   Counts
	listed   []string
}

// countsOf returns c without its counts by reason, which TestEvaluateCountsByReason
// checks, so the other tests can compare the totals alone.
func countsOf(c Counts) Counts {
	c.CannotEvaluateByReason = nil
	return c
}

func summarize(t *testing.T, r ItemResult) summary {
	t.Helper()
	s := summary{status: r.Status, reason: "null", warnings: r.Warnings, counts: countsOf(r.Counts)}
	if r.Reason != nil {
		s.reason = string(*r.Reason)
	}
	if r.Warnings == nil || r.Advisories == nil {
		t.Errorf("warnings %v and advisories %v must be non-nil so the JSON holds []", r.Warnings, r.Advisories)
	}
	for _, a := range r.Advisories {
		s.listed = append(s.listed, a.AdvisoryID)
	}
	return s
}

const (
	cveA = "CVE-2026-0001"
	cveB = "CVE-2026-0002"
	cveC = "CVE-2026-0003"
	cveD = "CVE-2026-0004"
	cveE = "CVE-2026-0005"
)

var (
	npmItem    = RawItem{Ecosystem: "npm", Name: "pkg", Version: "1.5.0"}
	widgetItem = RawItem{CPE: "cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*", Version: "1.5.0"}
	nodeItem   = RawItem{CPE: "cpe:2.3:a:nodejs:node.js:*:*:*:*:*:*:*:*", Version: "24.22.1"}
	ubuntuItem = RawItem{Ecosystem: "Ubuntu:26.04:LTS", Name: "php8.5", Version: "8.5.4-0ubuntu1.4"}
	ubuntuPro  = RawItem{Ecosystem: "Ubuntu:Pro:26.04:LTS", Name: "php8.5", Version: "8.5.4-0ubuntu1.4"}
	fipsItem   = RawItem{Ecosystem: "Ubuntu:Pro:FIPS-updates:22.04:LTS", Name: "openssl", Version: "3.0.2-0ubuntu1.10+Fips1"}
	// fipsPlain is a FIPS build under the plain release, as a scanner's package URL gives it.
	fipsPlain  = RawItem{Purl: "pkg:deb/ubuntu/openssl@1.1.1-1ubuntu2.fips.2.1~18.04.23.3?distro=ubuntu-18.04"}
	rebuilt    = RawItem{Purl: "pkg:deb/debian/nginx@1.22.1-9%2Bdeb12u10.aikido.9?distro=debian-12"}
	rhelItem   = RawItem{Ecosystem: "Red Hat:enterprise_linux:9::baseos", Name: "openssl-libs", Version: "1:3.0.7-27.el9"}
	alpineItem = RawItem{Ecosystem: "Alpine:v3.22", Name: "openssl", Version: "3.3.2-r0"}
	dotnetCPE  = "cpe:2.3:a:microsoft:.net:*:*:*:*:*:*:*:*"
	dotnetSDK  = RawItem{CPE: dotnetCPE, Version: "10.0.404"}
	dotnetRT   = RawItem{CPE: dotnetCPE, Version: "10.0.15"}
	widgetCPE  = "cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*"
	nodeCPE    = "cpe:2.3:a:nodejs:node.js:*:*:*:*:-:*:*:*"
)

// TestEvaluateItemStatus walks design section 4.7's table in order. Each case
// sets up the conditions of its row and of a later row, to show the earlier
// row wins.
func TestEvaluateItemStatus(t *testing.T) {
	t.Parallel()
	none := []string{}
	tests := []struct {
		name   string
		raw    RawItem
		rows   func(r *testRows)
		feeds  map[string]FeedStatus
		limits Limits
		want   summary
	}{
		{
			name: "invalid input", raw: RawItem{Ecosystem: "npm"},
			want: summary{status: "invalid", reason: "null", warnings: none},
		},
		{
			name: "over the item row limit beats an affected advisory", raw: npmItem,
			rows:   func(r *testRows) { r.packages("npm", "pkg", affectedPkg(cveA), affectedPkg(cveB), affectedPkg(cveC)) },
			limits: Limits{ItemRows: 2, AdvisoryRanges: 1000},
			want:   summary{status: "cannot_evaluate", reason: "too_many_candidates", warnings: none},
		},
		{
			name: "at the item row limit is evaluated", raw: npmItem,
			rows:   func(r *testRows) { r.packages("npm", "pkg", affectedPkg(cveA), affectedPkg(cveB)) },
			limits: Limits{ItemRows: 2, AdvisoryRanges: 1000},
			want: summary{status: "affected", reason: "null", warnings: none,
				counts: Counts{Affected: 2}, listed: []string{cveA, cveB}},
		},
		{
			name: "the item row limit counts every source and name variant, including nearby names", raw: nodeItem,
			rows: func(r *testRows) {
				r.cpes("nodejs", "node.js", cpeAt(cveA, nodeCPE, "23.0.0", "24.22.1")).
					cnaName("nodejs", "node", false, cnaAt(cveB, "nodejs", "node")).
					near("nodejs", nearAt(cveB, "nodejs", "node"))
			},
			limits: Limits{ItemRows: 2, AdvisoryRanges: 1000},
			want:   summary{status: "cannot_evaluate", reason: "too_many_candidates", warnings: none},
		},
		{
			name: "the item row limit counts CNA package-key rows", raw: npmItem,
			rows: func(r *testRows) {
				r.packages("npm", "pkg", affectedPkg(cveA)).cnaPackage("npm/pkg", cnaAt(cveB, "", ""), cnaAt(cveC, "", ""))
			},
			limits: Limits{ItemRows: 2, AdvisoryRanges: 1000},
			want:   summary{status: "cannot_evaluate", reason: "too_many_candidates", warnings: none},
		},
		{
			name: "a key at its own limit beats an affected advisory", raw: npmItem,
			rows: func(r *testRows) { r.packages("npm", "pkg", affectedPkg(cveA)).overflowPackages("npm", "pkg") },
			want: summary{status: "cannot_evaluate", reason: "too_many_candidates", warnings: none},
		},
		{
			name: "a CPE key at its own limit", raw: nodeItem,
			rows: func(r *testRows) {
				r.cpes("nodejs", "node.js", cpeAt(cveA, nodeCPE, "24.0.0", "")).overflowCPEs("nodejs", "node.js")
			},
			want: summary{status: "cannot_evaluate", reason: "too_many_candidates", warnings: none},
		},
		{
			name: "a CNA name key at its own limit", raw: nodeItem,
			rows: func(r *testRows) {
				r.cpes("nodejs", "node.js", cpeAt(cveA, nodeCPE, "24.0.0", "")).overflowCNAName("nodejs", "node", false)
			},
			want: summary{status: "cannot_evaluate", reason: "too_many_candidates", warnings: none},
		},
		{
			name: "affected beats an advisory that cannot be evaluated, on incomplete data", raw: npmItem,
			rows:  func(r *testRows) { r.packages("npm", "pkg", cannotPkg(cveA), affectedPkg(cveB)) },
			feeds: feedsWith(false),
			want: summary{status: "affected", reason: "null", warnings: none,
				counts: Counts{Affected: 1, CannotEvaluate: 1}, listed: []string{cveB, cveA}},
		},
		{
			name: "an advisory over the range limit beats data_incomplete", raw: npmItem,
			rows: func(r *testRows) {
				r.packages("npm", "pkg", clearPkg(cveA), cannotPkg(cveA), clearPkg(cveB))
			},
			feeds:  feedsWith(false),
			limits: Limits{ItemRows: 50000, AdvisoryRanges: 1},
			want: summary{status: "cannot_evaluate", reason: "too_many_ranges", warnings: none,
				counts: Counts{CannotEvaluate: 1, NotAffected: 1}, listed: []string{cveA}},
		},
		{
			name: "affected beats an advisory over the range limit", raw: npmItem,
			rows: func(r *testRows) {
				r.packages("npm", "pkg", clearPkg(cveA), cannotPkg(cveA), affectedPkg(cveB))
			},
			limits: Limits{ItemRows: 50000, AdvisoryRanges: 1},
			want: summary{status: "affected", reason: "null", warnings: none,
				counts: Counts{Affected: 1, CannotEvaluate: 1}, listed: []string{cveB, cveA}},
		},
		{
			// A CPE version that is not dotted numbers cannot be compared with any
			// NVD row, whatever else the data says.
			name: "an item version its own order cannot read beats the range limit and data_incomplete",
			raw:  RawItem{CPE: widgetCPE, Version: "1.5.0-beta"},
			rows: func(r *testRows) {
				r.cpes("acme", "widget", cpeAt(cveA, widgetCPE, "1.0.0", "2.0.0"), cpeAt(cveA, widgetCPE, "3.0.0", "4.0.0"))
			},
			feeds:  feedsWith(false),
			limits: Limits{ItemRows: 50000, AdvisoryRanges: 1},
			want: summary{status: "cannot_evaluate", reason: "invalid_version", warnings: none,
				counts: Counts{CannotEvaluate: 1}, listed: []string{cveA}},
		},
		{
			name: "an unreadable item version with no advisory is no_advisory_found", raw: RawItem{CPE: nodeCPE, Version: "24.x"},
			want: summary{status: "no_advisory_found", reason: "null", warnings: none},
		},
		{
			// opam has no version order here, so no row can be compared.
			name: "an ecosystem with no version order", raw: RawItem{Ecosystem: "opam", Name: "pkg", Version: "1.0"},
			rows: func(r *testRows) { r.packages("opam", "pkg", pkgAt(cveA, "0", "2.0")) },
			want: summary{status: "cannot_evaluate", reason: "unknown_version_scheme", warnings: none,
				counts: Counts{CannotEvaluate: 1}, listed: []string{cveA}},
		},
		{
			// PyPI reads 1.0.post1, but a SEMVER row is also read as SemVer, which
			// cannot. The item's version is valid, so the item gives no reason and
			// the advisory carries invalid_version.
			name: "a row that cannot read a version its own order reads", raw: RawItem{Ecosystem: "PyPI", Name: "pkg", Version: "1.0.post1"},
			rows: func(r *testRows) {
				r.packages("PyPI", "pkg", PackageRow{CVEID: cveA, RangeType: "SEMVER", Introduced: "0", Fixed: "0.5.0"}, clearPkg(cveB))
			},
			want: summary{status: "cannot_evaluate", reason: "null", warnings: none,
				counts: Counts{CannotEvaluate: 1, NotAffected: 1}, listed: []string{cveA}},
		},
		{
			name: "an SDK-numbered .NET version cannot be cleared by runtime-numbered ranges", raw: dotnetSDK,
			rows: func(r *testRows) { r.cpes("microsoft", ".net", cpeAt(cveA, dotnetCPE, "10.0.0", "10.0.13")) },
			want: summary{status: "cannot_evaluate", reason: "sdk_version_not_comparable", warnings: none,
				counts: Counts{NotAffected: 1}},
		},
		{
			name: "an SDK-numbered .NET version can be affected", raw: dotnetSDK,
			rows: func(r *testRows) { r.cpes("microsoft", ".net", cpeAt(cveA, dotnetCPE, "10.0.0", "")) },
			want: summary{status: "affected", reason: "null", warnings: none,
				counts: Counts{Affected: 1}, listed: []string{cveA}},
		},
		{
			name: "a runtime-numbered .NET version is cleared as before", raw: dotnetRT,
			rows: func(r *testRows) { r.cpes("microsoft", ".net", cpeAt(cveA, dotnetCPE, "10.0.0", "10.0.13")) },
			want: summary{status: "not_affected", reason: "null", warnings: none, counts: Counts{NotAffected: 1}},
		},
		{
			name: "an SDK-numbered .NET version with no advisory", raw: dotnetSDK,
			want: summary{status: "no_advisory_found", reason: "null", warnings: none},
		},
		{
			name: "a release's first runtime is not an SDK number", raw: RawItem{CPE: dotnetCPE, Version: "10.0.0"},
			rows: func(r *testRows) { r.cpes("microsoft", ".net", cpeAt(cveA, dotnetCPE, "9.0.0", "9.0.11")) },
			want: summary{status: "not_affected", reason: "null", warnings: none, counts: Counts{NotAffected: 1}},
		},
		{
			name: "a zero third component written with leading zeros", raw: RawItem{CPE: dotnetCPE, Version: "10.0.000"},
			rows: func(r *testRows) { r.cpes("microsoft", ".net", cpeAt(cveA, dotnetCPE, "9.0.0", "9.0.11")) },
			want: summary{status: "not_affected", reason: "null", warnings: none, counts: Counts{NotAffected: 1}},
		},
		{
			name: "the highest runtime number is not an SDK number", raw: RawItem{CPE: dotnetCPE, Version: "10.0.99"},
			rows: func(r *testRows) { r.cpes("microsoft", ".net", cpeAt(cveA, dotnetCPE, "10.0.0", "10.0.13")) },
			want: summary{status: "not_affected", reason: "null", warnings: none, counts: Counts{NotAffected: 1}},
		},
		{
			name: "the lowest SDK number", raw: RawItem{CPE: dotnetCPE, Version: "10.0.100"},
			rows: func(r *testRows) { r.cpes("microsoft", ".net", cpeAt(cveA, dotnetCPE, "10.0.0", "10.0.13")) },
			want: summary{status: "cannot_evaluate", reason: "sdk_version_not_comparable", warnings: none,
				counts: Counts{NotAffected: 1}},
		},
		{
			name: "an SDK number under microsoft:.net_core, with a fourth component",
			raw:  RawItem{CPE: "cpe:2.3:a:microsoft:.net_core:*:*:*:*:*:*:*:*", Version: "8.0.404.1"},
			rows: func(r *testRows) {
				r.cpes("microsoft", ".net_core", cpeAt(cveA, "cpe:2.3:a:microsoft:.net_core:*:*:*:*:*:*:*:*", "8.0.0", "8.0.11"))
			},
			want: summary{status: "cannot_evaluate", reason: "sdk_version_not_comparable", warnings: none,
				counts: Counts{NotAffected: 1}},
		},
		{
			name: "data_incomplete beats an advisory that cannot be evaluated", raw: npmItem,
			rows:  func(r *testRows) { r.packages("npm", "pkg", cannotPkg(cveA), clearPkg(cveB)) },
			feeds: feedsWith(false),
			want: summary{status: "cannot_evaluate", reason: "data_incomplete", warnings: none,
				counts: Counts{CannotEvaluate: 1, NotAffected: 1}, listed: []string{cveA}},
		},
		{
			name: "data_incomplete beats an incomplete Ubuntu Pro sub-stream", raw: fipsItem,
			rows: func(r *testRows) {
				r.packages(fipsItem.Ecosystem, "openssl", pkgAt(cveA, "0", "3.0.2-0ubuntu1.9+Fips1"))
			},
			feeds: feedsWith(false),
			want: summary{status: "cannot_evaluate", reason: "data_incomplete", warnings: none,
				counts: Counts{NotAffected: 1}},
		},
		{
			// A Pro sub-stream does not list every advisory of its release.
			name: "an Ubuntu Pro sub-stream item is never cleared", raw: fipsItem,
			rows: func(r *testRows) {
				r.packages(fipsItem.Ecosystem, "openssl", pkgAt(cveA, "0", "3.0.2-0ubuntu1.9+Fips1"))
			},
			want: summary{status: "cannot_evaluate", reason: "distro_stream_incomplete", warnings: none,
				counts: Counts{NotAffected: 1}},
		},
		{
			// The FIPS stream's fix is 1.1.1-1ubuntu2.fips.2.1~18.04.23.4, but the plain stream's looks older.
			name: "a FIPS build under the plain release is never cleared", raw: fipsPlain,
			rows: func(r *testRows) {
				r.packages("Ubuntu:Pro:18.04:LTS", "openssl", pkgAt(cveA, "0", "1.1.1-1ubuntu2.1~18.04.23+esm4"))
			},
			want: summary{status: "cannot_evaluate", reason: "distro_stream_incomplete", warnings: none,
				counts: Counts{NotAffected: 1}},
		},
		{
			name: "a FIPS build under the plain release with no rows", raw: fipsPlain,
			want: summary{status: "cannot_evaluate", reason: "distro_stream_incomplete", warnings: none},
		},
		{
			name: "a FIPS build under the plain release can be affected", raw: fipsPlain,
			rows: func(r *testRows) { r.packages("Ubuntu:18.04:LTS", "openssl", pkgAt(cveA, "0", "")) },
			want: summary{status: "affected", reason: "null", warnings: none,
				counts: Counts{Affected: 1}, listed: []string{cveA}},
		},
		{
			// Root.io numbers its own fixes after the distribution's version.
			name: "a vendor's rebuild of a distribution's package is never cleared", raw: rebuilt,
			rows: func(r *testRows) { r.packages("Debian:12", "nginx", pkgAt(cveA, "0", "1.22.1-9+deb12u10")) },
			want: summary{status: "cannot_evaluate", reason: "distro_stream_incomplete", warnings: none,
				counts: Counts{NotAffected: 1}},
		},
		{
			name: "a vendor's rebuild of a distribution's package can be affected", raw: rebuilt,
			rows: func(r *testRows) { r.packages("Debian:12", "nginx", pkgAt(cveA, "0", "")) },
			want: summary{status: "affected", reason: "null", warnings: none,
				counts: Counts{Affected: 1}, listed: []string{cveA}},
		},
		{
			// Seal Security renames its packages, so no advisory of the distribution names one.
			name: "a vendor's renamed package", raw: RawItem{Purl: "pkg:deb/debian/seal-wget@1.21-1?distro=debian-12"},
			want: summary{status: "cannot_evaluate", reason: "distro_package_not_found", warnings: none},
		},
		{
			name: "an Ubuntu Pro sub-stream item can be affected", raw: fipsItem,
			rows: func(r *testRows) {
				r.packages(fipsItem.Ecosystem, "openssl", pkgAt(cveA, "0", "3.0.2-0ubuntu1.11+Fips1"))
			},
			want: summary{status: "affected", reason: "null", warnings: none,
				counts: Counts{Affected: 1}, listed: []string{cveA}},
		},
		{
			name: "an Ubuntu Pro sub-stream item with no rows", raw: fipsItem,
			want: summary{status: "cannot_evaluate", reason: "distro_stream_incomplete", warnings: none},
		},
		{
			name: "an Ubuntu Pro sub-stream item with an advisory that cannot be evaluated", raw: fipsItem,
			rows: func(r *testRows) {
				r.packages(fipsItem.Ecosystem, "openssl", pkgAt(cveA, "", "3.0.2-0ubuntu1.11+Fips1"))
			},
			want: summary{status: "cannot_evaluate", reason: "distro_stream_incomplete", warnings: none,
				counts: Counts{CannotEvaluate: 1}, listed: []string{cveA}},
		},
		{
			name: "an Ubuntu Pro sub-stream item whose only rows are retracted", raw: fipsItem,
			rows: func(r *testRows) {
				r.packages(fipsItem.Ecosystem, "openssl", withStatus(pkgAt(cveA, "0", "3.0.2-0ubuntu1.11+Fips1"), "REJECTED"))
			},
			want: summary{status: "cannot_evaluate", reason: "distro_stream_incomplete", warnings: none,
				counts: Counts{Retracted: 1}},
		},
		{
			// Ubuntu publishes some streams outside Pro, for NVIDIA BlueField hardware.
			name: "a stream outside Pro that is not a release is never cleared",
			raw:  RawItem{Ecosystem: "Ubuntu:Nvidia-BlueField:22.04:LTS", Name: "linux-bluefield", Version: "5.15.0-1060.62"},
			rows: func(r *testRows) {
				r.packages("Ubuntu:Nvidia-BlueField:22.04:LTS", "linux-bluefield", pkgAt(cveA, "0", "5.15.0-1050.52"))
			},
			want: summary{status: "cannot_evaluate", reason: "distro_stream_incomplete", warnings: none,
				counts: Counts{NotAffected: 1}},
		},
		{
			name: "cna_product_not_mapped beats an advisory that cannot be evaluated", raw: widgetItem,
			rows: func(r *testRows) { r.cpes("acme", "widget", cpeAt(cveA, widgetCPE, "", "")) },
			want: summary{status: "cannot_evaluate", reason: "cna_product_not_mapped", warnings: none,
				counts: Counts{CannotEvaluate: 1}, listed: []string{cveA}},
		},
		{
			name: "an advisory that cannot be evaluated gives unresolved", raw: npmItem,
			rows: func(r *testRows) { r.packages("npm", "pkg", cannotPkg(cveA), clearPkg(cveB)) },
			want: summary{status: "unresolved", reason: "null", warnings: none,
				counts: Counts{CannotEvaluate: 1, NotAffected: 1}, listed: []string{cveA}},
		},
		{
			name: "data_incomplete beats cna_product_not_mapped", raw: widgetItem,
			rows:  func(r *testRows) { r.cpes("acme", "widget", cpeAt(cveA, widgetCPE, "2.0.0", "3.0.0")) },
			feeds: feedsWith(false),
			want: summary{status: "cannot_evaluate", reason: "data_incomplete", warnings: none,
				counts: Counts{NotAffected: 1}},
		},
		{
			name: "data_incomplete for a package item", raw: npmItem,
			rows:  func(r *testRows) { r.packages("npm", "pkg", clearPkg(cveA)) },
			feeds: feedsWith(false),
			want: summary{status: "cannot_evaluate", reason: "data_incomplete", warnings: none,
				counts: Counts{NotAffected: 1}},
		},
		{
			name: "data_incomplete for a distro package item", raw: ubuntuItem,
			rows:  func(r *testRows) { r.packages("Ubuntu:26.04:LTS", "php8.5", pkgAt(cveA, "0", "8.5.4-0ubuntu1.3")) },
			feeds: feedsWith(false),
			want: summary{status: "cannot_evaluate", reason: "data_incomplete", warnings: none,
				counts: Counts{NotAffected: 1}},
		},
		{
			name: "cna_product_not_mapped when otherwise clean", raw: widgetItem,
			rows: func(r *testRows) { r.cpes("acme", "widget", cpeAt(cveA, widgetCPE, "2.0.0", "3.0.0")) },
			want: summary{status: "cannot_evaluate", reason: "cna_product_not_mapped", warnings: none,
				counts: Counts{NotAffected: 1}},
		},
		{
			name: "a CPE in the name table is mapped", raw: nodeItem,
			rows: func(r *testRows) { r.cpes("nodejs", "node.js", cpeAt(cveA, nodeCPE, "23.0.0", "24.22.1")) },
			want: summary{status: "not_affected", reason: "null", warnings: none, counts: Counts{NotAffected: 1}},
		},
		{
			name: "a CPE with a CNA row under its own name is mapped, even a retracted one", raw: widgetItem,
			rows: func(r *testRows) {
				row := cnaAt(cveB, "acme", "widget")
				row.Status = "Rejected"
				r.cpes("acme", "widget", cpeAt(cveA, widgetCPE, "2.0.0", "3.0.0")).cnaName("acme", "widget", false, row)
			},
			want: summary{status: "not_affected", reason: "null", warnings: none,
				counts: Counts{NotAffected: 1, Retracted: 1}},
		},
		{
			name: "all advisories not affected", raw: npmItem,
			rows: func(r *testRows) { r.packages("npm", "pkg", clearPkg(cveA), clearPkg(cveB)) },
			want: summary{status: "not_affected", reason: "null", warnings: none, counts: Counts{NotAffected: 2}},
		},
		{
			name: "a distro package with advisories, all not affected", raw: ubuntuItem,
			rows: func(r *testRows) { r.packages("Ubuntu:26.04:LTS", "php8.5", pkgAt(cveA, "0", "8.5.4-0ubuntu1.3")) },
			want: summary{status: "not_affected", reason: "null", warnings: none, counts: Counts{NotAffected: 1}},
		},
		{
			// Red Hat's rows are issued errata only, so no row means "not fixed" as
			// well as "not affected".
			name: "a fixes-only distro package with advisories, all not affected, is unresolved", raw: rhelItem,
			rows: func(r *testRows) { r.packages(rhelItem.Ecosystem, "openssl-libs", pkgAt(cveA, "0", "1:3.0.7-25.el9")) },
			want: summary{status: "unresolved", reason: "distro_lists_fixes_only", warnings: none,
				counts: Counts{NotAffected: 1}},
		},
		{
			name: "a fixes-only distro package below a published fix is affected", raw: rhelItem,
			rows: func(r *testRows) {
				r.packages(rhelItem.Ecosystem, "openssl-libs", pkgAt(cveA, "0", "1:3.0.7-25.el9"), pkgAt(cveB, "0", "1:3.0.7-29.el9"))
			},
			want: summary{status: "affected", reason: "null", warnings: none,
				counts: Counts{Affected: 1, NotAffected: 1}, listed: []string{cveB}},
		},
		{
			name: "an Alpine package with advisories, all not affected, is unresolved", raw: alpineItem,
			rows: func(r *testRows) { r.packages(alpineItem.Ecosystem, "openssl", pkgAt(cveA, "0", "3.3.1-r0")) },
			want: summary{status: "unresolved", reason: "distro_lists_fixes_only", warnings: none,
				counts: Counts{NotAffected: 1}},
		},
		{
			name: "a fixes-only distro advisory that cannot be evaluated leaves the reason to the advisory", raw: rhelItem,
			rows: func(r *testRows) {
				r.packages(rhelItem.Ecosystem, "openssl-libs", pkgAt(cveA, "", "1:3.0.7-29.el9"), pkgAt(cveB, "0", "1:3.0.7-25.el9"))
			},
			want: summary{status: "unresolved", reason: "null", warnings: none,
				counts: Counts{CannotEvaluate: 1, NotAffected: 1}, listed: []string{cveA}},
		},
		{
			name: "data_incomplete beats distro_lists_fixes_only", raw: rhelItem,
			rows:  func(r *testRows) { r.packages(rhelItem.Ecosystem, "openssl-libs", pkgAt(cveA, "0", "1:3.0.7-25.el9")) },
			feeds: feedsWith(false),
			want: summary{status: "cannot_evaluate", reason: "data_incomplete", warnings: none,
				counts: Counts{NotAffected: 1}},
		},
		{
			// Ubuntu publishes a universe package's fix in its Pro stream alone.
			name: "an Ubuntu standard-stream item reads its release's Pro rows", raw: ubuntuItem,
			rows: func(r *testRows) {
				r.packages("Ubuntu:Pro:26.04:LTS", "php8.5", pkgAt(cveA, "0", "8.5.4-0ubuntu1.4+esm1"))
			},
			want: summary{status: "affected", reason: "null", warnings: none,
				counts: Counts{Affected: 1}, listed: []string{cveA}},
		},
		{
			// Ubuntu does not repeat a standard-stream fix under Pro.
			name: "an Ubuntu Pro item reads its release's standard rows", raw: ubuntuPro,
			rows: func(r *testRows) {
				r.packages("Ubuntu:Pro:26.04:LTS", "php8.5", pkgAt(cveA, "0", "8.5.4-0ubuntu1.3")).
					packages("Ubuntu:26.04:LTS", "php8.5", pkgAt(cveB, "0", "8.5.4-0ubuntu1.5"))
			},
			want: summary{status: "affected", reason: "null", warnings: none,
				counts: Counts{Affected: 1, NotAffected: 1}, listed: []string{cveB}},
		},
		{
			name: "an Ubuntu advisory with rows in both streams is affected if either row is", raw: ubuntuItem,
			rows: func(r *testRows) {
				r.packages("Ubuntu:26.04:LTS", "php8.5", pkgAt(cveA, "0", "8.5.4-0ubuntu1.3")).
					packages("Ubuntu:Pro:26.04:LTS", "php8.5", pkgAt(cveA, "0", "8.5.4-0ubuntu1.4+esm1"))
			},
			want: summary{status: "affected", reason: "null", warnings: none,
				counts: Counts{Affected: 1}, listed: []string{cveA}},
		},
		{
			name: "an Ubuntu package with rows in the other stream only is found", raw: ubuntuItem,
			rows: func(r *testRows) {
				r.packages("Ubuntu:Pro:26.04:LTS", "php8.5", pkgAt(cveA, "0", "8.5.4-0ubuntu1.3"))
			},
			want: summary{status: "not_affected", reason: "null", warnings: none, counts: Counts{NotAffected: 1}},
		},
		{
			name: "a distro package with no rows", raw: ubuntuItem,
			want: summary{status: "cannot_evaluate", reason: "distro_package_not_found", warnings: none},
		},
		{
			name: "a distro package whose only advisories are retracted has rows, so no advisory is found", raw: ubuntuItem,
			rows: func(r *testRows) {
				r.packages("Ubuntu:26.04:LTS", "php8.5", withStatus(pkgAt(cveA, "0", "8.5.4-0ubuntu1.5"), "REJECTED"))
			},
			want: summary{status: "no_advisory_found", reason: "null", warnings: none, counts: Counts{Retracted: 1}},
		},
		{
			name: "a package with no rows", raw: npmItem,
			want: summary{status: "no_advisory_found", reason: "null", warnings: none},
		},
		{
			name: "a package with no rows on incomplete data", raw: npmItem, feeds: feedsWith(false),
			want: summary{status: "cannot_evaluate", reason: "data_incomplete", warnings: none},
		},
		{
			name: "a CPE with no CNA name and no rows carries a warning", raw: widgetItem,
			want: summary{status: "no_advisory_found", reason: "null", warnings: []string{"cna_product_not_mapped"}},
		},
		{
			name: "a mapped CPE with no rows carries no warning", raw: nodeItem,
			want: summary{status: "no_advisory_found", reason: "null", warnings: none},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			items := parseItems(tt.raw)
			r := rowsFor(t, items)
			if tt.rows != nil {
				tt.rows(r)
			}
			feeds, limits := tt.feeds, tt.limits
			if feeds == nil {
				feeds = feedsWith(true)
			}
			if limits == (Limits{}) {
				limits = DefaultLimits
			}
			got := runWith(t, newWorkMeter(context.Background()), items, r, feeds, nil, limits)
			if s := summarize(t, got.Results[0]); !reflect.DeepEqual(s, tt.want) {
				t.Errorf("item = %+v\nwant   %+v", s, tt.want)
			}
		})
	}
}

// TestEvaluateOtherProducts checks the CNA products named as other products of a
// CPE: such a row is neither a name row for the item nor a nearby row that
// blocks it, so a CVE whose CNA names only that product is not the item's. A CNA
// product the list does not name still blocks.
func TestEvaluateOtherProducts(t *testing.T) {
	t.Parallel()
	opensslCPE := "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*"
	// An entry that is Indeterminate for every version at or above 2.0, as the
	// .NET Framework entries are for a .NET version.
	framework := []CNAVersion{{Version: "2.0", LessThan: "2.0.50727.9073 AND 4.7.4150.0", Status: "affected", VersionType: "custom"}}
	tests := []struct {
		name    string
		raw     RawItem
		rows    func(r *testRows)
		status  string
		reasons map[string]string
	}{
		{
			// The .net prefix reads .NET Framework 4.8 as a name row unless it is excluded.
			name: ".NET Framework under the .net prefix", raw: dotnetRT,
			rows: func(r *testRows) {
				r.cpes("microsoft", ".net", cpeAt(cveA, dotnetCPE, "10.0.0", "10.0.13")).
					cnaStored(cnaAt(cveA, "Microsoft", ".NET Framework 4.8", framework...))
			},
			status: "not_affected", reasons: map[string]string{},
		},
		{
			name: "Microsoft .NET Framework, a nearby row", raw: dotnetRT,
			rows: func(r *testRows) {
				r.cpes("microsoft", ".net", cpeAt(cveA, dotnetCPE, "10.0.0", "10.0.13")).
					nearStored(nearAt(cveB, "Microsoft", "Microsoft .NET Framework 3.5 AND 4.8"))
			},
			status: "not_affected", reasons: map[string]string{},
		},
		{
			name: "OpenAPI.NET, a nearby row", raw: dotnetRT,
			rows: func(r *testRows) {
				r.cpes("microsoft", ".net", cpeAt(cveA, dotnetCPE, "10.0.0", "10.0.13")).
					nearStored(nearAt(cveB, "microsoft", "OpenAPI.NET"))
			},
			status: "not_affected", reasons: map[string]string{},
		},
		{
			// ASP.NET Core ships inside the .NET SDK and shared runtime.
			name: "ASP.NET Core still blocks", raw: dotnetRT,
			rows: func(r *testRows) {
				r.cpes("microsoft", ".net", cpeAt(cveA, dotnetCPE, "10.0.0", "10.0.13")).
					nearStored(nearAt(cveB, "Microsoft", "ASP.NET Core 10.0"))
			},
			status: "unresolved", reasons: map[string]string{cveB: "cannot_evaluate/cna_name_uncertain"},
		},
		{
			name: "Ruby's OpenSSL extension, a nearby row", raw: RawItem{CPE: opensslCPE, Version: "4.0.4"},
			rows: func(r *testRows) {
				r.cpes("openssl", "openssl", cpeAt(cveA, opensslCPE, "4.0.0", "4.0.4")).
					cnaStored(cnaAt(cveC, "OpenSSL", "OpenSSL", CNAVersion{Version: "1.0", LessThan: "1.1", Status: "affected", VersionType: "semver"})).
					nearStored(nearAt(cveB, "OpenSSL", "OpenSSL extension of Ruby (Git trunk)"))
			},
			status: "unresolved", reasons: map[string]string{cveC: "cannot_evaluate/cna_cannot_clear"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			items := parseItems(tt.raw)
			r := rowsFor(t, items)
			tt.rows(r)
			got := run(t, items, r).Results[0]
			if got.Status != tt.status || !reflect.DeepEqual(advisoryReasons(got), tt.reasons) {
				t.Errorf("status %s, advisories %v; want %s, %v", got.Status, advisoryReasons(got), tt.status, tt.reasons)
			}
		})
	}
}

// TestEvaluateReviewFindings covers the shapes the implementation review found:
// each CPE spelling of a table row reads every spelling's own CNA names; a .NET
// SDK component too large for a machine integer is still an SDK number; a row's
// version failure is the advisory's reason, whichever row comes first, and both
// kinds are kept; an exclusion prefix ends at a word boundary.
func TestEvaluateReviewFindings(t *testing.T) {
	t.Parallel()
	nodeAlias := "cpe:2.3:a:nodejs:nodejs:*:*:*:*:*:*:*:*"
	affected24 := CNAVersion{Version: "24.0.0", LessThan: "24.1.0", Status: "affected", VersionType: "semver"}
	semverRow := PackageRow{CVEID: cveA, RangeType: "SEMVER", Introduced: "0", Fixed: "2.0.0"}
	ecoRow := PackageRow{CVEID: cveA, RangeType: "ECOSYSTEM", Introduced: "0", Fixed: "2.0.0"}
	tests := []struct {
		name    string
		raw     RawItem
		rows    func(r *testRows)
		status  string
		reason  string
		reasons map[string]string
	}{
		{
			name: "nodejs:nodejs reads the CNA name of nodejs:node.js", raw: RawItem{CPE: nodeAlias, Version: "24.0.5"},
			rows: func(r *testRows) {
				r.cpes("nodejs", "nodejs", cpeAt(cveB, nodeAlias, "20.0.0", "21.0.0")).
					cnaName("nodejs", "node.js", false, cnaAt(cveA, "nodejs", "node.js", affected24))
			},
			status: "affected", reason: "null", reasons: map[string]string{cveA: "affected/null"},
		},
		{
			name: "microsoft:.net reads the CNA name of microsoft:.net_core", raw: dotnetRT,
			rows: func(r *testRows) {
				r.cpes("microsoft", ".net", cpeAt(cveB, dotnetCPE, "8.0.0", "8.0.5")).
					cnaName("microsoft", ".net core", false, cnaAt(cveA, "Microsoft", ".NET Core",
						CNAVersion{Version: "10.0.0", LessThan: "10.0.16", Status: "affected", VersionType: "semver"}))
			},
			status: "affected", reason: "null", reasons: map[string]string{cveA: "affected/null"},
		},
		{
			name: "an SDK component too large for an int", raw: RawItem{CPE: dotnetCPE, Version: "10.0.18446744073709551616"},
			rows:   func(r *testRows) { r.cpes("microsoft", ".net", cpeAt(cveA, dotnetCPE, "10.0.0", "10.0.13")) },
			status: "cannot_evaluate", reason: "sdk_version_not_comparable", reasons: map[string]string{},
		},
		{
			// Debian reads 1:5.0; the SEMVER row cannot, and the first row's range
			// is malformed. The item's status comes from the version failure, so
			// the advisory shows it.
			name: "a version failure is the advisory's reason after another failing row", raw: RawItem{Ecosystem: "Debian:13", Name: "pkg", Version: "1:5.0"},
			rows: func(r *testRows) {
				r.packages("Debian:13", "pkg", PackageRow{CVEID: cveA, RangeType: "ECOSYSTEM", Fixed: "2.0"}, semverRow, clearPkg(cveB))
			},
			status: "cannot_evaluate", reason: "null", reasons: map[string]string{cveA: "cannot_evaluate/invalid_version"},
		},
		{
			name: "both version failure kinds are kept, SEMVER row first", raw: RawItem{Ecosystem: "opam", Name: "pkg", Version: "banana"},
			rows:   func(r *testRows) { r.packages("opam", "pkg", semverRow, ecoRow) },
			status: "cannot_evaluate", reason: "unknown_version_scheme", reasons: map[string]string{cveA: "cannot_evaluate/unknown_version_scheme"},
		},
		{
			name: "both version failure kinds are kept, ECOSYSTEM row first", raw: RawItem{Ecosystem: "opam", Name: "pkg", Version: "banana"},
			rows:   func(r *testRows) { r.packages("opam", "pkg", ecoRow, semverRow) },
			status: "cannot_evaluate", reason: "unknown_version_scheme", reasons: map[string]string{cveA: "cannot_evaluate/unknown_version_scheme"},
		},
		{
			// Only ".NET Framework" itself, followed by a word boundary, is the
			// .NET Framework.
			name: "an exclusion prefix ends at a word boundary", raw: dotnetRT,
			rows: func(r *testRows) {
				r.cpes("microsoft", ".net", cpeAt(cveA, dotnetCPE, "8.0.0", "8.0.5")).
					cnaStored(cnaAt(cveA, "Microsoft", ".NET FrameworkExtensions 10.0",
						CNAVersion{Version: "10.0.0", LessThan: "10.0.16", Status: "affected", VersionType: "semver"}))
			},
			status: "affected", reason: "null", reasons: map[string]string{cveA: "affected/null"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			items := parseItems(tt.raw)
			r := rowsFor(t, items)
			tt.rows(r)
			got := run(t, items, r).Results[0]
			reason := "null"
			if got.Reason != nil {
				reason = string(*got.Reason)
			}
			if got.Status != tt.status || reason != tt.reason || !reflect.DeepEqual(advisoryReasons(got), tt.reasons) {
				t.Errorf("status %s, reason %s, advisories %v; want %s, %s, %v",
					got.Status, reason, advisoryReasons(got), tt.status, tt.reason, tt.reasons)
			}
		})
	}
}

// TestEvaluateMaskedEvaluationFailure checks that a row's unclassified failure is
// the advisory's reason and is logged even when another row's reason came first.
func TestEvaluateMaskedEvaluationFailure(t *testing.T) {
	t.Parallel()
	out := Outcome{Verdict: CannotEvaluate, Reason: ReasonInvalidRange, EvaluationFailed: true, InvalidVersion: true}
	var logs bytes.Buffer
	out = withFailureReason(slog.New(slog.NewTextHandler(&logs, nil)), cveA, out)
	if out.Reason != ReasonEvaluationFailed {
		t.Errorf("reason = %s, want evaluation_failed", out.Reason)
	}
	if !strings.Contains(logs.String(), "advisory_id="+cveA) {
		t.Errorf("log = %q, want an error naming the advisory", logs.String())
	}
}

// TestEvaluateCountsByReason checks that every advisory that cannot be
// evaluated is counted under its one reason, including those past the listing
// limit, so the counts by reason sum to cannot_evaluate.
func TestEvaluateCountsByReason(t *testing.T) {
	t.Parallel()
	items := parseItems(npmItem)
	r := rowsFor(t, items)
	for i := range maxListedAdvisories {
		r.packages("npm", "pkg", cannotPkg(fmt.Sprintf("CVE-2026-9%04d", i)))
	}
	r.packages("npm", "pkg", PackageRow{CVEID: cveA, RangeType: "GIT", Introduced: "0", Fixed: "abc123"}, clearPkg(cveB))
	got := run(t, items, r).Results[0]
	want := map[Reason]int{ReasonInvalidRange: maxListedAdvisories, ReasonCommitRangesOnly: 1}
	if !reflect.DeepEqual(got.Counts.CannotEvaluateByReason, want) {
		t.Errorf("counts by reason = %v, want %v", got.Counts.CannotEvaluateByReason, want)
	}
	if got.Counts.CannotEvaluate != maxListedAdvisories+1 || !got.AdvisoriesTruncated || len(got.Advisories) != maxListedAdvisories {
		t.Errorf("cannot_evaluate %d, truncated %v, listed %d; want %d, true, %d",
			got.Counts.CannotEvaluate, got.AdvisoriesTruncated, len(got.Advisories), maxListedAdvisories+1, maxListedAdvisories)
	}
	if empty := run(t, items, rowsFor(t, items)).Results[0].Counts.CannotEvaluateByReason; empty == nil || len(empty) != 0 {
		t.Errorf("counts by reason with no advisory = %v, want an empty map", empty)
	}
}

// TestEvaluateRangeLimitKeepsItsReason checks that an advisory over the range
// limit keeps too_many_ranges when a nearby CNA name would also block it, so the
// item reports the limit.
func TestEvaluateRangeLimitKeepsItsReason(t *testing.T) {
	t.Parallel()
	items := parseItems(nodeItem)
	r := rowsFor(t, items).
		cpes("nodejs", "node.js", cpeAt(cveA, nodeCPE, "1.0.0", "2.0.0"), cpeAt(cveA, nodeCPE, "3.0.0", "4.0.0")).
		near("nodejs", nearAt(cveA, "nodejs", "node-red"))
	got := runWith(t, newWorkMeter(context.Background()), items, r, feedsWith(true), nil,
		Limits{ItemRows: 50000, AdvisoryRanges: 1}).Results[0]
	if want := map[string]string{cveA: "cannot_evaluate/too_many_ranges"}; !reflect.DeepEqual(advisoryReasons(got), want) {
		t.Errorf("advisories = %v, want %v", advisoryReasons(got), want)
	}
	if got.Status != StatusCannotEvaluate || got.Reason == nil || *got.Reason != ReasonTooManyRanges {
		t.Errorf("item status = %s, reason %v; want cannot_evaluate, too_many_ranges", got.Status, got.Reason)
	}
}

// TestEvaluationFailed forces a comparison error reasonFor cannot classify: the
// row is flagged, the advisory gets evaluation_failed, and the item reports a
// failed check rather than unresolved.
func TestEvaluationFailed(t *testing.T) {
	t.Parallel()
	var v rowVerdicts
	v.compare("1.0", Bound{Check: func(string, version.Range) (version.Status, error) {
		return version.CannotEvaluate, errors.New("an error the version package does not classify")
	}}, Matched{})
	out := v.outcome()
	if out.Verdict != CannotEvaluate || out.Reason != "" || !out.EvaluationFailed {
		t.Fatalf("row outcome = %+v, want CannotEvaluate, no reason, EvaluationFailed", out)
	}
	var logs bytes.Buffer
	out = withFailureReason(slog.New(slog.NewTextHandler(&logs, nil)), cveA, out)
	if out.Reason != ReasonEvaluationFailed || !out.EvaluationFailed {
		t.Errorf("advisory outcome = %+v, want reason evaluation_failed", out)
	}
	if got := logs.String(); !strings.Contains(got, "level=ERROR") || !strings.Contains(got, "advisory_id="+cveA) {
		t.Errorf("log = %q, want an error naming the advisory", got)
	}

	item := parseItems(npmItem)[0]
	res := ItemResult{Counts: Counts{CannotEvaluate: 1}, DataComplete: true}
	var tally itemTally
	tally.add(out)
	setStatus(&res, item, itemRows{advisories: map[string]*advisoryRows{cveA: {}}}, tally)
	if res.Status != StatusCannotEvaluate || res.Reason == nil || *res.Reason != ReasonEvaluationFailed {
		t.Errorf("item status = %s, reason %v; want cannot_evaluate, evaluation_failed", res.Status, res.Reason)
	}
}

// TestEvaluateFixEcosystem checks that a package item reports the ecosystem of
// each matched package range and of the row that names fixed_version, preferring
// the item's own stream when both streams name the same fix, and none for a fix
// that no package row names.
func TestEvaluateFixEcosystem(t *testing.T) {
	t.Parallel()
	const own, pro = "Ubuntu:26.04:LTS", "Ubuntu:Pro:26.04:LTS"
	tests := []struct {
		name        string
		rows        func(r *testRows)
		wantFix     string
		wantFixEco  string // "" for null
		wantMatched []string
	}{
		{
			name:        "a fix in the Pro stream only",
			rows:        func(r *testRows) { r.packages(pro, "php8.5", pkgAt(cveA, "0", "8.5.4-0ubuntu1.4+esm1")) },
			wantFix:     "8.5.4-0ubuntu1.4+esm1",
			wantFixEco:  pro,
			wantMatched: []string{pro},
		},
		{
			name: "the same fix in both streams names the item's own",
			rows: func(r *testRows) {
				r.packages(pro, "php8.5", pkgAt(cveA, "0", "8.5.4-0ubuntu1.5")).
					packages(own, "php8.5", pkgAt(cveA, "0", "8.5.4-0ubuntu1.5"))
			},
			wantFix:     "8.5.4-0ubuntu1.5",
			wantFixEco:  own,
			wantMatched: []string{own, pro},
		},
		{
			name:        "no fix",
			rows:        func(r *testRows) { r.packages(own, "php8.5", pkgAt(cveA, "0", "")) },
			wantMatched: []string{own},
		},
		{
			// The standard fix still holds the version inside the Pro range, so the
			// Pro fix is the lowest that clears both.
			name: "a later Pro fix above the standard one",
			rows: func(r *testRows) {
				r.packages(own, "php8.5", pkgAt(cveA, "0", "8.5.4-0ubuntu1.5")).
					packages(pro, "php8.5", pkgAt(cveA, "0", "8.5.4-0ubuntu1.5+esm1"))
			},
			wantFix:     "8.5.4-0ubuntu1.5+esm1",
			wantFixEco:  pro,
			wantMatched: []string{own, pro},
		},
		{
			// An unbounded standard row holds every Pro fix inside it.
			name: "an unbounded standard row and a Pro fix",
			rows: func(r *testRows) {
				r.packages(own, "php8.5", pkgAt(cveA, "0", "")).
					packages(pro, "php8.5", pkgAt(cveA, "0", "8.5.4-0ubuntu1.5+esm1"))
			},
			wantMatched: []string{own, pro},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			items := parseItems(ubuntuItem)
			r := rowsFor(t, items)
			tt.rows(r)
			res := run(t, items, r).Results[0]
			if len(res.Advisories) != 1 {
				t.Fatalf("advisories = %+v, want one", res.Advisories)
			}
			a := res.Advisories[0]
			fix, fixEco := "", ""
			if a.FixedVersion != nil {
				fix = *a.FixedVersion
			}
			if a.FixEcosystem != nil {
				fixEco = *a.FixEcosystem
			}
			if fix != tt.wantFix || fixEco != tt.wantFixEco {
				t.Errorf("fixed_version %q, fix_ecosystem %q; want %q, %q", fix, fixEco, tt.wantFix, tt.wantFixEco)
			}
			var matched []string
			for _, m := range a.MatchedRanges {
				matched = append(matched, m.Ecosystem)
			}
			slices.Sort(matched)
			if !slices.Equal(matched, tt.wantMatched) {
				t.Errorf("matched range ecosystems = %q, want %q", matched, tt.wantMatched)
			}
		})
	}
}

// TestEvaluateRetracted checks design section 8: an advisory whose CVE is
// rejected or withdrawn, in any case and from any of its rows, is counted and
// not evaluated or listed.
func TestEvaluateRetracted(t *testing.T) {
	t.Parallel()
	items := parseItems(npmItem)
	cna := cnaAt(cveD, "", "", CNAVersion{Version: "1.0.0", LessThan: "2.0.0", Status: "affected", VersionType: "semver"})
	cna.Status = "withdrawn"
	r := rowsFor(t, items).
		packages("npm", "pkg",
			affectedPkg(cveA),
			withStatus(affectedPkg(cveB), "Rejected"),
			withStatus(clearPkg(cveC), "WITHDRAWN"),
			withStatus(affectedPkg(cveE), "rejected"), withStatus(cannotPkg(cveE), "rejected"),
		).
		cnaPackage("npm/pkg", cna)
	got := summarize(t, run(t, items, r).Results[0])
	want := summary{status: "affected", reason: "null", warnings: []string{},
		counts: Counts{Affected: 1, Retracted: 4}, listed: []string{cveA}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("item = %+v\nwant   %+v", got, want)
	}

	// A record retracted by its CNA row alone, beside rows that are not, is one
	// retracted record for a target too.
	for _, target := range []string{cveB, cveD} {
		res := runTarget(t, items, r, nil, DefaultLimits, target).Results[0]
		wantTarget := &Target{ID: target, Evaluated: true,
			Records: []TargetRecord{{AdvisoryID: target, CVEIDs: []string{target}, Disposition: DispositionRetracted}}}
		if !reflect.DeepEqual(res.Target, wantTarget) {
			t.Errorf("target %s = %s, want one retracted record", target, jsonOf(t, res.Target))
		}
	}
}

func TestIsRetracted(t *testing.T) {
	t.Parallel()
	for status, want := range map[string]bool{
		"": false, "PUBLISHED": false, "rejected": true, "REJECTED": true, "Withdrawn": true, "reserved": false,
	} {
		if got := IsRetracted(status); got != want {
			t.Errorf("IsRetracted(%q) = %v, want %v", status, got, want)
		}
	}
}

// advisoryReasons maps each listed advisory to its verdict and reason.
func advisoryReasons(r ItemResult) map[string]string {
	out := map[string]string{}
	for _, a := range r.Advisories {
		reason := "null"
		if a.Reason != nil {
			reason = string(*a.Reason)
		}
		out[a.AdvisoryID] = a.Verdict + "/" + reason
	}
	return out
}

// TestEvaluateTooManyRanges checks the 1,000-range limit per advisory: package
// or CPE rows plus CNARangeCount of the CNA rows, decided before any reading.
func TestEvaluateTooManyRanges(t *testing.T) {
	t.Parallel()

	t.Run("package and CNA ranges are counted together", func(t *testing.T) {
		t.Parallel()
		items := parseItems(npmItem)
		cnaClear := func(cve string) CNARow {
			return cnaAt(cve, "", "", CNAVersion{Version: "3.0.0", LessThan: "4.0.0", Status: "affected", VersionType: "semver"})
		}
		r := rowsFor(t, items).
			packages("npm", "pkg",
				affectedPkg(cveA), affectedPkg(cveA), affectedPkg(cveA), affectedPkg(cveA), // 4 ranges
				affectedPkg(cveB), affectedPkg(cveB), affectedPkg(cveB), // 3 ranges
				clearPkg(cveC), clearPkg(cveC), // 2 + 2 ranges
				clearPkg(cveD), // 1 + 2 ranges
			).
			cnaPackage("npm/pkg", cnaClear(cveC), cnaClear(cveD))
		res := runWith(t, newWorkMeter(context.Background()), items, r, feedsWith(true), nil, Limits{ItemRows: 50000, AdvisoryRanges: 3})
		got := res.Results[0]
		want := map[string]string{
			cveA: "cannot_evaluate/too_many_ranges",
			cveB: "affected/null",
			cveC: "cannot_evaluate/too_many_ranges",
		}
		if !reflect.DeepEqual(advisoryReasons(got), want) {
			t.Errorf("advisories = %v, want %v", advisoryReasons(got), want)
		}
		if wantCounts := (Counts{Affected: 1, CannotEvaluate: 2, NotAffected: 1}); !reflect.DeepEqual(countsOf(got.Counts), wantCounts) {
			t.Errorf("counts = %+v, want %+v", got.Counts, wantCounts)
		}
	})

	t.Run("CPE ranges are counted", func(t *testing.T) {
		t.Parallel()
		items := parseItems(nodeItem)
		row := cpeAt(cveA, nodeCPE, "24.0.0", "")
		r := rowsFor(t, items).cpes("nodejs", "node.js", row, row, row, row).cpes("nodejs", "node.js", cpeAt(cveB, nodeCPE, "24.0.0", ""))
		res := runWith(t, newWorkMeter(context.Background()), items, r, feedsWith(true), nil, Limits{ItemRows: 50000, AdvisoryRanges: 3})
		want := map[string]string{cveA: "cannot_evaluate/too_many_ranges", cveB: "affected/null"}
		if got := advisoryReasons(res.Results[0]); !reflect.DeepEqual(got, want) {
			t.Errorf("advisories = %v, want %v", got, want)
		}
	})

	t.Run("a CNA row with 10,000 changes is refused before any comparison", func(t *testing.T) {
		t.Parallel()
		items := parseItems(nodeItem)
		r := rowsFor(t, items).cnaName("nodejs", "node", false, cnaAt(cveA, "nodejs", "node", manyChanges(10000)))
		m := newWorkMeter(context.Background())
		ticks := 0
		m.onTick = func() { ticks++ }
		got := runWith(t, m, items, r, feedsWith(true), nil, DefaultLimits).Results[0]
		if ticks != 0 {
			t.Errorf("ticks = %d, want 0: the range limit is decided before reading", ticks)
		}
		if want := map[string]string{cveA: "cannot_evaluate/too_many_ranges"}; !reflect.DeepEqual(advisoryReasons(got), want) {
			t.Errorf("advisories = %v, want %v", advisoryReasons(got), want)
		}
		if got.Status != StatusCannotEvaluate || got.Reason == nil || *got.Reason != ReasonTooManyRanges {
			t.Errorf("item status = %s, reason %v; want cannot_evaluate, too_many_ranges", got.Status, got.Reason)
		}
	})
}

// TestEvaluateListing checks that Not-affected advisories are counted and not
// listed, and that at most 100 are listed, Affected first, then KEV, then score.
func TestEvaluateListing(t *testing.T) {
	t.Parallel()
	advisoryRows := func(affected int) []PackageRow {
		rows := []PackageRow{cannotPkg("CVE-2026-0999"), clearPkg("CVE-2026-2000"), clearPkg("CVE-2026-2001")}
		for i := range affected {
			rows = append(rows, affectedPkg(fmt.Sprintf("CVE-2026-1%03d", i)))
		}
		return rows
	}
	enrichment := map[string]CVEEnrichment{
		"CVE-2026-1102": {InCISAKEV: true},
		"CVE-2026-1050": {CVSSv3Score: ptr(9.8)},
		"CVE-2026-0999": {InCISAKEV: true, CVSSv3Score: ptr(10.0)},
	}

	t.Run("over 100 listed advisories are truncated", func(t *testing.T) {
		t.Parallel()
		items := parseItems(npmItem)
		r := rowsFor(t, items).packages("npm", "pkg", advisoryRows(103)...)
		got := runWith(t, newWorkMeter(context.Background()), items, r, feedsWith(true), enrichment, DefaultLimits).Results[0]
		if len(got.Advisories) != 100 || !got.AdvisoriesTruncated {
			t.Fatalf("listed %d, truncated %v; want 100, true", len(got.Advisories), got.AdvisoriesTruncated)
		}
		if want := (Counts{Affected: 103, CannotEvaluate: 1, NotAffected: 2}); !reflect.DeepEqual(countsOf(got.Counts), want) {
			t.Errorf("counts = %+v, want %+v", got.Counts, want)
		}
		if first := got.Advisories[0].AdvisoryID; first != "CVE-2026-1102" {
			t.Errorf("first listed = %s, want the KEV advisory CVE-2026-1102", first)
		}
		if second := got.Advisories[1].AdvisoryID; second != "CVE-2026-1050" {
			t.Errorf("second listed = %s, want the highest-scored advisory CVE-2026-1050", second)
		}
		for _, a := range got.Advisories {
			if a.Verdict != VerdictAffected {
				t.Errorf("listed %s (%s) while Affected advisories were cut", a.AdvisoryID, a.Verdict)
			}
		}
	})

	t.Run("exactly 100 listed advisories are not truncated", func(t *testing.T) {
		t.Parallel()
		items := parseItems(npmItem)
		r := rowsFor(t, items).packages("npm", "pkg", advisoryRows(99)...)
		got := runWith(t, newWorkMeter(context.Background()), items, r, feedsWith(true), enrichment, DefaultLimits).Results[0]
		if len(got.Advisories) != 100 || got.AdvisoriesTruncated {
			t.Fatalf("listed %d, truncated %v; want 100, false", len(got.Advisories), got.AdvisoriesTruncated)
		}
		if last := got.Advisories[99].AdvisoryID; last != "CVE-2026-0999" {
			t.Errorf("last listed = %s, want the advisory that cannot be evaluated, CVE-2026-0999", last)
		}
	})
}

// TestEvaluatePriority checks each listed advisory's tier, the item's tier as
// the highest of its advisories', and the threshold echoed in the results.
func TestEvaluatePriority(t *testing.T) {
	t.Parallel()
	const cveF = "CVE-2026-0006"
	enrichment := map[string]CVEEnrichment{
		cveA: {InCISAKEV: true, KEVRansomwareUse: true},
		cveB: {InCISAKEV: true},
		cveC: {EPSSScore: ptr(0.5)},
		cveD: {EPSSScore: ptr(0.05)},
		cveE: {InCISAKEV: true, KEVRansomwareUse: true, EPSSScore: ptr(0.9)},
		cveF: {InCISAKEV: true, KEVRansomwareUse: true},
	}
	allTiers := []PackageRow{
		affectedPkg(cveD), affectedPkg(cveC), affectedPkg(cveB), affectedPkg(cveA), cannotPkg(cveE), clearPkg(cveF),
	}
	tiersOf := func(r ItemResult) map[string]any {
		got := map[string]any{}
		for _, a := range r.Advisories {
			got[a.AdvisoryID] = deref(a.Priority)
		}
		return got
	}

	t.Run("each tier, highest first", func(t *testing.T) {
		t.Parallel()
		items := parseItems(npmItem)
		r := rowsFor(t, items).packages("npm", "pkg", allTiers...)
		got := runWith(t, newWorkMeter(context.Background()), items, r, feedsWith(true), enrichment, DefaultLimits)
		res := got.Results[0]
		want := map[string]any{
			cveA: PriorityKEVRansomware, cveB: PriorityKEV, cveC: PriorityEPSSHigh, cveD: PriorityOther, cveE: nil,
		}
		if tiers := tiersOf(res); !reflect.DeepEqual(tiers, want) {
			t.Errorf("advisory tiers = %v, want %v", tiers, want)
		}
		if listed := summarize(t, res).listed; !slices.Equal(listed, []string{cveA, cveB, cveC, cveD, cveE}) {
			t.Errorf("listed = %v, want tier order with the advisory that cannot be evaluated last", listed)
		}
		if deref(res.Priority) != PriorityKEVRansomware {
			t.Errorf("item priority = %v, want %s", deref(res.Priority), PriorityKEVRansomware)
		}
		if got.PriorityEPSSThreshold != DefaultEPSSThreshold {
			t.Errorf("priority_epss_threshold = %v, want %v", got.PriorityEPSSThreshold, DefaultEPSSThreshold)
		}
	})

	t.Run("item tier is the highest of its advisories", func(t *testing.T) {
		t.Parallel()
		items := parseItems(npmItem)
		r := rowsFor(t, items).packages("npm", "pkg", affectedPkg(cveD), affectedPkg(cveC), cannotPkg(cveE))
		res := runWith(t, newWorkMeter(context.Background()), items, r, feedsWith(true), enrichment, DefaultLimits).Results[0]
		if deref(res.Priority) != PriorityEPSSHigh {
			t.Errorf("item priority = %v, want %s", deref(res.Priority), PriorityEPSSHigh)
		}
	})

	t.Run("items with no affected advisory have none", func(t *testing.T) {
		t.Parallel()
		items := parseItems(npmItem, widgetItem, RawItem{Ecosystem: "npm"})
		r := rowsFor(t, items).packages("npm", "pkg", cannotPkg(cveE), clearPkg(cveF)).overflowCPEs("acme", "widget")
		got := runWith(t, newWorkMeter(context.Background()), items, r, feedsWith(true), enrichment, DefaultLimits).Results
		for i, wantStatus := range []string{StatusUnresolved, StatusCannotEvaluate, StatusInvalid} {
			if got[i].Status != wantStatus || got[i].Priority != nil {
				t.Errorf("item %d: status %s, priority %v; want %s with no priority", i, got[i].Status, deref(got[i].Priority), wantStatus)
			}
		}
	})

	t.Run("the given threshold decides epss_high", func(t *testing.T) {
		t.Parallel()
		for _, tt := range []struct {
			threshold  float64
			cveC, cveD string
		}{
			{threshold: 0.5, cveC: PriorityEPSSHigh, cveD: PriorityOther},
			{threshold: 0.6, cveC: PriorityOther, cveD: PriorityOther},
			{threshold: 0.05, cveC: PriorityEPSSHigh, cveD: PriorityEPSSHigh},
		} {
			items := parseItems(npmItem)
			r := rowsFor(t, items).packages("npm", "pkg", affectedPkg(cveC), affectedPkg(cveD))
			got, err := evaluateItems(newWorkMeter(context.Background()), items, r.data, feedsWith(true), enrichment, DefaultLimits, tt.threshold, "")
			if err != nil {
				t.Fatalf("evaluateItems: %v", err)
			}
			want := map[string]any{cveC: tt.cveC, cveD: tt.cveD}
			if tiers := tiersOf(got.Results[0]); !reflect.DeepEqual(tiers, want) {
				t.Errorf("threshold %v: advisory tiers = %v, want %v", tt.threshold, tiers, want)
			}
			if got.PriorityEPSSThreshold != tt.threshold {
				t.Errorf("priority_epss_threshold = %v, want %v", got.PriorityEPSSThreshold, tt.threshold)
			}
		}
	})
}

// TestEvaluatePriorityBeforeTruncation checks that the tier leads the listing
// of an item with more advisories than are listed: a kev_ransomware advisory
// that every later key would place after 101 others is listed first, and it
// sets the item's tier.
func TestEvaluatePriorityBeforeTruncation(t *testing.T) {
	t.Parallel()
	const ransomware = "CVE-2026-9999"
	enrichment := map[string]CVEEnrichment{ransomware: {InCISAKEV: true, KEVRansomwareUse: true}}
	rows := []PackageRow{affectedPkg(ransomware)}
	for i := range 101 {
		id := fmt.Sprintf("CVE-2026-1%03d", i)
		enrichment[id] = CVEEnrichment{InCISAKEV: true, CVSSv3Score: ptr(9.8), EPSSScore: ptr(0.9)}
		rows = append(rows, affectedPkg(id))
	}
	items := parseItems(npmItem)
	r := rowsFor(t, items).packages("npm", "pkg", rows...)
	got := runWith(t, newWorkMeter(context.Background()), items, r, feedsWith(true), enrichment, DefaultLimits).Results[0]
	if len(got.Advisories) != 100 || !got.AdvisoriesTruncated || got.Counts.Affected != 102 {
		t.Fatalf("listed %d, truncated %v, affected %d; want 100, true, 102", len(got.Advisories), got.AdvisoriesTruncated, got.Counts.Affected)
	}
	if deref(got.Priority) != PriorityKEVRansomware {
		t.Errorf("item priority = %v, want %s", deref(got.Priority), PriorityKEVRansomware)
	}
	if first := got.Advisories[0]; first.AdvisoryID != ransomware || deref(first.Priority) != PriorityKEVRansomware {
		t.Errorf("first listed = %s (%v), want %s (%s)", first.AdvisoryID, deref(first.Priority), ransomware, PriorityKEVRansomware)
	}
}

func TestEvaluateMatchedRangesCap(t *testing.T) {
	t.Parallel()
	for _, n := range []int{20, 25} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			t.Parallel()
			items := parseItems(npmItem)
			var rows []PackageRow
			for i := range n {
				rows = append(rows, pkgAt(cveA, fmt.Sprintf("1.0.%d", i), "2.0.0"))
			}
			got := run(t, items, rowsFor(t, items).packages("npm", "pkg", rows...)).Results[0].Advisories[0]
			if len(got.MatchedRanges) != min(n, 20) || got.MatchedRangesTotal != n {
				t.Errorf("matched_ranges = %d, total %d; want %d, %d", len(got.MatchedRanges), got.MatchedRangesTotal, min(n, 20), n)
			}
		})
	}
}

// TestEvaluateAdvisoryFields checks a listed advisory's fields: severity and
// CVSS from its own row, KEV and EPSS from its cve_ids rows (null when it has
// none), and the fix and priority only for an Affected advisory.
func TestEvaluateAdvisoryFields(t *testing.T) {
	t.Parallel()
	items := parseItems(ubuntuItem, npmItem)
	r := rowsFor(t, items).
		packages("Ubuntu:26.04:LTS", "php8.5",
			pkgAt("UBUNTU-CVE-2026-109618", "0", "8.5.4-0ubuntu1.5"),
			pkgAt("USN-8948-1", "0", "8.5.4-0ubuntu1.5"),
		).
		packages("npm", "pkg", cannotPkg(cveA))
	enrichment := map[string]CVEEnrichment{
		"UBUNTU-CVE-2026-109618": {Severity: ptr("medium"), CVSSv3Score: ptr(5.3)},
		"CVE-2026-109618":        {Severity: ptr("HIGH"), CVSSv3Score: ptr(7.5), InCISAKEV: true, EPSSScore: ptr(0.4)},
		"USN-8948-1":             {Severity: ptr("low")},
		cveA:                     {Severity: ptr("CRITICAL"), CVSSv3Score: ptr(9.1), EPSSScore: ptr(0.3)},
	}
	got := runWith(t, newWorkMeter(context.Background()), items, r, feedsWith(true), enrichment, DefaultLimits)
	fix := "8.5.4-0ubuntu1.5"
	wantDistro := []Advisory{
		{
			AdvisoryID: "UBUNTU-CVE-2026-109618", CVEIDs: []string{"CVE-2026-109618"}, Verdict: VerdictAffected,
			FixedVersion: &fix, FixMajor: ptr("same"), FixEcosystem: ptr("Ubuntu:26.04:LTS"),
			MatchedRanges:      []MatchedRange{{Evidence: "package_range", Ecosystem: "Ubuntu:26.04:LTS", Introduced: "0", Fixed: fix}},
			MatchedRangesTotal: 1, Severity: ptr("medium"), CVSSv3Score: ptr(5.3), EPSSScore: ptr(0.4), InCISAKEV: ptr(true),
			Priority: ptr(PriorityKEV),
		},
		{
			AdvisoryID: "USN-8948-1", CVEIDs: []string{}, Verdict: VerdictAffected,
			FixedVersion: &fix, FixMajor: ptr("same"), FixEcosystem: ptr("Ubuntu:26.04:LTS"),
			MatchedRanges:      []MatchedRange{{Evidence: "package_range", Ecosystem: "Ubuntu:26.04:LTS", Introduced: "0", Fixed: fix}},
			MatchedRangesTotal: 1, Severity: ptr("low"), Priority: ptr(PriorityOther),
		},
	}
	if !reflect.DeepEqual(got.Results[0].Advisories, wantDistro) {
		t.Errorf("distro advisories =\n%s\nwant\n%s", jsonOf(t, got.Results[0].Advisories), jsonOf(t, wantDistro))
	}
	wantCannot := []Advisory{{
		AdvisoryID: cveA, CVEIDs: []string{cveA}, Verdict: VerdictCannotEvaluate, Reason: ptr(ReasonInvalidRange),
		MatchedRanges: []MatchedRange{}, Severity: ptr("CRITICAL"), CVSSv3Score: ptr(9.1), EPSSScore: ptr(0.3), InCISAKEV: ptr(false),
	}}
	if !reflect.DeepEqual(got.Results[1].Advisories, wantCannot) {
		t.Errorf("advisory that cannot be evaluated =\n%s\nwant\n%s", jsonOf(t, got.Results[1].Advisories), jsonOf(t, wantCannot))
	}
}

func jsonOf(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return string(b)
}

// TestEvaluateCNAPackageRows checks design section 4.6: a non-distro package
// item reads CNA rows by package key, and the fix is checked against them.
func TestEvaluateCNAPackageRows(t *testing.T) {
	t.Parallel()
	fastify := RawItem{Ecosystem: "npm", Name: "fastify", Version: "5.12.3"}
	semver := func(from, below string) CNAVersion {
		return CNAVersion{Version: from, LessThan: below, Status: "affected", VersionType: "semver"}
	}
	tests := []struct {
		name    string
		pkgRows []PackageRow
		cnaRows []CNARow
		want    string
		fix     string
	}{
		{
			name: "CNA alone reports Affected with its fix", cnaRows: []CNARow{cnaAt(cveA, "", "", semver("5.0.0", "5.12.6"))},
			want: "affected/null", fix: "5.12.6",
		},
		{
			name:    "a package fix the CNA entry still reports Affected is passed over",
			pkgRows: []PackageRow{pkgAt(cveA, "5.0.0", "5.12.4")}, cnaRows: []CNARow{cnaAt(cveA, "", "", semver("5.0.0", "5.12.6"))},
			want: "affected/null", fix: "5.12.6",
		},
		{
			name: "CNA alone never clears", cnaRows: []CNARow{cnaAt(cveA, "", "", semver("6.0.0", "6.1.0"))},
			want: "cannot_evaluate/cna_cannot_clear",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			items := parseItems(fastify)
			r := rowsFor(t, items).packages("npm", "fastify", tt.pkgRows...).cnaPackage("npm/fastify", tt.cnaRows...)
			got := run(t, items, r).Results[0]
			if want := map[string]string{cveA: tt.want}; !reflect.DeepEqual(advisoryReasons(got), want) {
				t.Fatalf("advisories = %v, want %v", advisoryReasons(got), want)
			}
			if fixed := deref(got.Advisories[0].FixedVersion); tt.fix != "" && fixed != tt.fix || tt.fix == "" && fixed != nil {
				t.Errorf("fixed_version = %v, want %q", fixed, tt.fix)
			}
		})
	}
}

// TestEvaluateCNANamesDeduplicated checks that a stored row found through two
// CNA name keys (exact ".net core" and prefix ".net ") is read once: one matched
// range, and its ranges counted once toward the limit.
func TestEvaluateCNANamesDeduplicated(t *testing.T) {
	t.Parallel()
	items := parseItems(RawItem{CPE: "cpe:2.3:a:microsoft:.net_core:9.0.1:*:*:*:*:*:*:*"})
	row := cnaAt(cveA, "Microsoft", ".NET Core", CNAVersion{Version: "9.0.0", LessThan: "9.0.5", Status: "affected", VersionType: "custom"})
	r := rowsFor(t, items).cnaName("microsoft", ".net core", false, row).cnaName("microsoft", ".net ", true, row)
	got := runWith(t, newWorkMeter(context.Background()), items, r, feedsWith(true), nil, Limits{ItemRows: 50000, AdvisoryRanges: 3})
	a := got.Results[0].Advisories
	if len(a) != 1 || a[0].Verdict != VerdictAffected || a[0].MatchedRangesTotal != 1 || deref(a[0].FixedVersion) != "9.0.5" {
		t.Errorf("advisories = %s, want one Affected advisory with one matched range and fix 9.0.5", jsonOf(t, a))
	}
}

// TestEvaluateOtherCPESpellings checks that a CPE item reads the NVD rows of the
// other CPE spellings its name table row lists: older nginx CVEs are under
// nginx:nginx only, and a f5:nginx item must not answer not_affected for them.
func TestEvaluateOtherCPESpellings(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name            string
		item            string
		vendor, product string // where the advisory's NVD rows are stored
		start, end      string
	}{
		{name: "f5:nginx reads nginx:nginx", item: "cpe:2.3:a:f5:nginx:1.13.0:*:*:*:*:*:*:*",
			vendor: "nginx", product: "nginx", start: "0.5.6", end: "1.13.3"},
		{name: "nginx:nginx reads f5:nginx", item: "cpe:2.3:a:nginx:nginx:1.25.0:*:*:*:*:*:*:*",
			vendor: "f5", product: "nginx", start: "1.25.0", end: "1.25.4"},
		{name: "microsoft:.net reads microsoft:.net_core", item: "cpe:2.3:a:microsoft:.net:3.1.0:*:*:*:*:*:*:*",
			vendor: "microsoft", product: ".net_core", start: "3.1.0", end: "3.1.32"},
		{name: "microsoft:.net_core reads microsoft:.net", item: "cpe:2.3:a:microsoft:.net_core:8.0.1:*:*:*:*:*:*:*",
			vendor: "microsoft", product: ".net", start: "8.0.0", end: "8.0.11"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			items := parseItems(RawItem{CPE: tt.item})
			stored := "cpe:2.3:a:" + tt.vendor + ":" + tt.product + ":*:*:*:*:*:*:*:*"
			r := rowsFor(t, items).cpes(tt.vendor, tt.product, cpeAt(cveA, stored, tt.start, tt.end))
			got := run(t, items, r).Results[0]
			if got.Status != StatusAffected || !reflect.DeepEqual(countsOf(got.Counts), (Counts{Affected: 1})) {
				t.Errorf("status = %s, counts %+v; want affected by %s; advisories %s",
					got.Status, got.Counts, cveA, jsonOf(t, got.Advisories))
			}
		})
	}
}

// TestEvaluateNearbyLiftEverySpelling checks that both nginx spellings, which
// read each other's NVD rows, also share the nearby-name lift: a CVE that NVD
// analysed under either spelling's vendor holds back neither item, so the two
// items in one request answer alike.
func TestEvaluateNearbyLiftEverySpelling(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name            string
		vendor, product string // where the advisory's NVD row is stored
	}{
		{name: "NVD row under f5:nginx", vendor: "f5", product: "nginx"},
		{name: "NVD row under nginx:nginx", vendor: "nginx", product: "nginx"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			items := parseItems(
				RawItem{CPE: "cpe:2.3:a:f5:nginx:1.20.0:*:*:*:*:*:*:*"},
				RawItem{CPE: "cpe:2.3:a:nginx:nginx:1.20.0:*:*:*:*:*:*:*"},
			)
			stored := "cpe:2.3:a:" + tt.vendor + ":" + tt.product + ":*:*:*:*:*:*:*:*"
			r := rowsFor(t, items).
				cpes(tt.vendor, tt.product, cpeAt(cveA, stored, "1.25.0", "1.25.4")).
				cnaName("f5", "nginx open source", false, cnaAt(cveA, "F5", "NGINX Open Source",
					CNAVersion{Version: "1.25.0", LessThan: "1.25.4", Status: "affected", VersionType: "semver"})).
				nearStored(nearAt(cveA, "F5", "NGINX Open Source"), stored).
				nearStored(nearAt(cveA, "F5", "NGINX Plus"), stored)
			got := run(t, items, r).Results
			for i, res := range got {
				if res.Status != StatusNotAffected || !reflect.DeepEqual(countsOf(res.Counts), (Counts{NotAffected: 1})) {
					t.Errorf("item %d: status = %s, counts %+v, advisories %v; want not_affected by %s",
						i, res.Status, res.Counts, advisoryReasons(res), cveA)
				}
			}
		})
	}
}

// TestEvaluateCNAUnderscoreKept checks that a CPE product holding "_" finds CNA
// rows that keep the "_" as well as rows that write a space: a CVE known only
// through a CNA row acme / foo_bar, or only through a nearby row whose product
// holds foo_bar, keeps the item from not_affected.
func TestEvaluateCNAUnderscoreKept(t *testing.T) {
	t.Parallel()
	item := RawItem{CPE: "cpe:2.3:a:acme:foo_bar:*:*:*:*:*:*:*:*", Version: "1.5.0"}
	stored := "cpe:2.3:a:acme:foo_bar:*:*:*:*:*:*:*:*"
	// cveA is analysed by NVD and clear; cveC's CNA row under the spaced name
	// shows the product is mapped.
	base := func(r *testRows) *testRows {
		retracted := cnaAt(cveC, "Acme", "Foo Bar")
		retracted.Status = "REJECTED"
		return r.cpes("acme", "foo_bar", cpeAt(cveA, stored, "2.0.0", "3.0.0")).cnaName("acme", "foo bar", false, retracted)
	}
	tests := []struct {
		name string
		rows func(r *testRows)
		want map[string]string
	}{
		{
			name: "a CNA row that keeps the underscore",
			rows: func(r *testRows) {
				base(r).cnaName("acme", "foo_bar", false, cnaAt(cveB, "acme", "foo_bar",
					CNAVersion{Version: "2.0.0", LessThan: "3.0.0", Status: "affected", VersionType: "semver"}))
			},
			want: map[string]string{cveB: "cannot_evaluate/cna_cannot_clear"},
		},
		{
			name: "a nearby row that keeps the underscore",
			rows: func(r *testRows) { base(r).nearFragment("acme", "foo_bar", nearAt(cveB, "acme", "foo_bar plugin")) },
			want: map[string]string{cveB: "cannot_evaluate/cna_name_uncertain"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			items := parseItems(item)
			r := rowsFor(t, items)
			tt.rows(r)
			got := run(t, items, r).Results[0]
			if got.Status != StatusUnresolved || !reflect.DeepEqual(advisoryReasons(got), tt.want) {
				t.Errorf("status = %s, advisories %v; want unresolved with %v", got.Status, advisoryReasons(got), tt.want)
			}
		})
	}
}

// TestEvaluateCNAMixedUnderscores checks that a CPE whose vendor and product
// both hold "_" finds a CNA row that reads one "_" as a space and keeps the
// other: a CVE known only through such a row, and Affected by it, keeps the item
// from not_affected.
func TestEvaluateCNAMixedUnderscores(t *testing.T) {
	t.Parallel()
	stored := "cpe:2.3:a:acme_corp:foo_bar:*:*:*:*:*:*:*:*"
	for _, name := range []struct{ vendor, product string }{{"Acme Corp", "foo_bar"}, {"acme_corp", "Foo Bar"}} {
		t.Run(name.vendor+" / "+name.product, func(t *testing.T) {
			t.Parallel()
			items := parseItems(RawItem{CPE: "cpe:2.3:a:acme_corp:foo_bar:1.5.0:*:*:*:*:*:*:*"})
			// cveA is analysed by NVD and clear; cveC's CNA row under the spaced
			// name shows the product is mapped.
			retracted := cnaAt(cveC, "Acme Corp", "Foo Bar")
			retracted.Status = "REJECTED"
			r := rowsFor(t, items).
				cpes("acme_corp", "foo_bar", cpeAt(cveA, stored, "2.0.0", "3.0.0")).
				cnaName("acme corp", "foo bar", false, retracted).
				cnaStored(cnaAt(cveB, name.vendor, name.product,
					CNAVersion{Version: "1.0.0", LessThan: "2.0.0", Status: "affected", VersionType: "semver"}))
			got := run(t, items, r).Results[0]
			want := map[string]string{cveB: "affected/null"}
			if got.Status != StatusAffected || !reflect.DeepEqual(advisoryReasons(got), want) {
				t.Errorf("status = %s, counts %+v, advisories %v; want affected with %v",
					got.Status, got.Counts, advisoryReasons(got), want)
			}
		})
	}
}

// TestEvaluateCNACopiesDifferingInVersions checks that two stored CNA rows on
// one CVE that differ only in their versions are both read: the second copy
// reports 24.22.1 Affected where NVD's range does not.
func TestEvaluateCNACopiesDifferingInVersions(t *testing.T) {
	t.Parallel()
	items := parseItems(nodeItem)
	affected := func(from, below string) CNAVersion {
		return CNAVersion{Version: from, LessThan: below, Status: "affected"}
	}
	r := rowsFor(t, items).
		cpes("nodejs", "node.js", cpeAt(cveA, nodeCPE, "23.0.0", "24.22.1")).
		cnaName("nodejs", "node", false,
			cnaAt(cveA, "nodejs", "node", affected("20.0.0", "20.5.0")),
			cnaAt(cveA, "nodejs", "node", affected("24.0.0", "24.23.0")),
		)
	got := run(t, items, r).Results[0]
	if got.Status != StatusAffected {
		t.Errorf("status = %s, want affected; advisories %s", got.Status, jsonOf(t, got.Advisories))
	}
}

// TestEvaluateItemsDifferingInOneField checks that items differing only in CPE
// part, only in product, or only in ecosystem are each evaluated, not answered
// from another's evaluation.
func TestEvaluateItemsDifferingInOneField(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		raws []RawItem
		rows func(r *testRows)
	}{
		{
			name: "CPE part",
			raws: []RawItem{widgetItem, {CPE: "cpe:2.3:o:acme:widget:*:*:*:*:*:*:*:*", Version: "1.5.0"}},
			rows: func(r *testRows) { r.cpes("acme", "widget", cpeAt(cveA, widgetCPE, "1.0.0", "2.0.0")) },
		},
		{
			name: "product",
			raws: []RawItem{widgetItem, {CPE: "cpe:2.3:a:acme:gadget:*:*:*:*:*:*:*:*", Version: "1.5.0"}},
			rows: func(r *testRows) { r.cpes("acme", "widget", cpeAt(cveA, widgetCPE, "1.0.0", "2.0.0")) },
		},
		{
			name: "ecosystem",
			raws: []RawItem{npmItem, {Ecosystem: "PyPI", Name: "pkg", Version: "1.5.0"}},
			rows: func(r *testRows) { r.packages("npm", "pkg", affectedPkg(cveA)) },
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			items := parseItems(tt.raws...)
			r := rowsFor(t, items)
			tt.rows(r)
			got := run(t, items, r).Results
			for i, item := range items {
				if !reflect.DeepEqual(got[i].Component, componentOf(item)) {
					t.Errorf("item %d component = %+v, want %+v", i, got[i].Component, componentOf(item))
				}
			}
			if got[0].Status != StatusAffected || got[1].Status != StatusNoAdvisoryFound {
				t.Errorf("statuses = %s, %s; want affected, then no_advisory_found", got[0].Status, got[1].Status)
			}
		})
	}
}

// TestEvaluateCNANameUncertain checks design section 4.5's nearby names, at row
// level: a nearby row that is not one of the item's CNA name rows makes its
// advisory cna_name_uncertain unless the advisory reports Affected.
func TestEvaluateCNANameUncertain(t *testing.T) {
	t.Parallel()
	dotnet := RawItem{CPE: "cpe:2.3:a:microsoft:.net:9.0.20:*:*:*:*:*:*:*"}
	net9 := func(cve, below string) CNARow {
		return cnaAt(cve, "Microsoft", ".NET 9.0", CNAVersion{Version: "9.0.0", LessThan: below, Status: "affected", VersionType: "custom"})
	}
	tests := []struct {
		name  string
		names []CNARow
		near  []CNANearRow
		want  map[string]string
		count Counts
	}{
		{
			// Verify first: filtering nearby rows by CVE alone answers cna_cannot_clear here.
			name:  ".NET 9.0 and Microsoft .NET Runtime on one CVE with no Microsoft CPE row",
			names: []CNARow{net9(cveA, "9.0.15")},
			near:  []CNANearRow{nearAt(cveA, "Microsoft", ".NET 9.0"), nearAt(cveA, "Microsoft", "Microsoft .NET Runtime")},
			want:  map[string]string{cveA: "cannot_evaluate/cna_name_uncertain"},
			count: Counts{CannotEvaluate: 1},
		},
		{
			name:  "a nearby row that is one of the item's own rows is dropped",
			names: []CNARow{net9(cveA, "9.0.15")},
			near:  []CNANearRow{nearAt(cveA, "Microsoft", ".NET 9.0")},
			want:  map[string]string{cveA: "cannot_evaluate/cna_cannot_clear"},
			count: Counts{CannotEvaluate: 1},
		},
		{
			name:  "a CVE known only through a nearby row is an advisory of its own",
			near:  []CNANearRow{nearAt(cveB, "Microsoft", "Microsoft .NET Runtime")},
			want:  map[string]string{cveB: "cannot_evaluate/cna_name_uncertain"},
			count: Counts{CannotEvaluate: 1},
		},
		{
			name:  "an Affected advisory stays Affected",
			names: []CNARow{net9(cveA, "9.0.21")},
			near:  []CNANearRow{nearAt(cveA, "Microsoft", ".NET 9.0"), nearAt(cveA, "Microsoft", "Microsoft .NET Runtime")},
			want:  map[string]string{cveA: "affected/null"},
			count: Counts{Affected: 1},
		},
		{
			name:  "a retracted nearby row is counted as retracted",
			near:  []CNANearRow{{CVEID: cveB, Vendor: "Microsoft", Product: "Microsoft .NET Runtime", Status: "REJECTED"}},
			want:  map[string]string{},
			count: Counts{Retracted: 1},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			items := parseItems(dotnet)
			r := rowsFor(t, items).cnaName("microsoft", ".net ", true, tt.names...).near("microsoft", tt.near...)
			got := run(t, items, r).Results[0]
			if !reflect.DeepEqual(advisoryReasons(got), tt.want) {
				t.Errorf("advisories = %v, want %v", advisoryReasons(got), tt.want)
			}
			if !reflect.DeepEqual(countsOf(got.Counts), tt.count) {
				t.Errorf("counts = %+v, want %+v", got.Counts, tt.count)
			}
		})
	}
}

// TestEvaluateFeeds checks design section 5's dependencies: each item's
// data_complete, and the top-level feeds and data_complete over valid items.
func TestEvaluateFeeds(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 11, 10, 12, 0, 0, 0, time.UTC)
	fresh, stale := now.Add(-time.Hour), now.Add(-8*24*time.Hour)
	osvCursor, _ := json.Marshal(map[string]string{"last_modified": "2026-11-10T11:00:00Z"})
	feeds := FeedStatuses([]FeedRow{
		{Name: "osv", CursorJSON: osvCursor, LastSuccessAt: &fresh},
		{Name: "nvd", CursorJSON: []byte(`{"caught_up":true}`), LastSuccessAt: &stale},
	}, now)
	osv := FeedStatus{Name: "osv", Complete: true, LastSuccessAt: &fresh}
	nvd := FeedStatus{Name: "nvd", LastSuccessAt: &stale}
	ghsa := FeedStatus{Name: "ghsa"}
	tests := []struct {
		name      string
		raws      []RawItem
		feeds     map[string]FeedStatus
		wantItems []bool
		wantFeeds []FeedStatus
		wantAll   bool
	}{
		{"a distro item needs only OSV, so no GHSA cursor is complete", []RawItem{ubuntuItem}, feeds,
			[]bool{true}, []FeedStatus{osv}, true},
		{"another package item needs GHSA, OSV and NVD", []RawItem{npmItem}, feeds,
			[]bool{false}, []FeedStatus{ghsa, nvd, osv}, false},
		{"a CPE item needs NVD, here 8 days stale", []RawItem{widgetItem}, feeds,
			[]bool{false}, []FeedStatus{nvd}, false},
		{"an invalid item depends on no feed", []RawItem{{}, ubuntuItem}, feeds,
			[]bool{false, true}, []FeedStatus{osv}, true},
		{"no valid items", []RawItem{{}}, feeds, []bool{false}, []FeedStatus{}, true},
		{"one incomplete item makes the request incomplete", []RawItem{ubuntuItem, widgetItem}, feeds,
			[]bool{true, false}, []FeedStatus{nvd, osv}, false},
		{"a feed missing from the map is incomplete", []RawItem{widgetItem}, map[string]FeedStatus{},
			[]bool{false}, []FeedStatus{{Name: "nvd"}}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			items := parseItems(tt.raws...)
			got := runWith(t, newWorkMeter(context.Background()), items, rowsFor(t, items), tt.feeds, nil, DefaultLimits)
			var items_ []bool
			for _, r := range got.Results {
				items_ = append(items_, r.DataComplete)
			}
			if !reflect.DeepEqual(items_, tt.wantItems) {
				t.Errorf("item data_complete = %v, want %v", items_, tt.wantItems)
			}
			if !reflect.DeepEqual(got.Feeds, tt.wantFeeds) {
				t.Errorf("feeds = %+v, want %+v", got.Feeds, tt.wantFeeds)
			}
			if got.DataComplete != tt.wantAll {
				t.Errorf("data_complete = %v, want %v", got.DataComplete, tt.wantAll)
			}
		})
	}
}

// TestEvaluateIdenticalItemsReuse checks that identical items are evaluated
// once: the meter ticks no more for two than for one, and only index and id differ.
func TestEvaluateIdenticalItemsReuse(t *testing.T) {
	t.Parallel()
	ticksFor := func(raws ...RawItem) (int, Results) {
		items := parseItems(raws...)
		r := rowsFor(t, items).packages("npm", "pkg", affectedPkg(cveA), clearPkg(cveB), cannotPkg(cveC))
		m := newWorkMeter(context.Background())
		ticks := 0
		m.onTick = func() { ticks++ }
		return ticks, runWith(t, m, items, r, feedsWith(true), nil, DefaultLimits)
	}
	one, _ := ticksFor(npmItem)
	if one == 0 {
		t.Fatal("one item ticked 0 times; the test needs comparisons")
	}
	first, second := npmItem, npmItem
	first.ID, second.ID = "first", "second"
	two, res := ticksFor(first, second)
	if two != one {
		t.Errorf("two identical items ticked %d times, one item %d", two, one)
	}
	a, b := res.Results[0], res.Results[1]
	if a.Index != 0 || b.Index != 1 || deref(a.ID) != "first" || deref(b.ID) != "second" {
		t.Errorf("index and id = (%d, %v), (%d, %v); want (0, first), (1, second)", a.Index, deref(a.ID), b.Index, deref(b.ID))
	}
	b.Index, b.ID = a.Index, a.ID
	if !reflect.DeepEqual(a, b) {
		t.Errorf("identical items answered differently:\n%s\n%s", jsonOf(t, a), jsonOf(t, b))
	}

	other := npmItem
	other.Version = "1.6.0"
	if differ, _ := ticksFor(npmItem, other); differ <= one {
		t.Errorf("two items with different versions ticked %d times, one item %d; each needs its own evaluation", differ, one)
	}
}

// TestEvaluateCancelledPartway checks that a context cancelled during an item
// with thousands of rows ends the evaluation with context.Canceled and no results.
func TestEvaluateCancelledPartway(t *testing.T) {
	t.Parallel()
	items := parseItems(npmItem, npmItem)
	var rows []PackageRow
	for i := range 3000 {
		rows = append(rows, affectedPkg(fmt.Sprintf("CVE-2026-%05d", i)))
	}
	r := rowsFor(t, items).packages("npm", "pkg", rows...)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	m := newWorkMeter(ctx)
	ticks := 0
	m.onTick = func() {
		ticks++
		if ticks == 10 {
			cancel()
		}
	}
	got, err := evaluateItems(m, items, r.data, feedsWith(true), nil, DefaultLimits, DefaultEPSSThreshold, "")
	if !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v, want context.Canceled", err)
	}
	if !reflect.DeepEqual(got, Results{}) {
		t.Errorf("results = %+v, want none", got)
	}
	if ticks >= 1000 {
		t.Errorf("ticks = %d; evaluation went on after the context ended", ticks)
	}
}

// TestEvaluateCancelledBeforeOneRow checks that a request whose context has
// ended is refused even when its work is far below 1,000 ticks.
func TestEvaluateCancelledBeforeOneRow(t *testing.T) {
	t.Parallel()
	items := parseItems(npmItem)
	r := rowsFor(t, items).packages("npm", "pkg", affectedPkg(cveA))
	got, err := Evaluate(cancelledContext(), items, r.data, feedsWith(true), nil)
	if !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v, want context.Canceled", err)
	}
	if !reflect.DeepEqual(got, Results{}) {
		t.Errorf("results = %+v, want none", got)
	}
}

// TestEvaluateItemWithNoForm checks that an Item with no package, product or
// error, which ParseItem never returns, is answered as invalid_form rather
// than evaluated.
func TestEvaluateItemWithNoForm(t *testing.T) {
	t.Parallel()
	items := []Item{{Index: 0, ID: "empty", Version: "1.0"}}
	got, err := Evaluate(context.Background(), items, Candidates{}, feedsWith(true), nil)
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	r := got.Results[0]
	want := &ItemError{Code: "invalid_form", Message: itemErrorMessages["invalid_form"]}
	if r.Status != StatusInvalid || !reflect.DeepEqual(r.Error, want) || r.Component != nil || deref(r.ID) != "empty" {
		t.Errorf("result = %s, want status invalid with error invalid_form and no component", jsonOf(t, r))
	}
	if len(got.Feeds) != 0 || !got.DataComplete {
		t.Errorf("feeds = %+v, data_complete %v; want none and true, as for any invalid item", got.Feeds, got.DataComplete)
	}
}

func TestEvaluateRejectsCandidatesThatDoNotMatchKeys(t *testing.T) {
	t.Parallel()
	items := parseItems(npmItem)
	_, err := Evaluate(context.Background(), items, Candidates{}, feedsWith(true), nil)
	if err == nil {
		t.Error("Evaluate accepted candidates with no rows for the request's keys")
	}
}

// TestEvaluateResultsInRequestOrder checks index, id and component per item, in
// request order, with an invalid item among valid ones.
func TestEvaluateResultsInRequestOrder(t *testing.T) {
	t.Parallel()
	pkg, bad, cpe := npmItem, RawItem{ID: "bad", Ecosystem: "npm"}, widgetItem
	pkg.ID = "pkg"
	items := parseItems(pkg, bad, cpe)
	got := run(t, items, rowsFor(t, items)).Results
	want := []struct {
		index     int
		id        any
		component *Component
		errorCode string
	}{
		{0, "pkg", &Component{Kind: "package", Ecosystem: "npm", Name: "pkg", Version: "1.5.0"}, ""},
		{1, "bad", nil, "invalid_form"},
		{2, nil, &Component{Kind: "product", Part: "a", Vendor: "acme", Product: "widget", Version: "1.5.0"}, ""},
	}
	for i, w := range want {
		r := got[i]
		code := ""
		if r.Error != nil {
			code = r.Error.Code
		}
		if r.Index != w.index || deref(r.ID) != w.id || !reflect.DeepEqual(r.Component, w.component) || code != w.errorCode {
			t.Errorf("result %d = index %d, id %v, component %+v, error %q; want %d, %v, %+v, %q",
				i, r.Index, deref(r.ID), r.Component, code, w.index, w.id, w.component, w.errorCode)
		}
	}
}

// TestEvaluateJSON checks the response's JSON field names against design
// section 11's example, and the shapes of a package and an invalid item.
func TestEvaluateJSON(t *testing.T) {
	t.Parallel()
	lastSuccess := time.Date(2026, 11, 8, 10, 15, 0, 0, time.UTC)
	feeds := map[string]FeedStatus{"nvd": {Name: "nvd", Complete: true, LastSuccessAt: &lastSuccess}}

	t.Run("design example", func(t *testing.T) {
		t.Parallel()
		items := parseItems(RawItem{ID: "runner-node", CPE: "cpe:2.3:a:nodejs:node.js:*:*:*:*:*:*:*:*", Version: "24.22.0"})
		r := rowsFor(t, items).cpes("nodejs", "node.js", cpeAt("CVE-2026-111497", nodeCPE, "23.0.0", "24.22.1"))
		enrichment := map[string]CVEEnrichment{
			"CVE-2026-111497": {Severity: ptr("HIGH"), CVSSv3Score: ptr(7.5), EPSSScore: ptr(0.01)},
		}
		got := runWith(t, newWorkMeter(context.Background()), items, r, feeds, enrichment, DefaultLimits)
		want := `{"data_complete":true,"feeds":[{"name":"nvd","complete":true,"last_success_at":"2026-11-08T10:15:00Z"}],"priority_epss_threshold":0.1,` +
			`"exploit_data":{"kev_last_success_at":null,"epss_last_success_at":null,"epss_score_date":null,"stale":false},` +
			`"results":[{"index":0,"id":"runner-node","status":"affected","reason":null,"priority":"other",` +
			`"component":{"kind":"product","part":"a","vendor":"nodejs","product":"node.js","version":"24.22.0"},` +
			`"data_complete":true,"counts":{"affected":1,"cannot_evaluate":0,"not_affected":0,"retracted":0,"cannot_evaluate_by_reason":{}},` +
			`"advisories":[{"advisory_id":"CVE-2026-111497","cve_ids":["CVE-2026-111497"],"verdict":"affected","reason":null,` +
			`"fixed_version":"24.22.1","fix_major":"same","fix_ecosystem":null,` +
			`"matched_ranges":[{"evidence":"nvd_cpe","cpe":"cpe:2.3:a:nodejs:node.js:*:*:*:*:-:*:*:*","introduced":"23.0.0","fixed":"24.22.1"}],` +
			`"matched_ranges_total":1,"severity":"HIGH","cvss_v3_score":7.5,"epss_score":0.01,"in_cisa_kev":false,"priority":"other"}],` +
			`"advisories_truncated":false,"warnings":[],"error":null}]}`
		if s := jsonOf(t, got); s != want {
			t.Errorf("JSON =\n%s\nwant\n%s", s, want)
		}
	})

	t.Run("package and invalid items", func(t *testing.T) {
		t.Parallel()
		items := parseItems(RawItem{Ecosystem: "Ubuntu:26.04:LTS", Name: "php8.5", Version: "8.5.4-0ubuntu1.4"}, RawItem{Ecosystem: "npm"})
		got := runWith(t, newWorkMeter(context.Background()), items, rowsFor(t, items), feeds, nil, DefaultLimits)
		want := `[{"index":0,"id":null,"status":"cannot_evaluate","reason":"data_incomplete","priority":null,` +
			`"component":{"kind":"package","ecosystem":"Ubuntu:26.04:LTS","name":"php8.5","version":"8.5.4-0ubuntu1.4"},` +
			`"data_complete":false,"counts":{"affected":0,"cannot_evaluate":0,"not_affected":0,"retracted":0,"cannot_evaluate_by_reason":{}},` +
			`"advisories":[],"advisories_truncated":false,"warnings":[],"error":null},` +
			`{"index":1,"id":null,"status":"invalid","reason":null,"priority":null,"component":null,"data_complete":false,` +
			`"counts":{"affected":0,"cannot_evaluate":0,"not_affected":0,"retracted":0,"cannot_evaluate_by_reason":{}},"advisories":[],` +
			`"advisories_truncated":false,"warnings":[],` +
			`"error":{"code":"invalid_form","message":"` + itemErrorMessages["invalid_form"] + `"}}]`
		if s := jsonOf(t, got.Results); s != want {
			t.Errorf("JSON =\n%s\nwant\n%s", s, want)
		}
	})

	t.Run("target member, after error", func(t *testing.T) {
		t.Parallel()
		const cve = "CVE-2026-111497"
		items := parseItems(RawItem{CPE: "cpe:2.3:a:nodejs:node.js:*:*:*:*:*:*:*:*", Version: "24.22.0"}, RawItem{Ecosystem: "npm"})
		r := rowsFor(t, items).cpes("nodejs", "node.js", cpeAt(cve, nodeCPE, "23.0.0", "24.22.1"))
		got, err := evaluateItems(newWorkMeter(context.Background()), items, r.data, feeds, nil, DefaultLimits, DefaultEPSSThreshold, cve)
		if err != nil {
			t.Fatalf("evaluateItems: %v", err)
		}
		wantTargets := []string{
			`"error":null,"target":{"id":"CVE-2026-111497","evaluated":true,"records":[{"advisory_id":"CVE-2026-111497",` +
				`"cve_ids":["CVE-2026-111497"],"disposition":"affected","reason":null,"fixed_version":"24.22.1","fix_major":"same",` +
				`"fix_ecosystem":null,"priority":"other"}]}}`,
			`"message":"` + itemErrorMessages["invalid_form"] + `"},"target":{"id":"CVE-2026-111497","evaluated":false,"records":[]}}`,
		}
		for i, want := range wantTargets {
			if s := jsonOf(t, got.Results[i]); !strings.HasSuffix(s, want) {
				t.Errorf("item %d JSON =\n%s\nwant it to end\n%s", i, s, want)
			}
		}
	})
}

// TestEvaluateItemOverLimitGroupsNoRows checks that an item over its row limit,
// by its keys' total or by a key's overflow flag, is answered
// too_many_candidates before any row is grouped by advisory. A request of many
// such items (300 kernel versions over the per-key limit) otherwise allocated
// gigabytes for rows that are never evaluated. It does not run in parallel,
// because testing.AllocsPerRun counts every allocation in the process.
func TestEvaluateItemOverLimitGroupsNoRows(t *testing.T) { //nolint:paralleltest // AllocsPerRun counts the whole process
	items := parseItems(widgetItem)
	rows := make([]CPERow, 20000)
	for i := range rows {
		rows[i] = cpeAt(fmt.Sprintf("CVE-2026-%06d", i), widgetCPE, "2.0", "3.0")
	}
	_, uses := keysWithUses(items)
	feeds := feedsWith(true)

	overTotal := rowsFor(t, items).cpes("acme", "widget", rows...)
	overflowed := rowsFor(t, items).cpes("acme", "widget", rows[:50]...)
	overflowed.data.CPEs[overflowed.cpeKeys("acme", "widget")[0]].Overflow = true

	for name, c := range map[string]struct {
		data   Candidates
		limits Limits
	}{
		"rows over the item limit": {overTotal.data, Limits{ItemRows: 100, AdvisoryRanges: 1000}},
		"a key over its limit":     {overflowed.data, Limits{ItemRows: 1 << 30, AdvisoryRanges: 1000}},
	} {
		// A target does not change this: the item's rows are still not grouped,
		// and its block says so.
		for _, target := range []string{"", "CVE-2026-000001"} {
			m := newWorkMeter(context.Background())
			res := evaluateItem(m, items[0], uses[0], c.data, feeds, nil, c.limits, DefaultEPSSThreshold, target)
			if res.Reason == nil || *res.Reason != ReasonTooManyCandidates {
				t.Fatalf("%s, target %q: status %s, reason %v; want too_many_candidates", name, target, res.Status, res.Reason)
			}
			if target != "" && !reflect.DeepEqual(res.Target, &Target{ID: target, Records: []TargetRecord{}}) {
				t.Errorf("%s: target = %s, want not evaluated with no record", name, jsonOf(t, res.Target))
			}
			allocs := testing.AllocsPerRun(5, func() {
				evaluateItem(m, items[0], uses[0], c.data, feeds, nil, c.limits, DefaultEPSSThreshold, target)
			})
			if allocs > 50 {
				t.Errorf("%s, target %q: %.0f allocations per answer, want a few, however many rows its keys hold", name, target, allocs)
			}
		}
	}
}
