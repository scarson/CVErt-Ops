// ABOUTME: Tests the fix-status view of one CVE built from its OSV rows, Red Hat enrichment and first-seen rows:
// ABOUTME: statuses, release order, fix dates and their sources, days unfixed, sub-streams and unreadable sources.
package fixstatus

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/scarson/cvert-ops/internal/feed"
)

const testCVE = "CVE-2026-1234"

// testPublished is the CVE's date_published; testNow is 30.5 days later.
var (
	testPublished = mustTime("2026-10-01T00:00:00Z")
	testNow       = mustTime("2026-10-31T12:00:00Z")
)

func mustTime(s string) time.Time {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		panic(err)
	}
	return t
}

func timep(s string) *time.Time {
	t := mustTime(s)
	return &t
}

func strp(s string) *string { return &s }

func intp(n int) *int { return &n }

func srcp(s DateSource) *DateSource { return &s }

// osvPatch returns a cve_sources row holding patch as its normalized_json.
func osvPatch(t *testing.T, patch feed.CanonicalPatch) SourceRow {
	t.Helper()
	b, err := json.Marshal(patch)
	if err != nil {
		t.Fatalf("marshal patch: %v", err)
	}
	return SourceRow{SourceID: patch.SourceID, NormalizedJSON: b}
}

// osvRow returns a live OSV row for an advisory published at published ("" for none).
func osvRow(t *testing.T, sourceID, published string, pkgs ...feed.AffectedPackage) SourceRow {
	t.Helper()
	p := feed.CanonicalPatch{CVEID: testCVE, SourceID: sourceID, AffectedPackages: pkgs}
	if published != "" {
		p.DatePublished = timep(published)
	}
	return osvPatch(t, p)
}

func fixedRange(eco, name, fixed string) feed.AffectedPackage {
	return feed.AffectedPackage{Ecosystem: eco, PackageName: name, RangeType: "ECOSYSTEM", Introduced: "0", Fixed: fixed}
}

func lastAffectedRange(eco, name, lastAffected string) feed.AffectedPackage {
	return feed.AffectedPackage{Ecosystem: eco, PackageName: name, RangeType: "ECOSYSTEM", Introduced: "0", LastAffected: lastAffected}
}

func openRange(eco, name string) feed.AffectedPackage {
	return feed.AffectedPackage{Ecosystem: eco, PackageName: name, RangeType: "ECOSYSTEM", Introduced: "0"}
}

// redHatJSON returns a Red Hat cve_vendor_enrichment.enrichment value in the
// shape the Red Hat adapter stores.
func redHatJSON(t *testing.T, releases, states []map[string]string) []byte {
	t.Helper()
	m := map[string]any{}
	if releases != nil {
		m["affected_release"] = releases
	}
	if states != nil {
		m["package_state"] = states
	}
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatalf("marshal enrichment: %v", err)
	}
	return b
}

func rhRelease(cpe, pkg, advisory, releaseDate string) map[string]string {
	m := map[string]string{"product_name": "Red Hat Enterprise Linux", "advisory": advisory, "cpe": cpe, "package": pkg}
	if releaseDate != "" {
		m["release_date"] = releaseDate
	}
	return m
}

func rhState(cpe, pkg, fixState string) map[string]string {
	return map[string]string{"product_name": "Red Hat Enterprise Linux", "fix_state": fixState, "cpe": cpe, "package_name": pkg}
}

// withProduct sets an rhRelease or rhState entry's product_name; "" removes it.
func withProduct(product string, entry map[string]string) map[string]string {
	delete(entry, "product_name")
	if product != "" {
		entry["product_name"] = product
	}
	return entry
}

// osvFixed and osvUnfixed return OSV entries of a distro whose OSV records name
// source packages (Debian, Ubuntu, Alpine); unknownKind changes the kind for
// other distros.
func osvFixed(name, fixed string, at *time.Time, src DateSource, ids ...string) Package {
	return Package{Name: name, PackageKind: PackageKindSource, Source: SourceOSV, Status: StatusFixed,
		FixedVersion: strp(fixed), FixedAt: at, FixedAtSource: srcp(src), AdvisoryIDs: append([]string{}, ids...)}
}

func osvUnfixed(name string, status Status, ids ...string) Package {
	return Package{Name: name, PackageKind: PackageKindSource, Source: SourceOSV, Status: status, AdvisoryIDs: append([]string{}, ids...)}
}

// unknownKind returns p with package kind unknown.
func unknownKind(p Package) Package {
	p.PackageKind = PackageKindUnknown
	return p
}

func rhFixed(name, fixed string, at *time.Time, src DateSource, ids ...string) Package {
	return Package{Name: name, PackageKind: PackageKindSource, Source: SourceRedHat, Status: StatusFixed,
		FixedVersion: strp(fixed), FixedAt: at, FixedAtSource: srcp(src), AdvisoryIDs: append([]string{}, ids...)}
}

// rhFixedNoVersion is a Red Hat fix whose package names no version. Such a
// package is not a NEVRA, so its kind is unknown.
func rhFixedNoVersion(name string, at *time.Time, src DateSource, ids ...string) Package {
	p := rhFixed(name, "", at, src, ids...)
	p.FixedVersion = nil
	p.PackageKind = PackageKindUnknown
	return p
}

func rhStatePkg(name string, status Status) Package {
	return Package{Name: name, PackageKind: PackageKindSource, Source: SourceRedHat, Status: status, AdvisoryIDs: []string{}}
}

func release(eco string, status Status, fixesOnly bool, days *int, pkgs ...Package) Release {
	dist, rel := splitEcosystem(eco)
	return Release{Distribution: dist, Release: rel, Ecosystem: eco, Status: status, ListsFixesOnly: fixesOnly, Packages: pkgs, DaysUnfixed: days}
}

func baseInput() Input {
	return Input{CVEID: testCVE, CVEStatus: strp("published"), Published: &testPublished}
}

// assertResponse compares the whole response and prints both as JSON on a mismatch.
func assertResponse(t *testing.T, got, want Response) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		g, _ := json.MarshalIndent(got, "", "  ")
		w, _ := json.MarshalIndent(want, "", "  ")
		t.Errorf("response mismatch\n got: %s\nwant: %s", g, w)
	}
}

func TestAssemble(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		input func(t *testing.T) Input
		// releases, unavailable and unparsed are the expected fields; the CVE
		// fields of the response are checked against the input in every case.
		releases    []Release
		unavailable []string
		unparsed    []string
	}{
		{
			name: "fix advisory gives a fixed release dated by the advisory",
			input: func(t *testing.T) Input {
				in := baseInput()
				in.OSVSources = []SourceRow{osvRow(t, "DSA-5800-1", "2026-10-04T00:00:00Z", fixedRange("Debian:12", "openssl", "3.0.15-1~deb12u1"))}
				return in
			},
			releases: []Release{release("Debian:12", StatusFixed, false, nil,
				osvFixed("openssl", "3.0.15-1~deb12u1", timep("2026-10-04T00:00:00Z"), DateSourceDistributionAdvisory, "DSA-5800-1"))},
		},
		{
			name: "last affected without fixed gives fixed_version_unknown",
			input: func(t *testing.T) Input {
				in := baseInput()
				in.OSVSources = []SourceRow{osvRow(t, "DEBIAN-CVE-2026-1234", "2026-10-01T00:00:00Z", lastAffectedRange("Debian:11", "openssl", "1.1.1w-0+deb11u1"))}
				return in
			},
			releases: []Release{release("Debian:11", StatusFixedVersionUnknown, false, nil,
				osvUnfixed("openssl", StatusFixedVersionUnknown, "DEBIAN-CVE-2026-1234"))},
		},
		{
			name: "range with neither fixed nor last affected gives affected_no_fix and days unfixed",
			input: func(t *testing.T) Input {
				in := baseInput()
				in.OSVSources = []SourceRow{osvRow(t, "UBUNTU-CVE-2026-1234", "2026-10-01T00:00:00Z", openRange("Ubuntu:24.04:LTS", "openssl"))}
				return in
			},
			releases: []Release{release("Ubuntu:24.04:LTS", StatusAffectedNoFix, false, intp(30),
				osvUnfixed("openssl", StatusAffectedNoFix, "UBUNTU-CVE-2026-1234"))},
		},
		{
			// The OSV adapter stores a range it could not read as a row with no bounds.
			name: "range with no bounds gives fixed_version_unknown, in a fixes-only distribution too",
			input: func(t *testing.T) Input {
				in := baseInput()
				unread := func(eco string) feed.AffectedPackage {
					return feed.AffectedPackage{Ecosystem: eco, PackageName: "openssl", RangeType: "VERSIONS"}
				}
				in.OSVSources = []SourceRow{osvRow(t, "UBUNTU-CVE-2026-1234", "2026-10-01T00:00:00Z",
					unread("Alpine:v3.20"), unread("Debian:12"), unread("Ubuntu:24.04:LTS"))}
				return in
			},
			releases: []Release{
				release("Alpine:v3.20", StatusFixedVersionUnknown, true, nil, osvUnfixed("openssl", StatusFixedVersionUnknown, "UBUNTU-CVE-2026-1234")),
				release("Debian:12", StatusFixedVersionUnknown, false, nil, osvUnfixed("openssl", StatusFixedVersionUnknown, "UBUNTU-CVE-2026-1234")),
				release("Ubuntu:24.04:LTS", StatusFixedVersionUnknown, false, nil, osvUnfixed("openssl", StatusFixedVersionUnknown, "UBUNTU-CVE-2026-1234")),
			},
		},
		{
			name: "an entry the merge does not store as sent gives no entry and names its source",
			input: func(t *testing.T) Input {
				in := baseInput()
				in.OSVSources = []SourceRow{osvRow(t, "DEBIAN-CVE-2026-1234", "2026-10-01T00:00:00Z",
					fixedRange("Debian:"+strings.Repeat("1", 5000), "openssl", "3.0.15-1"),
					fixedRange("Debian:12", strings.Repeat("a", 5000), "3.0.15-1"),
					fixedRange("Debian:12", "openssl", "3.0.15-1~deb12u1"))}
				return in
			},
			releases: []Release{
				release("Debian:12", StatusFixed, false, nil,
					osvFixed("openssl", "3.0.15-1~deb12u1", nil, DateSourceUnknown, "DEBIAN-CVE-2026-1234")),
			},
			unavailable: []string{"osv"},
			unparsed:    []string{"DEBIAN-CVE-2026-1234"},
		},
		{
			name: "release status is the worst of its packages",
			input: func(t *testing.T) Input {
				in := baseInput()
				in.OSVSources = []SourceRow{
					osvRow(t, "DSA-5800-1", "2026-10-04T00:00:00Z", fixedRange("Debian:12", "openssl", "3.0.15-1~deb12u1")),
					osvRow(t, "DEBIAN-CVE-2026-1234", "2026-10-01T00:00:00Z",
						fixedRange("Debian:12", "openssl", "3.0.15-1~deb12u1"),
						lastAffectedRange("Debian:12", "libssl-doc", "3.0.14-1"),
						openRange("Debian:13", "openssl"),
						fixedRange("Debian:13", "libcrypto", "3.5.1-1")),
				}
				return in
			},
			releases: []Release{
				release("Debian:12", StatusFixedVersionUnknown, false, nil,
					osvUnfixed("libssl-doc", StatusFixedVersionUnknown, "DEBIAN-CVE-2026-1234"),
					osvFixed("openssl", "3.0.15-1~deb12u1", timep("2026-10-04T00:00:00Z"), DateSourceDistributionAdvisory, "DEBIAN-CVE-2026-1234", "DSA-5800-1")),
				release("Debian:13", StatusAffectedNoFix, false, intp(30),
					osvFixed("libcrypto", "3.5.1-1", nil, DateSourceUnknown, "DEBIAN-CVE-2026-1234"),
					osvUnfixed("openssl", StatusAffectedNoFix, "DEBIAN-CVE-2026-1234")),
			},
		},
		{
			name: "earliest fix advisory dates the fix and a tracker record's earlier date is never used",
			input: func(t *testing.T) Input {
				in := baseInput()
				r := fixedRange("Debian:12", "openssl", "3.0.15-1~deb12u1")
				in.OSVSources = []SourceRow{
					osvRow(t, "DSA-5801-1", "2026-10-06T00:00:00Z", r),
					osvRow(t, "DEBIAN-CVE-2026-1234", "2026-09-20T00:00:00Z", r),
					osvRow(t, "DSA-5800-1", "2026-10-04T00:00:00Z", r),
					osvRow(t, testCVE, "2026-09-19T00:00:00Z", r),
				}
				in.FirstSeen = []FirstSeenRow{{Ecosystem: "Debian:12", PackageName: "openssl", FixedVersion: "3.0.15-1~deb12u1", FirstSeenAt: timep("2026-10-02T00:00:00Z")}}
				return in
			},
			releases: []Release{release("Debian:12", StatusFixed, false, nil,
				osvFixed("openssl", "3.0.15-1~deb12u1", timep("2026-10-04T00:00:00Z"), DateSourceDistributionAdvisory,
					testCVE, "DEBIAN-CVE-2026-1234", "DSA-5800-1", "DSA-5801-1"))},
		},
		{
			name: "fix from a tracker record only is dated by first seen, never by the tracker's published date",
			input: func(t *testing.T) Input {
				in := baseInput()
				in.OSVSources = []SourceRow{osvRow(t, "DEBIAN-CVE-2026-1234", "2026-10-01T00:00:00Z", fixedRange("Debian:12", "OpenSSL", "3.0.15-1~deb12u1"))}
				in.FirstSeen = []FirstSeenRow{
					// Matches: package names fold to lower case.
					{Ecosystem: "Debian:12", PackageName: "openssl", FixedVersion: "3.0.15-1~deb12u1", FirstSeenAt: timep("2026-10-09T00:00:00Z")},
					// The same fix seen under the tracker ID later: the earliest wins.
					{Ecosystem: "Debian:12", PackageName: "OpenSSL", FixedVersion: "3.0.15-1~deb12u1", FirstSeenAt: timep("2026-10-12T00:00:00Z")},
					// Other ecosystem, package or fixed version: no match.
					{Ecosystem: "Debian:11", PackageName: "openssl", FixedVersion: "3.0.15-1~deb12u1", FirstSeenAt: timep("2026-10-03T00:00:00Z")},
					{Ecosystem: "Debian:12", PackageName: "libssl3", FixedVersion: "3.0.15-1~deb12u1", FirstSeenAt: timep("2026-10-03T00:00:00Z")},
					{Ecosystem: "Debian:12", PackageName: "openssl", FixedVersion: "3.0.14-1~deb12u1", FirstSeenAt: nil},
				}
				return in
			},
			releases: []Release{release("Debian:12", StatusFixed, false, nil,
				osvFixed("OpenSSL", "3.0.15-1~deb12u1", timep("2026-10-09T00:00:00Z"), DateSourceFirstSeen, "DEBIAN-CVE-2026-1234"))},
		},
		{
			name: "a matching first-seen row with no date means the fix predates tracking",
			input: func(t *testing.T) Input {
				in := baseInput()
				in.OSVSources = []SourceRow{osvRow(t, "UBUNTU-CVE-2026-1234", "2026-10-01T00:00:00Z", fixedRange("Ubuntu:22.04:LTS", "openssl", "3.0.2-0ubuntu1.18"))}
				in.FirstSeen = []FirstSeenRow{
					{Ecosystem: "Ubuntu:22.04:LTS", PackageName: "openssl", FixedVersion: "3.0.2-0ubuntu1.18", FirstSeenAt: timep("2026-10-09T00:00:00Z")},
					{Ecosystem: "Ubuntu:22.04:LTS", PackageName: "openssl", FixedVersion: "3.0.2-0ubuntu1.18", FirstSeenAt: nil},
				}
				return in
			},
			releases: []Release{release("Ubuntu:22.04:LTS", StatusFixed, false, nil,
				osvFixed("openssl", "3.0.2-0ubuntu1.18", nil, DateSourceUnknown, "UBUNTU-CVE-2026-1234"))},
		},
		{
			name: "fix with no advisory and no first-seen row has an unknown date",
			input: func(t *testing.T) Input {
				in := baseInput()
				in.OSVSources = []SourceRow{osvRow(t, "ALPINE-CVE-2026-1234", "2026-10-01T00:00:00Z", fixedRange("Alpine:v3.20", "openssl", "3.3.2-r1"))}
				return in
			},
			releases: []Release{release("Alpine:v3.20", StatusFixed, true, nil,
				osvFixed("openssl", "3.3.2-r1", nil, DateSourceUnknown, "ALPINE-CVE-2026-1234"))},
		},
		{
			name: "fix advisory without a published date falls back to first seen",
			input: func(t *testing.T) Input {
				in := baseInput()
				in.OSVSources = []SourceRow{osvRow(t, "USN-7000-1", "", fixedRange("Ubuntu:24.04:LTS", "openssl", "3.0.13-0ubuntu3.4"))}
				in.FirstSeen = []FirstSeenRow{{Ecosystem: "Ubuntu:24.04:LTS", PackageName: "openssl", FixedVersion: "3.0.13-0ubuntu3.4", FirstSeenAt: timep("2026-10-09T00:00:00Z")}}
				return in
			},
			releases: []Release{release("Ubuntu:24.04:LTS", StatusFixed, false, nil,
				osvFixed("openssl", "3.0.13-0ubuntu3.4", timep("2026-10-09T00:00:00Z"), DateSourceFirstSeen, "USN-7000-1"))},
		},
		{
			name: "Ubuntu Pro and its sub-streams are releases of their own",
			input: func(t *testing.T) Input {
				in := baseInput()
				in.OSVSources = []SourceRow{osvRow(t, "USN-7000-1", "2026-10-05T00:00:00Z",
					fixedRange("Ubuntu:22.04:LTS", "openssl", "3.0.2-0ubuntu1.18"),
					fixedRange("Ubuntu:Pro:22.04:LTS", "openssl", "3.0.2-0ubuntu1.18+esm1"),
					fixedRange("Ubuntu:Pro:FIPS-updates:22.04:LTS", "openssl", "3.0.2-0ubuntu1.18+Fips1"))}
				return in
			},
			releases: []Release{
				release("Ubuntu:22.04:LTS", StatusFixed, false, nil,
					osvFixed("openssl", "3.0.2-0ubuntu1.18", timep("2026-10-05T00:00:00Z"), DateSourceDistributionAdvisory, "USN-7000-1")),
				release("Ubuntu:Pro:22.04:LTS", StatusFixed, false, nil,
					osvFixed("openssl", "3.0.2-0ubuntu1.18+esm1", timep("2026-10-05T00:00:00Z"), DateSourceDistributionAdvisory, "USN-7000-1")),
				release("Ubuntu:Pro:FIPS-updates:22.04:LTS", StatusFixed, false, nil,
					osvFixed("openssl", "3.0.2-0ubuntu1.18+Fips1", timep("2026-10-05T00:00:00Z"), DateSourceDistributionAdvisory, "USN-7000-1")),
			},
		},
		{
			name: "tracker records of every distribution contribute releases, in distribution then release order",
			input: func(t *testing.T) Input {
				in := baseInput()
				in.OSVSources = []SourceRow{
					osvRow(t, "UBUNTU-CVE-2026-1234", "2026-10-01T00:00:00Z", openRange("Ubuntu:24.04:LTS", "openssl")),
					osvRow(t, "DEBIAN-CVE-2026-1234", "2026-10-01T00:00:00Z", openRange("Debian:13", "openssl"), lastAffectedRange("Debian:12", "openssl", "3.0.14-1~deb12u1")),
					osvRow(t, "ALPINE-CVE-2026-1234", "2026-10-01T00:00:00Z", fixedRange("Alpine:v3.20", "openssl", "3.3.2-r1")),
				}
				return in
			},
			releases: []Release{
				release("Alpine:v3.20", StatusFixed, true, nil, osvFixed("openssl", "3.3.2-r1", nil, DateSourceUnknown, "ALPINE-CVE-2026-1234")),
				release("Debian:12", StatusFixedVersionUnknown, false, nil, osvUnfixed("openssl", StatusFixedVersionUnknown, "DEBIAN-CVE-2026-1234")),
				release("Debian:13", StatusAffectedNoFix, false, intp(30), osvUnfixed("openssl", StatusAffectedNoFix, "DEBIAN-CVE-2026-1234")),
				release("Ubuntu:24.04:LTS", StatusAffectedNoFix, false, intp(30), osvUnfixed("openssl", StatusAffectedNoFix, "UBUNTU-CVE-2026-1234")),
			},
		},
		{
			name: "ranges of one fix in several rows and spellings make one entry",
			input: func(t *testing.T) Input {
				in := baseInput()
				in.OSVSources = []SourceRow{
					osvRow(t, "DEBIAN-CVE-2026-1234", "2026-10-01T00:00:00Z",
						fixedRange("Debian:12", "openssl", "3.0.15-1~deb12u1"),
						feed.AffectedPackage{Ecosystem: "Debian:12", PackageName: "openssl", Introduced: "3.0.0", Fixed: "3.0.15-1~deb12u1"}),
					osvRow(t, "DSA-5800-1", "2026-10-04T00:00:00Z", fixedRange("Debian:12", "OpenSSL", "3.0.15-1~deb12u1")),
				}
				return in
			},
			releases: []Release{release("Debian:12", StatusFixed, false, nil,
				osvFixed("OpenSSL", "3.0.15-1~deb12u1", timep("2026-10-04T00:00:00Z"), DateSourceDistributionAdvisory, "DEBIAN-CVE-2026-1234", "DSA-5800-1"))},
		},
		{
			// A GIT range's fixed value is a source commit, not a shipped package
			// version, and an open GIT range says nothing about packages.
			name: "GIT ranges give no entry",
			input: func(t *testing.T) Input {
				in := baseInput()
				in.OSVSources = []SourceRow{osvRow(t, "DEBIAN-CVE-2026-1234", "2026-10-01T00:00:00Z",
					fixedRange("Debian:12", "linux", "6.1.159-1"),
					feed.AffectedPackage{Ecosystem: "Debian:12", PackageName: "linux", RangeType: "GIT", Introduced: "0", Fixed: "8f2a1c9e0b7d"},
					feed.AffectedPackage{Ecosystem: "Debian:13", PackageName: "linux", RangeType: "GIT", Introduced: "0"},
					feed.AffectedPackage{Ecosystem: "Debian:13", PackageName: "linux", RangeType: "GIT", Introduced: "0", LastAffected: "8f2a1c9e0b7d"})}
				return in
			},
			releases: []Release{release("Debian:12", StatusFixed, false, nil,
				osvFixed("linux", "6.1.159-1", nil, DateSourceUnknown, "DEBIAN-CVE-2026-1234"))},
		},
		{
			name: "withdrawn OSV row contributes nothing",
			input: func(t *testing.T) Input {
				in := baseInput()
				withdrawn := feed.CanonicalPatch{CVEID: testCVE, SourceID: "DSA-5799-1", DatePublished: timep("2026-10-02T00:00:00Z"), IsWithdrawn: true,
					AffectedPackages: []feed.AffectedPackage{fixedRange("Debian:12", "openssl", "3.0.15-1~deb12u1"), fixedRange("Debian:11", "openssl", "1.1.1w-0+deb11u2")}}
				in.OSVSources = []SourceRow{
					osvPatch(t, withdrawn),
					osvRow(t, "DEBIAN-CVE-2026-1234", "2026-10-01T00:00:00Z", fixedRange("Debian:12", "openssl", "3.0.15-1~deb12u1")),
				}
				return in
			},
			releases: []Release{release("Debian:12", StatusFixed, false, nil,
				osvFixed("openssl", "3.0.15-1~deb12u1", nil, DateSourceUnknown, "DEBIAN-CVE-2026-1234"))},
		},
		{
			name: "ecosystems that are not distributions are ignored",
			input: func(t *testing.T) Input {
				in := baseInput()
				in.OSVSources = []SourceRow{osvRow(t, "GHSA-xxxx-yyyy-zzzz", "2026-10-02T00:00:00Z", fixedRange("npm", "lodash", "4.17.21"), fixedRange("PyPI", "requests", "2.32.0"))}
				return in
			},
			releases: []Release{},
		},
		{
			name: "no rows at all",
			input: func(_ *testing.T) Input {
				return baseInput()
			},
			releases: []Release{},
		},
		{
			name: "unreadable OSV row is reported and the other rows still answer",
			input: func(t *testing.T) Input {
				in := baseInput()
				in.OSVSources = []SourceRow{
					{SourceID: "DSA-5799-1", NormalizedJSON: []byte(`{"cve_id": "CVE-2026-1234", "affected_packages": [`)},
					{SourceID: "DSA-5798-1", NormalizedJSON: []byte(`not json`)},
					osvRow(t, "DSA-5800-1", "2026-10-04T00:00:00Z", fixedRange("Debian:12", "openssl", "3.0.15-1~deb12u1")),
				}
				in.RedHatEnrichment = redHatJSON(t, nil, []map[string]string{rhState("cpe:/o:redhat:enterprise_linux:9", "openssl", "Not affected")})
				return in
			},
			releases: []Release{
				release("Debian:12", StatusFixed, false, nil,
					osvFixed("openssl", "3.0.15-1~deb12u1", timep("2026-10-04T00:00:00Z"), DateSourceDistributionAdvisory, "DSA-5800-1")),
				release("Red Hat:enterprise_linux:9", StatusNotAffected, false, nil, rhStatePkg("openssl", StatusNotAffected)),
			},
			unavailable: []string{"osv"},
			unparsed:    []string{"DSA-5798-1", "DSA-5799-1"},
		},
		{
			name: "OSV row with no JSON is unreadable",
			input: func(t *testing.T) Input {
				in := baseInput()
				in.OSVSources = []SourceRow{
					{SourceID: "DSA-5797-1", NormalizedJSON: nil},
					{SourceID: "DSA-5798-1", NormalizedJSON: []byte{}},
					{SourceID: "DSA-5798-1", NormalizedJSON: []byte(`{`)},
					osvRow(t, "DSA-5800-1", "2026-10-04T00:00:00Z", fixedRange("Debian:12", "openssl", "3.0.15-1~deb12u1")),
				}
				return in
			},
			releases: []Release{release("Debian:12", StatusFixed, false, nil,
				osvFixed("openssl", "3.0.15-1~deb12u1", timep("2026-10-04T00:00:00Z"), DateSourceDistributionAdvisory, "DSA-5800-1"))},
			unavailable: []string{"osv"},
			unparsed:    []string{"DSA-5797-1", "DSA-5798-1"},
		},
		{
			name: "unreadable Red Hat enrichment is reported and OSV still answers",
			input: func(t *testing.T) Input {
				in := baseInput()
				in.OSVSources = []SourceRow{osvRow(t, "DSA-5800-1", "2026-10-04T00:00:00Z", fixedRange("Debian:12", "openssl", "3.0.15-1~deb12u1"))}
				in.RedHatEnrichment = []byte(`{"affected_release": "not a list"}`)
				return in
			},
			releases: []Release{release("Debian:12", StatusFixed, false, nil,
				osvFixed("openssl", "3.0.15-1~deb12u1", timep("2026-10-04T00:00:00Z"), DateSourceDistributionAdvisory, "DSA-5800-1"))},
			unavailable: []string{"redhat"},
		},
		{
			name: "both sources unreadable",
			input: func(_ *testing.T) Input {
				in := baseInput()
				in.OSVSources = []SourceRow{{SourceID: "DSA-5799-1", NormalizedJSON: []byte(`{`)}}
				in.RedHatEnrichment = []byte(`[`)
				return in
			},
			releases:    []Release{},
			unavailable: []string{"osv", "redhat"},
			unparsed:    []string{"DSA-5799-1"},
		},
		{
			// The row is not known to be withdrawn, so the enrichment is kept.
			name: "unreadable Red Hat source row is reported and its enrichment still answers",
			input: func(t *testing.T) Input {
				in := baseInput()
				in.RedHatSources = []SourceRow{{SourceID: testCVE, NormalizedJSON: []byte(`{`)}}
				in.RedHatEnrichment = redHatJSON(t, nil, []map[string]string{rhState("cpe:/o:redhat:enterprise_linux:9", "openssl", "Not affected")})
				return in
			},
			releases:    []Release{release("Red Hat:enterprise_linux:9", StatusNotAffected, false, nil, rhStatePkg("openssl", StatusNotAffected))},
			unavailable: []string{"redhat"},
			unparsed:    []string{testCVE},
		},
		{
			// JSON null decodes into a zero value without error, which would
			// read as a live row with no data. A row must be a JSON object.
			name: "JSON null rows and enrichment are unreadable",
			input: func(t *testing.T) Input {
				in := baseInput()
				in.OSVSources = []SourceRow{
					{SourceID: "DSA-5799-1", NormalizedJSON: []byte(`null`)},
					{SourceID: "DSA-5798-1", NormalizedJSON: []byte(" null\n")},
					osvRow(t, "DSA-5800-1", "2026-10-04T00:00:00Z", fixedRange("Debian:12", "openssl", "3.0.15-1~deb12u1")),
				}
				in.RedHatSources = []SourceRow{{SourceID: testCVE, NormalizedJSON: []byte(`null`)}}
				in.RedHatEnrichment = []byte(`null`)
				return in
			},
			releases: []Release{release("Debian:12", StatusFixed, false, nil,
				osvFixed("openssl", "3.0.15-1~deb12u1", timep("2026-10-04T00:00:00Z"), DateSourceDistributionAdvisory, "DSA-5800-1"))},
			unavailable: []string{"osv", "redhat"},
			unparsed:    []string{testCVE, "DSA-5798-1", "DSA-5799-1"},
		},
		{
			// A null Red Hat source row is not known to be withdrawn, so a
			// readable enrichment still answers.
			name: "JSON null Red Hat source row is reported and its enrichment still answers",
			input: func(t *testing.T) Input {
				in := baseInput()
				in.RedHatSources = []SourceRow{
					osvPatch(t, feed.CanonicalPatch{CVEID: testCVE, SourceID: testCVE, IsWithdrawn: true}),
					{SourceID: "CVE-2026-9999", NormalizedJSON: []byte(`null`)},
				}
				in.RedHatEnrichment = redHatJSON(t, nil, []map[string]string{rhState("cpe:/o:redhat:enterprise_linux:9", "openssl", "Not affected")})
				return in
			},
			releases:    []Release{release("Red Hat:enterprise_linux:9", StatusNotAffected, false, nil, rhStatePkg("openssl", StatusNotAffected))},
			unavailable: []string{"redhat"},
			unparsed:    []string{"CVE-2026-9999"},
		},
		{
			name: "unreadable rows of both sources and an unreadable enrichment are each reported once",
			input: func(_ *testing.T) Input {
				in := baseInput()
				in.OSVSources = []SourceRow{{SourceID: testCVE, NormalizedJSON: []byte(`{`)}, {SourceID: "DSA-5799-1", NormalizedJSON: nil}}
				in.RedHatSources = []SourceRow{{SourceID: testCVE, NormalizedJSON: []byte(`[`)}}
				in.RedHatEnrichment = []byte(`[`)
				return in
			},
			releases:    []Release{},
			unavailable: []string{"osv", "redhat"},
			unparsed:    []string{testCVE, "DSA-5799-1"},
		},
		{
			name: "Red Hat entries are dropped when every Red Hat source row is withdrawn",
			input: func(t *testing.T) Input {
				in := baseInput()
				in.OSVSources = []SourceRow{osvRow(t, "DSA-5800-1", "2026-10-04T00:00:00Z", fixedRange("Debian:12", "openssl", "3.0.15-1~deb12u1"))}
				in.RedHatSources = []SourceRow{osvPatch(t, feed.CanonicalPatch{CVEID: testCVE, SourceID: testCVE, IsWithdrawn: true})}
				in.RedHatEnrichment = redHatJSON(t, nil, []map[string]string{rhState("cpe:/o:redhat:enterprise_linux:9", "openssl", "Affected")})
				return in
			},
			releases: []Release{release("Debian:12", StatusFixed, false, nil,
				osvFixed("openssl", "3.0.15-1~deb12u1", timep("2026-10-04T00:00:00Z"), DateSourceDistributionAdvisory, "DSA-5800-1"))},
		},
		{
			name: "OSV and Red Hat entries for one package name stay separate",
			input: func(t *testing.T) Input {
				in := baseInput()
				in.OSVSources = []SourceRow{osvRow(t, "RHSA-2026:1001", "2026-10-07T00:00:00Z", fixedRange("Red Hat:enterprise_linux:9::baseos", "openssl", "1:3.0.7-27.el9"))}
				in.RedHatEnrichment = redHatJSON(t, []map[string]string{
					rhRelease("cpe:/a:redhat:enterprise_linux:9::baseos", "openssl-1:3.0.7-27.el9", "RHSA-2026:1001", "2026-10-06T00:00:00Z"),
				}, nil)
				return in
			},
			releases: []Release{release("Red Hat:enterprise_linux:9::baseos", StatusFixed, false, nil,
				unknownKind(osvFixed("openssl", "1:3.0.7-27.el9", timep("2026-10-07T00:00:00Z"), DateSourceDistributionAdvisory, "RHSA-2026:1001")),
				rhFixed("openssl", "1:3.0.7-27.el9", timep("2026-10-06T00:00:00Z"), DateSourceDistributionAdvisory, "RHSA-2026:1001"))},
		},
		{
			// The Red Hat Security Data API lists unfixed and not affected states,
			// so only a release without its entries lists fixes only.
			name: "a release lists fixes only unless it has Red Hat Security Data API entries",
			input: func(t *testing.T) Input {
				in := baseInput()
				in.OSVSources = []SourceRow{osvRow(t, "RHSA-2026:1001", "2026-10-07T00:00:00Z",
					fixedRange("Red Hat:enterprise_linux:9::baseos", "openssl", "1:3.0.7-27.el9"),
					fixedRange("Red Hat:enterprise_linux:9::appstream", "nodejs", "1:20.18.1-1.el9"))}
				in.RedHatEnrichment = redHatJSON(t, nil, []map[string]string{
					rhState("cpe:/o:redhat:enterprise_linux:9::baseos", "kernel", "Not affected"),
					rhState("cpe:/o:redhat:enterprise_linux:9", "openssl", "Not affected"),
				})
				return in
			},
			releases: []Release{
				release("Red Hat:enterprise_linux:9", StatusNotAffected, false, nil, rhStatePkg("openssl", StatusNotAffected)),
				release("Red Hat:enterprise_linux:9::appstream", StatusFixed, true, nil,
					unknownKind(osvFixed("nodejs", "1:20.18.1-1.el9", timep("2026-10-07T00:00:00Z"), DateSourceDistributionAdvisory, "RHSA-2026:1001"))),
				release("Red Hat:enterprise_linux:9::baseos", StatusFixed, false, nil,
					rhStatePkg("kernel", StatusNotAffected),
					unknownKind(osvFixed("openssl", "1:3.0.7-27.el9", timep("2026-10-07T00:00:00Z"), DateSourceDistributionAdvisory, "RHSA-2026:1001"))),
			},
		},
		{
			name: "Red Hat release date dates the fix whatever the advisory type, earliest first",
			input: func(t *testing.T) Input {
				in := baseInput()
				in.RedHatEnrichment = redHatJSON(t, []map[string]string{
					rhRelease("cpe:/a:redhat:enterprise_linux:8", "webkit2gtk3-0:2.50.4-1.el8_10", "RHBA-2026:2002", "2026-10-08T00:00:00Z"),
					rhRelease("cpe:/a:redhat:enterprise_linux:8", "webkit2gtk3-0:2.50.4-1.el8_10", "RHSA-2026:2001", "2026-10-09T00:00:00Z"),
				}, nil)
				return in
			},
			releases: []Release{release("Red Hat:enterprise_linux:8", StatusFixed, false, nil,
				rhFixed("webkit2gtk3", "0:2.50.4-1.el8_10", timep("2026-10-08T00:00:00Z"), DateSourceDistributionAdvisory, "RHBA-2026:2002", "RHSA-2026:2001"))},
		},
		{
			name: "Red Hat release_date without a time or with an offset dates the fix in UTC",
			input: func(t *testing.T) Input {
				in := baseInput()
				in.RedHatEnrichment = redHatJSON(t, []map[string]string{
					rhRelease("cpe:/a:redhat:enterprise_linux:8", "webkit2gtk3-0:2.50.4-1.el8_10", "RHSA-2025:2001", "2025-12-24"),
					rhRelease("cpe:/a:redhat:enterprise_linux:9", "webkit2gtk3-0:2.50.4-1.el9_7", "RHSA-2026:2003", "2026-10-08T02:00:00+02:00"),
				}, nil)
				return in
			},
			releases: []Release{
				release("Red Hat:enterprise_linux:8", StatusFixed, false, nil,
					rhFixed("webkit2gtk3", "0:2.50.4-1.el8_10", timep("2025-12-24T00:00:00Z"), DateSourceDistributionAdvisory, "RHSA-2025:2001")),
				release("Red Hat:enterprise_linux:9", StatusFixed, false, nil,
					rhFixed("webkit2gtk3", "0:2.50.4-1.el9_7", timep("2026-10-08T00:00:00Z"), DateSourceDistributionAdvisory, "RHSA-2026:2003")),
			},
		},
		{
			name: "Red Hat release without release_date is dated by first seen or unknown",
			input: func(t *testing.T) Input {
				in := baseInput()
				in.RedHatEnrichment = redHatJSON(t, []map[string]string{
					rhRelease("cpe:/a:redhat:enterprise_linux:8", "webkit2gtk3-0:2.50.4-1.el8_10", "RHSA-2026:2001", ""),
					rhRelease("cpe:/a:redhat:enterprise_linux:9", "webkit2gtk3-0:2.50.4-1.el9_7", "RHSA-2026:2003", ""),
					// A date that does not parse counts as no date.
					rhRelease("cpe:/a:redhat:rhel_eus:9.4", "webkit2gtk3-0:2.50.4-1.el9_4", "RHSA-2026:2004", "18 December 2025"),
				}, nil)
				in.FirstSeen = []FirstSeenRow{{Ecosystem: "Red Hat:enterprise_linux:8", PackageName: "webkit2gtk3", FixedVersion: "0:2.50.4-1.el8_10", FirstSeenAt: timep("2026-10-10T00:00:00Z")}}
				return in
			},
			releases: []Release{
				release("Red Hat:enterprise_linux:8", StatusFixed, false, nil,
					rhFixed("webkit2gtk3", "0:2.50.4-1.el8_10", timep("2026-10-10T00:00:00Z"), DateSourceFirstSeen, "RHSA-2026:2001")),
				release("Red Hat:enterprise_linux:9", StatusFixed, false, nil,
					rhFixed("webkit2gtk3", "0:2.50.4-1.el9_7", nil, DateSourceUnknown, "RHSA-2026:2003")),
				release("Red Hat:rhel_eus:9.4", StatusFixed, false, nil,
					rhFixed("webkit2gtk3", "0:2.50.4-1.el9_4", nil, DateSourceUnknown, "RHSA-2026:2004")),
			},
		},
		{
			name: "Red Hat package states, worst first, with a fix in the same release",
			input: func(t *testing.T) Input {
				in := baseInput()
				in.RedHatEnrichment = redHatJSON(t,
					[]map[string]string{rhRelease("cpe:/a:redhat:enterprise_linux:9", "firefox-0:128.5.0-1.el9_5", "RHSA-2026:3001", "2026-10-03T00:00:00Z")},
					[]map[string]string{
						rhState("cpe:/o:redhat:enterprise_linux:9", "thunderbird", "Fix deferred"),
						rhState("cpe:/o:redhat:enterprise_linux:9", "thunderbird", "Fix deferred"),
						rhState("cpe:/o:redhat:enterprise_linux:7", "firefox", "Out of support scope"),
						rhState("cpe:/o:redhat:enterprise_linux:7", "thunderbird", "Will not fix"),
						rhState("cpe:/o:redhat:enterprise_linux:8", "firefox", "Under investigation"),
						rhState("cpe:/o:redhat:enterprise_linux:8", "kernel", "Not affected"),
						rhState("cpe:/o:redhat:enterprise_linux:10", "firefox", "Affected"),
						rhState("cpe:/o:redhat:enterprise_linux:10", "kernel", "A state Red Hat has not sent before"),
					})
				return in
			},
			releases: []Release{
				release("Red Hat:enterprise_linux:10", StatusAffectedNoFix, false, intp(30),
					rhStatePkg("firefox", StatusAffectedNoFix), rhStatePkg("kernel", StatusAffectedNoFix)),
				release("Red Hat:enterprise_linux:7", StatusWillNotFix, false, nil,
					rhStatePkg("firefox", StatusOutOfSupport), rhStatePkg("thunderbird", StatusWillNotFix)),
				release("Red Hat:enterprise_linux:8", StatusUnderInvestigation, false, intp(30),
					rhStatePkg("firefox", StatusUnderInvestigation), rhStatePkg("kernel", StatusNotAffected)),
				release("Red Hat:enterprise_linux:9", StatusFixDeferred, false, intp(30),
					rhFixed("firefox", "0:128.5.0-1.el9_5", timep("2026-10-03T00:00:00Z"), DateSourceDistributionAdvisory, "RHSA-2026:3001"),
					rhStatePkg("thunderbird", StatusFixDeferred)),
			},
		},
		{
			name: "Red Hat release only out of support is not counted as unfixed days",
			input: func(t *testing.T) Input {
				in := baseInput()
				in.RedHatEnrichment = redHatJSON(t, nil, []map[string]string{rhState("cpe:/o:redhat:rhel_els:7", "firefox", "Out of support scope")})
				return in
			},
			releases: []Release{release("Red Hat:rhel_els:7", StatusOutOfSupport, false, nil, rhStatePkg("firefox", StatusOutOfSupport))},
		},
		{
			name: "Red Hat entries with neither a Red Hat CPE nor a product name are skipped",
			input: func(t *testing.T) Input {
				in := baseInput()
				in.RedHatEnrichment = redHatJSON(t,
					[]map[string]string{withProduct("", rhRelease("cpe:/a:fedoraproject:fedora:40", "firefox-0:128.5.0-1.fc40", "FEDORA-2026-1", "2026-10-03T00:00:00Z"))},
					[]map[string]string{
						withProduct("", rhState("", "firefox", "Affected")),
						withProduct("", rhState("cpe:/o:redhat:", "firefox", "Affected")),
						rhState("cpe:/o:redhat:enterprise_linux:9", "firefox", "Affected"),
					})
				return in
			},
			releases: []Release{release("Red Hat:enterprise_linux:9", StatusAffectedNoFix, false, intp(30), rhStatePkg("firefox", StatusAffectedNoFix))},
		},
		{
			// The Red Hat CPE wins when there is one; without one, the product
			// name names the release.
			name: "Red Hat entries without a Red Hat CPE are put under their product name",
			input: func(t *testing.T) Input {
				in := baseInput()
				in.RedHatEnrichment = redHatJSON(t,
					[]map[string]string{
						withProduct("Red Hat Quay 3.12", rhRelease("", "quay/quay-rhel8@sha256:0123abcd", "RHSA-2026:4942", "2026-03-18T00:00:00Z")),
						withProduct("Red Hat Enterprise Linux 9", rhRelease("cpe:/a:redhat:enterprise_linux:9", "firefox-0:128.5.0-1.el9_5", "RHSA-2026:3001", "2026-10-03T00:00:00Z")),
					},
					[]map[string]string{
						withProduct("Red Hat OpenShift AI (RHOAI)", rhState("", "rhoai/odh-mlflow-rhel9", "Affected")),
						withProduct("Red Hat OpenShift AI (RHOAI)", rhState("cpe:/a:redhat:", "rhoai/odh-dashboard-rhel9", "Not affected")),
					})
				return in
			},
			releases: []Release{
				release("Red Hat:Red Hat OpenShift AI (RHOAI)", StatusAffectedNoFix, false, intp(30),
					unknownKind(rhStatePkg("rhoai/odh-dashboard-rhel9", StatusNotAffected)),
					unknownKind(rhStatePkg("rhoai/odh-mlflow-rhel9", StatusAffectedNoFix))),
				release("Red Hat:Red Hat Quay 3.12", StatusFixed, false, nil,
					unknownKind(rhFixed("quay/quay-rhel8", "sha256:0123abcd", timep("2026-03-18T00:00:00Z"), DateSourceDistributionAdvisory, "RHSA-2026:4942"))),
				release("Red Hat:enterprise_linux:9", StatusFixed, false, nil,
					rhFixed("firefox", "0:128.5.0-1.el9_5", timep("2026-10-03T00:00:00Z"), DateSourceDistributionAdvisory, "RHSA-2026:3001")),
			},
		},
		{
			// One product stays one release: the CPE-less entry takes the CPE
			// another entry gives its product name. A product name with two
			// CPEs in the record is ambiguous, so it names its own release.
			name: "Red Hat entry without a CPE takes the one CPE its product name has elsewhere in the record",
			input: func(t *testing.T) Input {
				in := baseInput()
				in.RedHatEnrichment = redHatJSON(t,
					[]map[string]string{
						withProduct("Red Hat Enterprise Linux 8", rhRelease("cpe:/a:redhat:enterprise_linux:8", "webkit2gtk3-0:2.50.4-1.el8_10", "RHSA-2025:23663", "2025-12-18T00:00:00Z")),
						withProduct("Red Hat OpenShift Container Platform 4", rhRelease("cpe:/a:redhat:openshift:4.14", "openshift4/ose-cli-rhel9:v4.14.1", "RHSA-2026:4010", "")),
						withProduct("Red Hat OpenShift Container Platform 4", rhRelease("cpe:/a:redhat:openshift:4.15", "openshift4/ose-cli-rhel9:v4.15.1", "RHSA-2026:4011", "")),
					},
					[]map[string]string{
						withProduct("Red Hat Enterprise Linux 8", rhState("", "firefox", "Affected")),
						withProduct("Red Hat OpenShift Container Platform 4", rhState("", "openshift4/ose-console-rhel9", "Affected")),
					})
				return in
			},
			releases: []Release{
				release("Red Hat:Red Hat OpenShift Container Platform 4", StatusAffectedNoFix, false, intp(30),
					unknownKind(rhStatePkg("openshift4/ose-console-rhel9", StatusAffectedNoFix))),
				release("Red Hat:enterprise_linux:8", StatusAffectedNoFix, false, intp(30),
					rhStatePkg("firefox", StatusAffectedNoFix),
					rhFixed("webkit2gtk3", "0:2.50.4-1.el8_10", timep("2025-12-18T00:00:00Z"), DateSourceDistributionAdvisory, "RHSA-2025:23663")),
				release("Red Hat:openshift:4.14", StatusFixed, false, nil,
					unknownKind(rhFixed("openshift4/ose-cli-rhel9", "v4.14.1", nil, DateSourceUnknown, "RHSA-2026:4010"))),
				release("Red Hat:openshift:4.15", StatusFixed, false, nil,
					unknownKind(rhFixed("openshift4/ose-cli-rhel9", "v4.15.1", nil, DateSourceUnknown, "RHSA-2026:4011"))),
			},
		},
		{
			// The Red Hat golden fixture of CVE-2026-27962 lists this Quay
			// container image fix.
			name: "Red Hat container image fix is fixed, named by its repository, with the digest as the version and an unknown kind",
			input: func(t *testing.T) Input {
				in := baseInput()
				in.RedHatEnrichment = redHatJSON(t, []map[string]string{
					rhRelease("cpe:/a:redhat:quay:3.12::el8",
						"quay/quay-rhel8:sha256:56bcc55b01c76a1eb7ad8b265cf9dfdd488fc62bc353e3822864a0f6c4f98ffb",
						"RHSA-2026:4942", "2026-03-18T00:00:00Z"),
				}, nil)
				return in
			},
			releases: []Release{release("Red Hat:quay:3.12::el8", StatusFixed, false, nil,
				unknownKind(rhFixed("quay/quay-rhel8", "sha256:56bcc55b01c76a1eb7ad8b265cf9dfdd488fc62bc353e3822864a0f6c4f98ffb",
					timep("2026-03-18T00:00:00Z"), DateSourceDistributionAdvisory, "RHSA-2026:4942")))},
		},
		{
			name: "Red Hat fixes whose package is neither a NEVRA nor an image are fixed with no fixed version",
			input: func(t *testing.T) Input {
				in := baseInput()
				in.RedHatEnrichment = redHatJSON(t, []map[string]string{
					rhRelease("cpe:/a:redhat:enterprise_linux:9", "kernel-5.14.0-1.el9", "RHSA-2026:4002", "2026-10-03T00:00:00Z"),
					rhRelease("cpe:/a:redhat:openshift:4.14", "openshift4/ose-cli-rhel9:", "RHSA-2026:4003", ""),
				}, nil)
				return in
			},
			releases: []Release{
				release("Red Hat:enterprise_linux:9", StatusFixed, false, nil,
					rhFixedNoVersion("kernel-5.14.0-1.el9", timep("2026-10-03T00:00:00Z"), DateSourceDistributionAdvisory, "RHSA-2026:4002")),
				release("Red Hat:openshift:4.14", StatusFixed, false, nil,
					rhFixedNoVersion("openshift4/ose-cli-rhel9", nil, DateSourceUnknown, "RHSA-2026:4003")),
			},
		},
		{
			name: "empty Red Hat enrichment object",
			input: func(_ *testing.T) Input {
				in := baseInput()
				in.RedHatEnrichment = []byte(`{}`)
				return in
			},
			releases: []Release{},
		},
		{
			// An empty package name is kept, so an unfixed state is never
			// hidden; an affected_release without a package is a fix with no
			// fixed version.
			name: "Red Hat entries with an empty package name are kept under the empty name",
			input: func(t *testing.T) Input {
				in := baseInput()
				in.RedHatEnrichment = redHatJSON(t,
					[]map[string]string{rhRelease("cpe:/a:redhat:enterprise_linux:9", "", "RHSA-2026:5001", "2026-10-03T00:00:00Z")},
					[]map[string]string{rhState("cpe:/o:redhat:enterprise_linux:9", "", "Affected")})
				return in
			},
			releases: []Release{release("Red Hat:enterprise_linux:9", StatusAffectedNoFix, false, intp(30),
				rhStatePkg("", StatusAffectedNoFix),
				rhFixedNoVersion("", timep("2026-10-03T00:00:00Z"), DateSourceDistributionAdvisory, "RHSA-2026:5001"))},
		},
		{
			name: "Red Hat release without an advisory has no advisory ID",
			input: func(t *testing.T) Input {
				in := baseInput()
				in.RedHatEnrichment = redHatJSON(t, []map[string]string{
					rhRelease("cpe:/a:redhat:enterprise_linux:8", "webkit2gtk3-0:2.50.4-1.el8_10", "", "2026-10-08T00:00:00Z"),
				}, nil)
				return in
			},
			releases: []Release{release("Red Hat:enterprise_linux:8", StatusFixed, false, nil,
				rhFixed("webkit2gtk3", "0:2.50.4-1.el8_10", timep("2026-10-08T00:00:00Z"), DateSourceDistributionAdvisory))},
		},
		{
			// Packages sort by folded name first, so one package's entries from
			// both sources sit together whatever their case.
			name: "packages of one folded name sit together across sources and case",
			input: func(t *testing.T) Input {
				in := baseInput()
				in.OSVSources = []SourceRow{osvRow(t, "RHSA-2026:1001", "2026-10-07T00:00:00Z",
					fixedRange("Red Hat:enterprise_linux:9::baseos", "OpenSSL", "1:3.0.7-27.el9"),
					fixedRange("Red Hat:enterprise_linux:9::baseos", "libfoo", "0:1.0-1.el9"))}
				in.RedHatEnrichment = redHatJSON(t, nil, []map[string]string{
					rhState("cpe:/o:redhat:enterprise_linux:9::baseos", "openssl", "Fix deferred"),
					rhState("cpe:/o:redhat:enterprise_linux:9::baseos", "Zlib", "Not affected"),
				})
				return in
			},
			releases: []Release{release("Red Hat:enterprise_linux:9::baseos", StatusFixDeferred, false, intp(30),
				unknownKind(osvFixed("libfoo", "0:1.0-1.el9", timep("2026-10-07T00:00:00Z"), DateSourceDistributionAdvisory, "RHSA-2026:1001")),
				unknownKind(osvFixed("OpenSSL", "1:3.0.7-27.el9", timep("2026-10-07T00:00:00Z"), DateSourceDistributionAdvisory, "RHSA-2026:1001")),
				rhStatePkg("openssl", StatusFixDeferred),
				rhStatePkg("Zlib", StatusNotAffected))},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			in := tt.input(t)
			unavailable := tt.unavailable
			if unavailable == nil {
				unavailable = []string{}
			}
			unparsed := tt.unparsed
			if unparsed == nil {
				unparsed = []string{}
			}
			want := Response{CVEID: in.CVEID, CVEStatus: in.CVEStatus, Published: in.Published, Releases: tt.releases,
				SourcesUnavailable: unavailable, UnparsedSourceIDs: unparsed}
			assertResponse(t, Assemble(in, testNow), want)
		})
	}
}

// TestAssembleWithdrawnOrRejectedCVE checks that a rejected or withdrawn CVE has
// no releases, whatever its rows hold, and keeps its status in any case.
func TestAssembleWithdrawnOrRejectedCVE(t *testing.T) {
	t.Parallel()
	for _, status := range []string{"rejected", "REJECTED", "Withdrawn"} {
		t.Run(status, func(t *testing.T) {
			t.Parallel()
			in := baseInput()
			in.CVEStatus = strp(status)
			in.OSVSources = []SourceRow{
				osvRow(t, "DSA-5800-1", "2026-10-04T00:00:00Z", fixedRange("Debian:12", "openssl", "3.0.15-1~deb12u1")),
				{SourceID: "DSA-5799-1", NormalizedJSON: []byte(`{`)},
			}
			in.RedHatEnrichment = redHatJSON(t, nil, []map[string]string{rhState("cpe:/o:redhat:enterprise_linux:9", "openssl", "Affected")})
			want := Response{CVEID: testCVE, CVEStatus: strp(status), Published: &testPublished, Releases: []Release{}, SourcesUnavailable: []string{}, UnparsedSourceIDs: []string{}}
			assertResponse(t, Assemble(in, testNow), want)
		})
	}
}

// TestAssembleOpenRange: an OSV range with neither a fixed nor a last affected
// version is affected_no_fix in an ecosystem whose feed lists unfixed issues.
// In a fixes-only ecosystem (ecosystem.ListsFixesOnly) such a range cannot mean
// "no fix", so it gives no entry.
func TestAssembleOpenRange(t *testing.T) {
	t.Parallel()
	tests := []struct {
		ecosystem string
		want      []Release
	}{
		// Feeds that list unfixed issues.
		{"Debian:13", []Release{release("Debian:13", StatusAffectedNoFix, false, intp(30),
			osvUnfixed("openssl", StatusAffectedNoFix, "OSV-2026-1"))}},
		{"Ubuntu:24.04:LTS", []Release{release("Ubuntu:24.04:LTS", StatusAffectedNoFix, false, intp(30),
			osvUnfixed("openssl", StatusAffectedNoFix, "OSV-2026-1"))}},
		// Fixes-only feeds: no entry, so no release.
		{"Alpine:v3.20", []Release{}},
		{"Red Hat:enterprise_linux:9::baseos", []Release{}},
		{"AlmaLinux:9", []Release{}},
	}
	for _, tt := range tests {
		t.Run(tt.ecosystem, func(t *testing.T) {
			t.Parallel()
			in := baseInput()
			in.OSVSources = []SourceRow{osvRow(t, "OSV-2026-1", "2026-10-01T00:00:00Z", openRange(tt.ecosystem, "openssl"))}
			want := Response{CVEID: testCVE, CVEStatus: in.CVEStatus, Published: in.Published, Releases: tt.want,
				SourcesUnavailable: []string{}, UnparsedSourceIDs: []string{}}
			assertResponse(t, Assemble(in, testNow), want)
		})
	}

	// A fixes-only release keeps its fixed and last-affected ranges.
	in := baseInput()
	in.OSVSources = []SourceRow{osvRow(t, "ALPINE-CVE-2026-1234", "2026-10-01T00:00:00Z",
		openRange("Alpine:v3.20", "openssl"),
		fixedRange("Alpine:v3.20", "openssl", "3.3.2-r1"),
		lastAffectedRange("Alpine:v3.20", "libcrypto3", "3.3.1-r0"))}
	want := Response{CVEID: testCVE, CVEStatus: in.CVEStatus, Published: in.Published,
		Releases: []Release{release("Alpine:v3.20", StatusFixedVersionUnknown, true, nil,
			osvUnfixed("libcrypto3", StatusFixedVersionUnknown, "ALPINE-CVE-2026-1234"),
			osvFixed("openssl", "3.3.2-r1", nil, DateSourceUnknown, "ALPINE-CVE-2026-1234"))},
		SourcesUnavailable: []string{}, UnparsedSourceIDs: []string{}}
	assertResponse(t, Assemble(in, testNow), want)
}

func TestAssembleDaysUnfixed(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		published *time.Time
		now       time.Time
		want      *int
	}{
		{"whole days, rounded down", timep("2026-10-01T00:00:00Z"), mustTime("2026-10-31T23:59:59Z"), intp(30)},
		{"published today", timep("2026-10-01T00:00:00Z"), mustTime("2026-10-01T08:00:00Z"), intp(0)},
		{"published after now gives zero", timep("2026-10-02T00:00:00Z"), mustTime("2026-10-01T00:00:00Z"), intp(0)},
		{"no published date gives null", nil, mustTime("2026-10-31T00:00:00Z"), nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			in := Input{CVEID: testCVE, CVEStatus: strp("published"), Published: tt.published,
				OSVSources: []SourceRow{osvRow(t, "DEBIAN-CVE-2026-1234", "", openRange("Debian:13", "openssl"))}}
			got := Assemble(in, tt.now)
			if len(got.Releases) != 1 {
				t.Fatalf("releases = %d, want 1", len(got.Releases))
			}
			if d := got.Releases[0].DaysUnfixed; !reflect.DeepEqual(d, tt.want) {
				t.Errorf("days_unfixed = %v, want %v", deref(d), deref(tt.want))
			}
		})
	}
}

func deref[T any](p *T) any {
	if p == nil {
		return nil
	}
	return *p
}

// TestAssembleJSONShape checks the response's JSON against the shape the
// endpoint documents: nullable fields are null, not absent, and lists are [].
func TestAssembleJSONShape(t *testing.T) {
	t.Parallel()
	in := baseInput()
	in.OSVSources = []SourceRow{
		osvRow(t, "DSA-5800-1", "2026-10-04T00:00:00Z", fixedRange("Debian:12", "openssl", "3.0.15-1~deb12u1")),
		osvRow(t, "DEBIAN-CVE-2026-1234", "2026-10-01T00:00:00Z", openRange("Debian:13", "openssl")),
	}
	in.RedHatEnrichment = redHatJSON(t, nil, []map[string]string{rhState("cpe:/o:redhat:enterprise_linux:9", "openssl", "Not affected")})
	got, err := json.Marshal(Assemble(in, testNow))
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	want := `{"cve_id":"CVE-2026-1234","cve_status":"published","published":"2026-10-01T00:00:00Z",` +
		`"releases":[` +
		`{"distribution":"Debian","release":"12","ecosystem":"Debian:12","status":"fixed","lists_fixes_only":false,` +
		`"packages":[{"name":"openssl","package_kind":"source","source":"osv","status":"fixed","fixed_version":"3.0.15-1~deb12u1",` +
		`"fixed_at":"2026-10-04T00:00:00Z","fixed_at_source":"distribution_advisory","advisory_ids":["DSA-5800-1"]}],` +
		`"days_unfixed":null},` +
		`{"distribution":"Debian","release":"13","ecosystem":"Debian:13","status":"affected_no_fix","lists_fixes_only":false,` +
		`"packages":[{"name":"openssl","package_kind":"source","source":"osv","status":"affected_no_fix","fixed_version":null,` +
		`"fixed_at":null,"fixed_at_source":null,"advisory_ids":["DEBIAN-CVE-2026-1234"]}],` +
		`"days_unfixed":30},` +
		`{"distribution":"Red Hat","release":"enterprise_linux:9","ecosystem":"Red Hat:enterprise_linux:9","status":"not_affected","lists_fixes_only":false,` +
		`"packages":[{"name":"openssl","package_kind":"source","source":"redhat","status":"not_affected","fixed_version":null,` +
		`"fixed_at":null,"fixed_at_source":null,"advisory_ids":[]}],` +
		`"days_unfixed":null}],` +
		`"sources_unavailable":[]}`
	if string(got) != want {
		t.Errorf("json\n got: %s\nwant: %s", got, want)
	}

	empty, err := json.Marshal(Assemble(Input{CVEID: testCVE}, testNow))
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	wantEmpty := `{"cve_id":"CVE-2026-1234","cve_status":null,"published":null,"releases":[],"sources_unavailable":[]}`
	if string(empty) != wantEmpty {
		t.Errorf("json\n got: %s\nwant: %s", empty, wantEmpty)
	}
}

func TestSplitEcosystem(t *testing.T) {
	t.Parallel()
	tests := []struct {
		ecosystem, distribution, release string
	}{
		{"Debian:12", "Debian", "12"},
		{"Ubuntu:24.04:LTS", "Ubuntu", "24.04:LTS"},
		{"Ubuntu:Pro:FIPS-updates:22.04:LTS", "Ubuntu", "Pro:FIPS-updates:22.04:LTS"},
		{"Red Hat:enterprise_linux:9::baseos", "Red Hat", "enterprise_linux:9::baseos"},
		{"Alpine:v3.20", "Alpine", "v3.20"},
		{"Wolfi", "Wolfi", ""},
	}
	for _, tt := range tests {
		t.Run(tt.ecosystem, func(t *testing.T) {
			t.Parallel()
			d, r := splitEcosystem(tt.ecosystem)
			if d != tt.distribution || r != tt.release {
				t.Errorf("splitEcosystem(%q) = (%q, %q), want (%q, %q)", tt.ecosystem, d, r, tt.distribution, tt.release)
			}
		})
	}
}

func TestRedHatEcosystem(t *testing.T) {
	t.Parallel()
	byProduct := map[string][]string{
		"Red Hat Enterprise Linux 8":             {"Red Hat:enterprise_linux:8"},
		"Red Hat OpenShift Container Platform 4": {"Red Hat:openshift:4.14", "Red Hat:openshift:4.15"},
	}
	tests := []struct {
		cpe, product string
		want         string
		wantOK       bool
	}{
		{"cpe:/o:redhat:enterprise_linux:9", "", "Red Hat:enterprise_linux:9", true},
		{"cpe:/a:redhat:rhel_eus:9.4", "", "Red Hat:rhel_eus:9.4", true},
		{"cpe:/a:redhat:enterprise_linux:8::appstream", "", "Red Hat:enterprise_linux:8::appstream", true},
		{"cpe:/a:redhat:quay:3", "", "Red Hat:quay:3", true},
		{"cpe:/a:redhat:", "", "", false},
		{"cpe:/a:fedoraproject:fedora:40", "", "", false},
		{"cpe:/h:redhat:enterprise_linux:9", "", "", false},
		{"CPE:/O:REDHAT:ENTERPRISE_LINUX:9", "", "", false},
		{"cpe:2.3:o:redhat:enterprise_linux:9:*:*:*:*:*:*:*", "", "", false},
		{"", "", "", false},

		// A Red Hat CPE wins over the product name.
		{"cpe:/a:redhat:quay:3.12::el8", "Red Hat Quay 3.12", "Red Hat:quay:3.12::el8", true},
		// Without one, the product name names the release, verbatim.
		{"", "Red Hat Quay 3.12", "Red Hat:Red Hat Quay 3.12", true},
		{"cpe:/a:redhat:", "Red Hat OpenShift AI (RHOAI)", "Red Hat:Red Hat OpenShift AI (RHOAI)", true},
		{"cpe:2.3:o:redhat:enterprise_linux:9:*:*:*:*:*:*:*", "Red Hat Enterprise Linux 9", "Red Hat:Red Hat Enterprise Linux 9", true},
		// A product name that other entries of the record map to exactly one Red
		// Hat CPE takes that CPE's release; with several, the name is used.
		{"", "Red Hat Enterprise Linux 8", "Red Hat:enterprise_linux:8", true},
		{"cpe:/a:fedoraproject:fedora:40", "Red Hat Enterprise Linux 8", "Red Hat:enterprise_linux:8", true},
		{"", "Red Hat OpenShift Container Platform 4", "Red Hat:Red Hat OpenShift Container Platform 4", true},
	}
	for _, tt := range tests {
		t.Run(tt.cpe+"|"+tt.product, func(t *testing.T) {
			t.Parallel()
			got, ok := redHatEcosystem(tt.cpe, tt.product, byProduct)
			if got != tt.want || ok != tt.wantOK {
				t.Errorf("redHatEcosystem(%q, %q) = (%q, %v), want (%q, %v)", tt.cpe, tt.product, got, ok, tt.want, tt.wantOK)
			}
		})
	}
}

func TestSplitRedHatPackage(t *testing.T) {
	t.Parallel()
	tests := []struct {
		pkg         string
		wantName    string
		wantVersion string
		wantKind    PackageKind
	}{
		// NEVRA.
		{"webkit2gtk3-0:2.50.4-1.el8_10", "webkit2gtk3", "0:2.50.4-1.el8_10", PackageKindSource},
		// Container images: Red Hat's repository:sha256:digest form, a digest
		// after "@", a tag, and a registry host with a port.
		{"quay/quay-rhel8:sha256:56bcc55b01c76a1eb7ad8b265cf9dfdd488fc62bc353e3822864a0f6c4f98ffb",
			"quay/quay-rhel8", "sha256:56bcc55b01c76a1eb7ad8b265cf9dfdd488fc62bc353e3822864a0f6c4f98ffb", PackageKindUnknown},
		{"openshift4/ose-cli-rhel9@sha256:0123abcd", "openshift4/ose-cli-rhel9", "sha256:0123abcd", PackageKindUnknown},
		{"openshift4/ose-cli-rhel9:v4.14.0-202410110807", "openshift4/ose-cli-rhel9", "v4.14.0-202410110807", PackageKindUnknown},
		{"registry.example.com:5000/ubi9/ubi:9.4", "registry.example.com:5000/ubi9/ubi", "9.4", PackageKindUnknown},
		{"nodejs:18-8090020231019152822.a75119d5", "nodejs", "18-8090020231019152822.a75119d5", PackageKindUnknown},
		// Image tags that also match name-epoch:version-release. An RPM name
		// never holds a "/", so these are images.
		{"quay/image-0:9.4-minimal", "quay/image-0", "9.4-minimal", PackageKindUnknown},
		{"ubi9/ubi-minimal-1:9.4-1227.1726694542", "ubi9/ubi-minimal-1", "9.4-1227.1726694542", PackageKindUnknown},
		// No version: the whole string is the name.
		{"openshift4/ose-cli-rhel9:", "openshift4/ose-cli-rhel9", "", PackageKindUnknown},
		{"openshift4/ose-cli-rhel9@", "openshift4/ose-cli-rhel9", "", PackageKindUnknown},
		{"registry.example.com:5000/ubi9/ubi", "registry.example.com:5000/ubi9/ubi", "", PackageKindUnknown},
		{"kernel-5.14.0-1.el9", "kernel-5.14.0-1.el9", "", PackageKindUnknown},
		{"", "", "", PackageKindUnknown},
	}
	for _, tt := range tests {
		t.Run(tt.pkg, func(t *testing.T) {
			t.Parallel()
			name, ver, kind := splitRedHatPackage(tt.pkg)
			if name != tt.wantName || ver != tt.wantVersion || kind != tt.wantKind {
				t.Errorf("splitRedHatPackage(%q) = (%q, %q, %q), want (%q, %q, %q)", tt.pkg, name, ver, kind, tt.wantName, tt.wantVersion, tt.wantKind)
			}
		})
	}
}

func TestParseNEVRA(t *testing.T) {
	t.Parallel()
	tests := []struct {
		pkg         string
		wantName    string
		wantVersion string
		wantOK      bool
	}{
		{"webkit2gtk3-0:2.50.4-1.el8_10", "webkit2gtk3", "0:2.50.4-1.el8_10", true},
		{"kernel-rt-0:5.14.0-503.15.1.el9_5", "kernel-rt", "0:5.14.0-503.15.1.el9_5", true},
		{"openssl-1:3.0.7-27.el9", "openssl", "1:3.0.7-27.el9", true},
		{"python3.11-urllib3-0:1.26.12-2.el9", "python3.11-urllib3", "0:1.26.12-2.el9", true},

		// Not name-epoch:version-release.
		{"quay/quay-rhel8:sha256:56bcc55b01c76a1eb7ad8b265cf9dfdd488fc62bc353e3822864a0f6c4f98ffb", "", "", false},
		{"openshift4/ose-cli-rhel9:v4.14.0-202410110807", "", "", false},
		{"nodejs:18-8090020231019152822.a75119d5", "", "", false},
		{"kernel-5.14.0-1.el9", "", "", false},
		{"-0:1.0-1.el9", "", "", false},
		{"foo-0:-1.el9", "", "", false},
		{"foo-0:1.0-", "", "", false},
		{"foo-x:1.0-1.el9", "", "", false},
		{"kernel", "", "", false},
		{"", "", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.pkg, func(t *testing.T) {
			t.Parallel()
			name, ver, ok := parseNEVRA(tt.pkg)
			if name != tt.wantName || ver != tt.wantVersion || ok != tt.wantOK {
				t.Errorf("parseNEVRA(%q) = (%q, %q, %v), want (%q, %q, %v)", tt.pkg, name, ver, ok, tt.wantName, tt.wantVersion, tt.wantOK)
			}
		})
	}
}
