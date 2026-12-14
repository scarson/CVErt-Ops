// ABOUTME: Tests GET /cves/{cve_id}/fix-status: the response on the seeded corpus, unknown, rejected and
// ABOUTME: data-less CVEs, authentication, the logging of unreadable sources, and the documented response types.
package api

import (
	"encoding/json"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/scarson/cvert-ops/internal/feed"
	"github.com/scarson/cvert-ops/internal/fixstatus"
	logpkg "github.com/scarson/cvert-ops/internal/log"
	"github.com/scarson/cvert-ops/internal/merge"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// fixStatusRelease returns the release of ecosystem eco, failing if absent.
func fixStatusRelease(t *testing.T, body CVEFixStatus, eco string) CVEFixStatusRelease {
	t.Helper()
	for _, r := range body.Releases {
		if r.Ecosystem == eco {
			return r
		}
	}
	t.Fatalf("release %s missing; releases: %+v", eco, body.Releases)
	return CVEFixStatusRelease{}
}

// fixStatusPackage returns the package entry of a release with the given name,
// source and status, failing if absent.
func fixStatusPackage(t *testing.T, r CVEFixStatusRelease, name, source, status string) CVEFixStatusPackage {
	t.Helper()
	for _, p := range r.Packages {
		if p.Name == name && p.Source == source && p.Status == status {
			return p
		}
	}
	t.Fatalf("release %s: no %s %s entry with status %s; packages: %+v", r.Ecosystem, source, name, status, r.Packages)
	return CVEFixStatusPackage{}
}

// TestGetCVEFixStatus_SeededCorpus checks CVE-2025-14174, which the corpus gives
// Debian and Ubuntu tracker records (DEBIAN-CVE-2025-14174, UBUNTU-CVE-2025-14174)
// and Red Hat Security Data API enrichment.
func TestGetCVEFixStatus_SeededCorpus(t *testing.T) {
	// Not parallel: SeedCorpus sets an environment variable.
	db := testutil.NewTestDB(t)
	testutil.SeedCorpus(t, db)
	ts, token := newCVETestServer(t, db)
	start := time.Now()

	status, raw := getCVEJSON(t, ts, token, "/api/v1/cves/CVE-2025-14174/fix-status")
	if status != http.StatusOK {
		t.Fatalf("status %d, body %s", status, raw)
	}
	var body CVEFixStatus
	if err := json.Unmarshal(raw, &body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if body.CVEID != "CVE-2025-14174" {
		t.Errorf("cve_id = %q", body.CVEID)
	}
	if body.CVEStatus == nil || body.Published == nil {
		t.Errorf("cve_status = %v, published = %v, want both set", body.CVEStatus, body.Published)
	}
	if len(body.SourcesUnavailable) != 0 {
		t.Errorf("sources_unavailable = %v, want []", body.SourcesUnavailable)
	}
	if !slices.IsSortedFunc(body.Releases, func(a, b CVEFixStatusRelease) int {
		if c := strings.Compare(a.Distribution, b.Distribution); c != 0 {
			return c
		}
		return strings.Compare(a.Release, b.Release)
	}) {
		t.Error("releases are not ordered by distribution, then release")
	}

	t.Run("Debian fix dated by first sighting", func(t *testing.T) {
		deb := fixStatusRelease(t, body, "Debian:12")
		if deb.Distribution != "Debian" || deb.Release != "12" || deb.ListsFixesOnly {
			t.Errorf("Debian:12 = %+v, want distribution Debian, release 12, lists_fixes_only false", deb)
		}
		// wpewebkit has no fix in Debian 12, so the release is unfixed.
		if deb.Status != "affected_no_fix" || deb.DaysUnfixed == nil || *deb.DaysUnfixed <= 0 {
			t.Errorf("Debian:12 status = %s, days_unfixed = %v, want affected_no_fix with a positive day count", deb.Status, deb.DaysUnfixed)
		}
		// Debian's OSV records name source packages.
		webkit := fixStatusPackage(t, deb, "webkit2gtk", "osv", "fixed")
		if webkit.PackageKind != "source" || webkit.FixedVersion == nil || *webkit.FixedVersion != "2.50.4-1~deb12u1" {
			t.Errorf("webkit2gtk = %+v, want a source package fixed in 2.50.4-1~deb12u1", webkit)
		}
		// The tracker record's published date is the CVE's, never the fix's: the
		// date is when SeedCorpus stored the fix.
		if webkit.FixedAtSource == nil || *webkit.FixedAtSource != "first_seen" ||
			webkit.FixedAt == nil || webkit.FixedAt.Before(start.Add(-time.Hour)) {
			t.Errorf("webkit2gtk fixed_at = %v (%v), want first_seen during this test", webkit.FixedAt, webkit.FixedAtSource)
		}
		if !slices.Equal(webkit.AdvisoryIDs, []string{"DEBIAN-CVE-2025-14174"}) {
			t.Errorf("webkit2gtk advisory_ids = %v", webkit.AdvisoryIDs)
		}
		unfixed := fixStatusPackage(t, deb, "wpewebkit", "osv", "affected_no_fix")
		if unfixed.PackageKind != "source" || unfixed.FixedVersion != nil || unfixed.FixedAt != nil || unfixed.FixedAtSource != nil {
			t.Errorf("wpewebkit = %+v, want a source package with no fixed version, date or date source", unfixed)
		}
	})

	t.Run("Ubuntu release", func(t *testing.T) {
		ubu := fixStatusRelease(t, body, "Ubuntu:22.04:LTS")
		if ubu.Distribution != "Ubuntu" || ubu.Release != "22.04:LTS" {
			t.Errorf("Ubuntu:22.04:LTS distribution, release = %q, %q", ubu.Distribution, ubu.Release)
		}
		p := fixStatusPackage(t, ubu, "webkit2gtk", "osv", "fixed")
		if p.FixedVersion == nil || *p.FixedVersion != "2.50.4-0ubuntu0.22.04.1" {
			t.Errorf("webkit2gtk fixed_version = %v", p.FixedVersion)
		}
		// Ubuntu's OSV records name source packages.
		if p.PackageKind != "source" {
			t.Errorf("webkit2gtk package_kind = %q, want source", p.PackageKind)
		}
	})

	t.Run("Red Hat fix dated by its release date", func(t *testing.T) {
		rh := fixStatusRelease(t, body, "Red Hat:enterprise_linux:8")
		// The Red Hat Security Data API lists unfixed and not affected
		// packages too, so this release does not list fixes only.
		if rh.ListsFixesOnly {
			t.Error("Red Hat:enterprise_linux:8 lists_fixes_only = true, want false")
		}
		p := fixStatusPackage(t, rh, "webkit2gtk3", "redhat", "fixed")
		want := time.Date(2025, 12, 18, 0, 0, 0, 0, time.UTC)
		if p.PackageKind != "source" || p.FixedVersion == nil || *p.FixedVersion != "0:2.50.4-1.el8_10" ||
			p.FixedAt == nil || !p.FixedAt.Equal(want) || p.FixedAtSource == nil || *p.FixedAtSource != "distribution_advisory" ||
			!slices.Equal(p.AdvisoryIDs, []string{"RHSA-2025:23663"}) {
			t.Errorf("webkit2gtk3 = %+v, want a source package fixed in 0:2.50.4-1.el8_10 by RHSA-2025:23663 on %s", p, want)
		}
		fixStatusPackage(t, rh, "firefox", "redhat", "not_affected")
	})

	// BellSoft stores Alpaquita data in per-CVE records such as
	// BELL-CVE-2025-40110, under their own IDs.
	t.Run("Alpaquita releases from the BELL-CVE tracker record", func(t *testing.T) {
		status, raw := getCVEJSON(t, ts, token, "/api/v1/cves/CVE-2025-40110/fix-status")
		if status != http.StatusOK {
			t.Fatalf("status %d, body %s", status, raw)
		}
		var body CVEFixStatus
		if err := json.Unmarshal(raw, &body); err != nil {
			t.Fatalf("decode: %v", err)
		}
		for eco, fixed := range map[string]string{
			"Alpaquita:23":     "6.1.161-r0",
			"Alpaquita:25":     "6.12.57-r0",
			"Alpaquita:stream": "6.12.55-r0",
		} {
			rel := fixStatusRelease(t, body, eco)
			if rel.Distribution != "Alpaquita" || rel.Status != "fixed" || rel.ListsFixesOnly {
				t.Errorf("%s = distribution %q, status %s, lists_fixes_only %v; want Alpaquita, fixed, false",
					eco, rel.Distribution, rel.Status, rel.ListsFixesOnly)
			}
			p := fixStatusPackage(t, rel, "linux-lts", "osv", "fixed")
			if p.PackageKind != "source" || p.FixedVersion == nil || *p.FixedVersion != fixed ||
				!slices.Equal(p.AdvisoryIDs, []string{"BELL-CVE-2025-40110"}) {
				t.Errorf("%s linux-lts = %+v, want a source package fixed in %s by BELL-CVE-2025-40110", eco, p, fixed)
			}
			// A tracker record's published date is the CVE's, not the fix's.
			if p.FixedAtSource == nil || *p.FixedAtSource != "first_seen" {
				t.Errorf("%s linux-lts fixed_at_source = %v, want first_seen", eco, p.FixedAtSource)
			}
		}
	})

	t.Run("CVE with no distribution data", func(t *testing.T) {
		status, raw := getCVEJSON(t, ts, token, "/api/v1/cves/CVE-2024-23897/fix-status")
		if status != http.StatusOK {
			t.Fatalf("status %d, body %s", status, raw)
		}
		assertFixStatusJSONReleasesEmpty(t, raw)
	})
}

// assertFixStatusJSONReleasesEmpty requires releases and sources_unavailable to
// be present as empty arrays, not null or absent.
func assertFixStatusJSONReleasesEmpty(t *testing.T, raw []byte) {
	t.Helper()
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("decode: %v", err)
	}
	for _, field := range []string{"releases", "sources_unavailable"} {
		if got := string(doc[field]); got != "[]" {
			t.Errorf("%s = %s, want []", field, got)
		}
	}
	if _, ok := doc["cve_status"]; !ok {
		t.Error("cve_status absent, want it always present")
	}
}

func TestGetCVEFixStatus_UnknownRejectedAndUnauthenticated(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ts, token := newCVETestServer(t, db)
	ctx := t.Context()

	t.Run("unknown CVE", func(t *testing.T) {
		status, raw := getCVEJSON(t, ts, token, "/api/v1/cves/CVE-9999-77777/fix-status")
		if status != http.StatusNotFound {
			t.Errorf("status %d, body %s, want 404", status, raw)
		}
	})

	t.Run("rejected CVE has no releases", func(t *testing.T) {
		const cveID = "CVE-2026-6960"
		if err := merge.Ingest(ctx, db.Store, feed.CanonicalPatch{
			CVEID: cveID, SourceID: "DSA-6000-1",
			AffectedPackages: []feed.AffectedPackage{{Ecosystem: "Debian:12", PackageName: "openssl", Fixed: "3.0.15-1~deb12u1"}},
		}, merge.SourceOSV); err != nil {
			t.Fatalf("Ingest OSV: %v", err)
		}
		if err := merge.Ingest(ctx, db.Store, feed.CanonicalPatch{CVEID: cveID, Status: "REJECTED"}, merge.SourceMITRE); err != nil {
			t.Fatalf("Ingest MITRE: %v", err)
		}
		status, raw := getCVEJSON(t, ts, token, "/api/v1/cves/"+cveID+"/fix-status")
		if status != http.StatusOK {
			t.Fatalf("status %d, body %s", status, raw)
		}
		assertFixStatusJSONReleasesEmpty(t, raw)
		var body CVEFixStatus
		if err := json.Unmarshal(raw, &body); err != nil {
			t.Fatalf("decode: %v", err)
		}
		if body.CVEStatus == nil || !strings.EqualFold(*body.CVEStatus, "rejected") {
			t.Errorf("cve_status = %v, want rejected", body.CVEStatus)
		}
	})

	t.Run("unauthenticated", func(t *testing.T) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/cves/CVE-2026-6960/fix-status", nil)
		if err != nil {
			t.Fatalf("new request: %v", err)
		}
		resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive: ts.URL is httptest.Server, not user input
		if err != nil {
			t.Fatalf("GET: %v", err)
		}
		defer resp.Body.Close() //nolint:errcheck
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("status %d, want 401", resp.StatusCode)
		}
	})
}

// TestLogUnreadableFixStatusSources: an answer with unreadable sources is logged
// at warn level with the CVE ID, the sources and the unreadable source IDs;
// an answer without is not logged. The entry carries the request's context
// attributes. It replaces the default logger, so it does not run in parallel.
func TestLogUnreadableFixStatusSources(t *testing.T) {
	logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)
	ctx := logpkg.Enrich(t.Context(), "request_id", t.Name())

	logUnreadableFixStatusSources(ctx, fixstatus.Response{CVEID: "CVE-2026-1", SourcesUnavailable: []string{}, UnparsedSourceIDs: []string{}})
	if records := logs.JSONRecords(t, "request_id", t.Name()); len(records) != 0 {
		t.Fatalf("logged %v for an answer with no unreadable source", records)
	}

	logUnreadableFixStatusSources(ctx, fixstatus.Response{
		CVEID:              "CVE-2026-2",
		SourcesUnavailable: []string{"osv", "redhat"},
		UnparsedSourceIDs:  []string{"DSA-1-1", "USN-2-1"},
	})
	records := logs.JSONRecords(t, "request_id", t.Name())
	if len(records) != 1 {
		t.Fatalf("logged %d records for the request, want 1: %v", len(records), records)
	}
	entry := records[0]
	want := map[string]any{
		"level":                 "WARN",
		"cve_id":                "CVE-2026-2",
		"sources":               []any{"osv", "redhat"},
		"unreadable_source_ids": []any{"DSA-1-1", "USN-2-1"},
	}
	for k, v := range want {
		if !reflect.DeepEqual(entry[k], v) {
			t.Errorf("log %s = %v, want %v (entry %v)", k, entry[k], v, entry)
		}
	}
}

// TestFixStatusResponseTypesMatch: the handler converts fixstatus.Response to the
// documented CVEFixStatus. Every field must survive the conversion, and a value
// written through either type must read back through the other as the same JSON,
// so neither can gain, lose or change the nullability of a field alone.
func TestFixStatusResponseTypesMatch(t *testing.T) {
	t.Parallel()
	var filled fixstatus.Response
	fillValue(t, reflect.ValueOf(&filled).Elem())
	// Every pointer nil. Slices are empty, as Assemble returns them, since the
	// conversion turns a nil slice into [].
	sparse := fixstatus.Response{
		SourcesUnavailable: []string{},
		Releases:           []fixstatus.Release{{Packages: []fixstatus.Package{{AdvisoryIDs: []string{}}}}},
	}

	for name, resp := range map[string]fixstatus.Response{"filled": filled, "sparse": sparse} {
		want, err := json.Marshal(resp)
		if err != nil {
			t.Fatalf("%s: marshal: %v", name, err)
		}
		got, err := json.Marshal(fixStatusBody(resp))
		if err != nil {
			t.Fatalf("%s: marshal converted: %v", name, err)
		}
		var a, b any
		if err := json.Unmarshal(want, &a); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(got, &b); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(a, b) {
			t.Errorf("%s: converted JSON differs\n got: %s\nwant: %s", name, got, want)
		}
		assertSameJSON(t, name+" fixstatus.Response", resp, &CVEFixStatus{})
	}

	var filledAPI CVEFixStatus
	fillValue(t, reflect.ValueOf(&filledAPI).Elem())
	assertSameJSON(t, "filled CVEFixStatus", filledAPI, &fixstatus.Response{})
}

// enumTag returns the values of the enum tag of field name of T.
func enumTag[T any](t *testing.T, name string) []string {
	t.Helper()
	f, ok := reflect.TypeFor[T]().FieldByName(name)
	if !ok {
		t.Fatalf("%T has no field %s", *new(T), name)
	}
	return strings.Split(f.Tag.Get("enum"), ",")
}

func stringsOf[S ~string](values ...S) []string {
	out := make([]string, len(values))
	for i, v := range values {
		out[i] = string(v)
	}
	return out
}

// TestFixStatusEnumTagsMatchConstants: the spec's enums are struct tags, so this
// pins them to the fixstatus values. The release status enum lists the statuses
// in Worst's order, which its doc text states.
func TestFixStatusEnumTagsMatchConstants(t *testing.T) {
	t.Parallel()
	statuses := stringsOf(fixstatus.StatusesWorstFirst()...)
	if got := enumTag[CVEFixStatusRelease](t, "Status"); !slices.Equal(got, statuses) {
		t.Errorf("release status enum = %v, want %v in this order", got, statuses)
	}

	sorted := func(s []string) []string { s = slices.Clone(s); slices.Sort(s); return s }
	tests := []struct {
		name string
		got  []string
		want []string
	}{
		{"package status", enumTag[CVEFixStatusPackage](t, "Status"), statuses},
		{"package source", enumTag[CVEFixStatusPackage](t, "Source"), stringsOf(fixstatus.SourceOSV, fixstatus.SourceRedHat)},
		{"sources_unavailable", enumTag[CVEFixStatus](t, "SourcesUnavailable"), stringsOf(fixstatus.SourceOSV, fixstatus.SourceRedHat)},
		{"package kind", enumTag[CVEFixStatusPackage](t, "PackageKind"), stringsOf(fixstatus.PackageKindSource, fixstatus.PackageKindUnknown)},
		{"fixed_at_source", enumTag[CVEFixStatusPackage](t, "FixedAtSource"),
			stringsOf(fixstatus.DateSourceDistributionAdvisory, fixstatus.DateSourceFirstSeen, fixstatus.DateSourceUnknown)},
	}
	for _, tt := range tests {
		if !slices.Equal(sorted(tt.got), sorted(tt.want)) {
			t.Errorf("%s enum = %v, want the values %v", tt.name, tt.got, tt.want)
		}
	}
}
