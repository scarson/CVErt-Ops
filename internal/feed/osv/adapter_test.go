// ABOUTME: Unit tests for OSV feed adapter parse/convert functions and Fetch integration.
// ABOUTME: Covers isAdvisoryEntry, parseAdvisory, extractPackageRange, and Fetch with synthetic ZIP archives.
package osv

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/scarson/cvert-ops/internal/testutil/reroute"

	"golang.org/x/time/rate"

	"github.com/scarson/cvert-ops/internal/feed"
	"github.com/scarson/cvert-ops/internal/version"
)

func TestPackagesFromVersions(t *testing.T) {
	t.Parallel()
	noBounds := func(eco, name string) []feed.AffectedPackage {
		return []feed.AffectedPackage{{Ecosystem: eco, PackageName: name, RangeType: "VERSIONS"}}
	}
	t.Run("one row per listed version when there are no ranges", func(t *testing.T) {
		t.Parallel()
		got := packagesFromVersions("RubyGems", "sprout", []string{"0.7.246", "0.7.247"}, nil)
		want := []feed.AffectedPackage{
			{Ecosystem: "RubyGems", PackageName: "sprout", RangeType: "VERSIONS", Introduced: "0.7.246", LastAffected: "0.7.246"},
			{Ecosystem: "RubyGems", PackageName: "sprout", RangeType: "VERSIONS", Introduced: "0.7.247", LastAffected: "0.7.247"},
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("got %+v, want %+v", got, want)
		}
	})
	t.Run("no versions and no ranges keeps the package with no bounds", func(t *testing.T) {
		t.Parallel()
		if got := packagesFromVersions("npm", "x", nil, nil); !reflect.DeepEqual(got, noBounds("npm", "x")) {
			t.Errorf("got %+v", got)
		}
	})
	t.Run("blank and null-byte versions are skipped", func(t *testing.T) {
		t.Parallel()
		got := packagesFromVersions("npm", "x", []string{"", "1.0.0\x00"}, nil)
		if len(got) != 1 || got[0].Introduced != "1.0.0" {
			t.Errorf("got %+v", got)
		}
	})
	t.Run("a listed version outside the ranges is kept", func(t *testing.T) {
		t.Parallel()
		ranges := []feed.AffectedPackage{{Ecosystem: "npm", PackageName: "x", RangeType: "SEMVER", Introduced: "1.0.0", Fixed: "2.0.0"}}
		got := packagesFromVersions("npm", "x", []string{"1.5.0", "3.0.0"}, ranges)
		if len(got) != 1 || got[0].Introduced != "3.0.0" || got[0].LastAffected != "3.0.0" {
			t.Errorf("got %+v, want only 3.0.0", got)
		}
	})
	t.Run("versions are kept when the only range is GIT", func(t *testing.T) {
		t.Parallel()
		ranges := []feed.AffectedPackage{{Ecosystem: "PyPI", PackageName: "x", RangeType: "GIT", Introduced: "0"}}
		if got := packagesFromVersions("PyPI", "x", []string{"1.0"}, ranges); len(got) != 1 {
			t.Errorf("got %+v, want one row", got)
		}
	})
	t.Run("a SEMVER range cannot cover a version where the native order differs", func(t *testing.T) {
		t.Parallel()
		ranges := []feed.AffectedPackage{{Ecosystem: "PyPI", PackageName: "x", RangeType: "SEMVER", Introduced: "1.0.0", Fixed: "2.0.0"}}
		if got := packagesFromVersions("PyPI", "x", []string{"1.0.0-1"}, ranges); len(got) != 1 || got[0].Introduced != "1.0.0-1" {
			t.Errorf("got %+v, want the listed version kept", got)
		}
	})
	t.Run("an ecosystem with no comparator adds nothing beside its ranges", func(t *testing.T) {
		t.Parallel()
		ranges := []feed.AffectedPackage{{Ecosystem: "Bitnami", PackageName: "x", RangeType: "SEMVER", Introduced: "0", Fixed: "2.0.0"}}
		if got := packagesFromVersions("Bitnami", "x", []string{"3.0.0"}, ranges); got != nil {
			t.Errorf("got %+v, want nil", got)
		}
	})
	t.Run("exactly the limit is kept", func(t *testing.T) {
		t.Parallel()
		versions := make([]string, maxListedVersionRows)
		for i := range versions {
			versions[i] = fmt.Sprintf("1.0.%d", i)
		}
		if got := packagesFromVersions("npm", "x", versions, nil); len(got) != maxListedVersionRows {
			t.Errorf("got %d rows, want %d", len(got), maxListedVersionRows)
		}
	})
	t.Run("too many rows becomes one row with no bounds", func(t *testing.T) {
		t.Parallel()
		versions := make([]string, maxListedVersionRows+1)
		for i := range versions {
			versions[i] = fmt.Sprintf("1.0.%d", i)
		}
		if got := packagesFromVersions("npm", "x", versions, nil); !reflect.DeepEqual(got, noBounds("npm", "x")) {
			t.Errorf("got %d rows", len(got))
		}
	})
}

func TestParseAdvisory_ListedVersions(t *testing.T) {
	t.Parallel()
	t.Run("versions with no ranges become exact rows", func(t *testing.T) {
		t.Parallel()
		patch, err := parseAdvisory(strings.NewReader(`{"id":"GHSA-v1","affected":[{"package":{"ecosystem":"RubyGems","name":"sprout"},"versions":["0.7.246"]}]}`))
		if err != nil {
			t.Fatalf("parseAdvisory: %v", err)
		}
		if len(patch.AffectedPackages) != 1 || patch.AffectedPackages[0].LastAffected != "0.7.246" {
			t.Errorf("packages = %+v", patch.AffectedPackages)
		}
	})
	t.Run("a range and an extra listed version produce both", func(t *testing.T) {
		t.Parallel()
		patch, err := parseAdvisory(strings.NewReader(`{"id":"GHSA-v2","affected":[{"package":{"ecosystem":"npm","name":"x"},
			"ranges":[{"type":"SEMVER","events":[{"introduced":"1.0.0"},{"fixed":"2.0.0"}]}],"versions":["1.5.0","3.0.0"]}]}`))
		if err != nil {
			t.Fatalf("parseAdvisory: %v", err)
		}
		if len(patch.AffectedPackages) != 2 || patch.AffectedPackages[1].Introduced != "3.0.0" {
			t.Errorf("packages = %+v", patch.AffectedPackages)
		}
	})
}

func TestIsAdvisoryEntry(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		input string
		want  bool
	}{
		{"json suffix", "Go/GHSA-abc-123.json", true},
		{"txt suffix", "Go/GHSA-abc-123.txt", false},
		{"no suffix", "Go/GHSA-abc-123", false},
		{"empty string", "", false},
		{"bare json suffix", ".json", true},
		{"json in middle", "file.json.bak", false},
		{"directory only", "Go/", false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := isAdvisoryEntry(tc.input)
			if got != tc.want {
				t.Errorf("isAdvisoryEntry(%q) = %v, want %v", tc.input, got, tc.want)
			}
		})
	}
}

func TestParseAdvisory(t *testing.T) {
	t.Parallel()

	t.Run("normal advisory with CVE alias", func(t *testing.T) {
		t.Parallel()
		adv := osvAdvisory{
			ID:        "GHSA-xxxx-yyyy-zzzz",
			Aliases:   []string{"CVE-2024-12345"},
			Published: "2024-01-15T10:00:00Z",
			Modified:  "2024-01-16T12:00:00Z",
			Details:   "A critical vulnerability in foo.",
			Summary:   "Short summary",
		}
		b, _ := json.Marshal(adv)
		patch, err := parseAdvisory(strings.NewReader(string(b)))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if patch == nil {
			t.Fatal("expected non-nil patch")
		}
		if patch.CVEID != "CVE-2024-12345" {
			t.Errorf("CVEID = %q, want %q", patch.CVEID, "CVE-2024-12345")
		}
		if patch.SourceID != "GHSA-xxxx-yyyy-zzzz" {
			t.Errorf("SourceID = %q, want %q", patch.SourceID, "GHSA-xxxx-yyyy-zzzz")
		}
		if patch.DescriptionPrimary == nil || *patch.DescriptionPrimary != "A critical vulnerability in foo." {
			t.Errorf("DescriptionPrimary = %v, want %q", patch.DescriptionPrimary, "A critical vulnerability in foo.")
		}
		if patch.DatePublished == nil {
			t.Error("DatePublished is nil, expected non-nil")
		}
		if patch.DateModified == nil {
			t.Error("DateModified is nil, expected non-nil")
		}
	})

	t.Run("no aliases uses native ID", func(t *testing.T) {
		t.Parallel()
		adv := osvAdvisory{
			ID:      "RUSTSEC-2024-0001",
			Summary: "A rust advisory",
		}
		b, _ := json.Marshal(adv)
		patch, err := parseAdvisory(strings.NewReader(string(b)))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if patch == nil {
			t.Fatal("expected non-nil patch")
		}
		if patch.CVEID != "RUSTSEC-2024-0001" {
			t.Errorf("CVEID = %q, want %q", patch.CVEID, "RUSTSEC-2024-0001")
		}
		if patch.SourceID != "RUSTSEC-2024-0001" {
			t.Errorf("SourceID = %q, want %q", patch.SourceID, "RUSTSEC-2024-0001")
		}
	})

	t.Run("aliases without CVE uses native ID", func(t *testing.T) {
		t.Parallel()
		adv := osvAdvisory{
			ID:      "PYSEC-2024-55",
			Aliases: []string{"GHSA-xxxx-yyyy-zzzz", "DSA-1234"},
		}
		b, _ := json.Marshal(adv)
		patch, err := parseAdvisory(strings.NewReader(string(b)))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if patch == nil {
			t.Fatal("expected non-nil patch")
		}
		if patch.CVEID != "PYSEC-2024-55" {
			t.Errorf("CVEID = %q, want %q", patch.CVEID, "PYSEC-2024-55")
		}
	})

	t.Run("withdrawn advisory", func(t *testing.T) {
		t.Parallel()
		adv := osvAdvisory{
			ID:        "GHSA-aaaa-bbbb-cccc",
			Withdrawn: "2024-02-01T00:00:00Z",
			Summary:   "This was withdrawn.",
		}
		b, _ := json.Marshal(adv)
		patch, err := parseAdvisory(strings.NewReader(string(b)))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if patch == nil {
			t.Fatal("expected non-nil patch")
		}
		if !patch.IsWithdrawn {
			t.Error("IsWithdrawn = false, want true")
		}
		if patch.Status != "withdrawn" {
			t.Errorf("Status = %q, want %q", patch.Status, "withdrawn")
		}
	})

	t.Run("details preferred over summary", func(t *testing.T) {
		t.Parallel()
		adv := osvAdvisory{
			ID:      "GHSA-dddd-eeee-ffff",
			Details: "Long detailed description.",
			Summary: "Short summary.",
		}
		b, _ := json.Marshal(adv)
		patch, err := parseAdvisory(strings.NewReader(string(b)))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if patch == nil {
			t.Fatal("expected non-nil patch")
		}
		if patch.AdvisorySummary != "Short summary." {
			t.Errorf("summary lost: %q", patch.AdvisorySummary)
		}
		if patch.DescriptionPrimary == nil || *patch.DescriptionPrimary != "Long detailed description." {
			t.Errorf("DescriptionPrimary = %v, want %q", patch.DescriptionPrimary, "Long detailed description.")
		}
	})

	t.Run("summary used when details empty", func(t *testing.T) {
		t.Parallel()
		adv := osvAdvisory{
			ID:      "GHSA-1111-2222-3333",
			Details: "",
			Summary: "Fallback summary.",
		}
		b, _ := json.Marshal(adv)
		patch, err := parseAdvisory(strings.NewReader(string(b)))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if patch == nil {
			t.Fatal("expected non-nil patch")
		}
		if patch.DescriptionPrimary == nil || *patch.DescriptionPrimary != "Fallback summary." {
			t.Errorf("DescriptionPrimary = %v, want %q", patch.DescriptionPrimary, "Fallback summary.")
		}
	})

	t.Run("affected packages with ranges", func(t *testing.T) {
		t.Parallel()
		adv := osvAdvisory{
			ID: "GHSA-pkg-test-0001",
			Affected: []osvAffected{
				{
					Package: osvPackage{Ecosystem: "Go", Name: "stdlib"},
					Ranges: []osvRange{
						{
							Type:   "SEMVER",
							Events: json.RawMessage(`[{"introduced":"1.0.0"},{"fixed":"1.2.3"}]`),
						},
					},
				},
			},
		}
		b, _ := json.Marshal(adv)
		patch, err := parseAdvisory(strings.NewReader(string(b)))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if patch == nil {
			t.Fatal("expected non-nil patch")
		}
		if len(patch.AffectedPackages) != 1 {
			t.Fatalf("AffectedPackages len = %d, want 1", len(patch.AffectedPackages))
		}
		pkg := patch.AffectedPackages[0]
		if pkg.Ecosystem != "Go" {
			t.Errorf("Ecosystem = %q, want %q", pkg.Ecosystem, "Go")
		}
		if pkg.PackageName != "stdlib" {
			t.Errorf("PackageName = %q, want %q", pkg.PackageName, "stdlib")
		}
		if pkg.RangeType != "SEMVER" {
			t.Errorf("RangeType = %q, want %q", pkg.RangeType, "SEMVER")
		}
		if pkg.Introduced != "1.0.0" {
			t.Errorf("Introduced = %q, want %q", pkg.Introduced, "1.0.0")
		}
		if pkg.Fixed != "1.2.3" {
			t.Errorf("Fixed = %q, want %q", pkg.Fixed, "1.2.3")
		}
	})

	t.Run("CVSS vectors stored", func(t *testing.T) {
		t.Parallel()
		adv := osvAdvisory{
			ID: "GHSA-cvss-test-0001",
			Severity: []osvSeverity{
				{Type: "CVSS_V3", Score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
				{Type: "CVSS_V4", Score: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N"},
			},
		}
		b, _ := json.Marshal(adv)
		patch, err := parseAdvisory(strings.NewReader(string(b)))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if patch == nil {
			t.Fatal("expected non-nil patch")
		}
		if patch.CVSSv3Vector == nil {
			t.Fatal("CVSSv3Vector is nil")
		}
		if *patch.CVSSv3Vector != "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" {
			t.Errorf("CVSSv3Vector = %q, want CVSS:3.1/...", *patch.CVSSv3Vector)
		}
		if patch.CVSSv4Vector == nil {
			t.Fatal("CVSSv4Vector is nil")
		}
		if *patch.CVSSv4Vector != "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N" {
			t.Errorf("CVSSv4Vector = %q, want CVSS:4.0/...", *patch.CVSSv4Vector)
		}
	})

	t.Run("first CVSS vector wins when duplicates present", func(t *testing.T) {
		t.Parallel()
		adv := osvAdvisory{
			ID: "GHSA-cvss-dup-0001",
			Severity: []osvSeverity{
				{Type: "CVSS_V3", Score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
				{Type: "CVSS_V3", Score: "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:C/C:L/I:L/A:N"},
			},
		}
		b, _ := json.Marshal(adv)
		patch, err := parseAdvisory(strings.NewReader(string(b)))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if patch.CVSSv3Vector == nil {
			t.Fatal("CVSSv3Vector is nil")
		}
		if *patch.CVSSv3Vector != "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" {
			t.Errorf("CVSSv3Vector = %q, want first vector", *patch.CVSSv3Vector)
		}
	})

	t.Run("references with type as tag", func(t *testing.T) {
		t.Parallel()
		adv := osvAdvisory{
			ID: "GHSA-ref-test-0001",
			References: []osvReference{
				{Type: "WEB", URL: "https://example.com/advisory"},
				{Type: "PACKAGE", URL: "https://pkg.go.dev/vuln/GO-2024-0001"},
				{Type: "", URL: "https://example.com/no-type"},
			},
		}
		b, _ := json.Marshal(adv)
		patch, err := parseAdvisory(strings.NewReader(string(b)))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if patch == nil {
			t.Fatal("expected non-nil patch")
		}
		if len(patch.References) != 3 {
			t.Fatalf("References len = %d, want 3", len(patch.References))
		}
		// First reference has a type tag.
		if len(patch.References[0].Tags) != 1 || patch.References[0].Tags[0] != "WEB" {
			t.Errorf("References[0].Tags = %v, want [WEB]", patch.References[0].Tags)
		}
		if patch.References[0].URL != "https://example.com/advisory" {
			t.Errorf("References[0].URL = %q, want %q", patch.References[0].URL, "https://example.com/advisory")
		}
		// Third reference has no type, so tags should be nil/empty.
		if len(patch.References[2].Tags) != 0 {
			t.Errorf("References[2].Tags = %v, want empty", patch.References[2].Tags)
		}
	})

	t.Run("empty URL references skipped", func(t *testing.T) {
		t.Parallel()
		adv := osvAdvisory{
			ID: "GHSA-ref-empty-0001",
			References: []osvReference{
				{Type: "WEB", URL: ""},
				{Type: "PACKAGE", URL: "https://example.com"},
			},
		}
		b, _ := json.Marshal(adv)
		patch, err := parseAdvisory(strings.NewReader(string(b)))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(patch.References) != 1 {
			t.Fatalf("References len = %d, want 1 (empty URL should be skipped)", len(patch.References))
		}
	})

	t.Run("empty ID returns nil", func(t *testing.T) {
		t.Parallel()
		adv := osvAdvisory{ID: "", Summary: "No ID advisory."}
		b, _ := json.Marshal(adv)
		patch, err := parseAdvisory(strings.NewReader(string(b)))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if patch != nil {
			t.Error("expected nil patch for empty ID")
		}
	})

	t.Run("null bytes stripped from fields", func(t *testing.T) {
		t.Parallel()
		adv := osvAdvisory{
			ID:      "GHSA-null\x00-test",
			Details: "Description with\x00null bytes.",
		}
		b, _ := json.Marshal(adv)
		patch, err := parseAdvisory(strings.NewReader(string(b)))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if patch == nil {
			t.Fatal("expected non-nil patch")
		}
		if patch.SourceID != "GHSA-null-test" {
			t.Errorf("SourceID = %q, want %q (null byte should be stripped)", patch.SourceID, "GHSA-null-test")
		}
		if patch.DescriptionPrimary == nil || *patch.DescriptionPrimary != "Description withnull bytes." {
			t.Errorf("DescriptionPrimary = %v, want null bytes stripped", patch.DescriptionPrimary)
		}
	})

	t.Run("not withdrawn when field absent", func(t *testing.T) {
		t.Parallel()
		adv := osvAdvisory{ID: "GHSA-active-0001"}
		b, _ := json.Marshal(adv)
		patch, err := parseAdvisory(strings.NewReader(string(b)))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if patch.IsWithdrawn {
			t.Error("IsWithdrawn = true, want false for active advisory")
		}
		if patch.Status != "" {
			t.Errorf("Status = %q, want empty for active advisory", patch.Status)
		}
	})

	t.Run("no description when both empty", func(t *testing.T) {
		t.Parallel()
		adv := osvAdvisory{ID: "GHSA-nodesc-0001", Details: "", Summary: ""}
		b, _ := json.Marshal(adv)
		patch, err := parseAdvisory(strings.NewReader(string(b)))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if patch.DescriptionPrimary != nil {
			t.Errorf("DescriptionPrimary = %v, want nil", patch.DescriptionPrimary)
		}
	})

	t.Run("affected packages skipped when ecosystem or name empty", func(t *testing.T) {
		t.Parallel()
		adv := osvAdvisory{
			ID: "GHSA-pkg-skip-0001",
			Affected: []osvAffected{
				{
					Package: osvPackage{Ecosystem: "", Name: "foo"},
					Ranges:  []osvRange{{Type: "SEMVER", Events: json.RawMessage(`[{"introduced":"0"}]`)}},
				},
				{
					Package: osvPackage{Ecosystem: "Go", Name: ""},
					Ranges:  []osvRange{{Type: "SEMVER", Events: json.RawMessage(`[{"introduced":"0"}]`)}},
				},
				{
					Package: osvPackage{Ecosystem: "npm", Name: "bar"},
					Ranges:  []osvRange{{Type: "SEMVER", Events: json.RawMessage(`[{"introduced":"0"}]`)}},
				},
			},
		}
		b, _ := json.Marshal(adv)
		patch, err := parseAdvisory(strings.NewReader(string(b)))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(patch.AffectedPackages) != 1 {
			t.Fatalf("AffectedPackages len = %d, want 1 (empty eco/name skipped)", len(patch.AffectedPackages))
		}
		if patch.AffectedPackages[0].Ecosystem != "npm" {
			t.Errorf("surviving package ecosystem = %q, want %q", patch.AffectedPackages[0].Ecosystem, "npm")
		}
	})

	t.Run("empty CVSS vector skipped", func(t *testing.T) {
		t.Parallel()
		adv := osvAdvisory{
			ID: "GHSA-cvss-empty-0001",
			Severity: []osvSeverity{
				{Type: "CVSS_V3", Score: ""},
				{Type: "CVSS_V4", Score: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N"},
			},
		}
		b, _ := json.Marshal(adv)
		patch, err := parseAdvisory(strings.NewReader(string(b)))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if patch.CVSSv3Vector != nil {
			t.Errorf("CVSSv3Vector = %v, want nil (empty score)", patch.CVSSv3Vector)
		}
		if patch.CVSSv4Vector == nil || *patch.CVSSv4Vector != "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N" {
			t.Errorf("CVSSv4Vector = %v, want CVSS:4.0/...", patch.CVSSv4Vector)
		}
	})

	t.Run("case insensitive CVSS type matching", func(t *testing.T) {
		t.Parallel()
		adv := osvAdvisory{
			ID: "GHSA-cvss-case-0001",
			Severity: []osvSeverity{
				{Type: "cvss_v3", Score: "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:C/C:L/I:L/A:N"},
			},
		}
		b, _ := json.Marshal(adv)
		patch, err := parseAdvisory(strings.NewReader(string(b)))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if patch.CVSSv3Vector == nil {
			t.Fatal("CVSSv3Vector is nil, expected lowercase type to match")
		}
		if *patch.CVSSv3Vector != "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:C/C:L/I:L/A:N" {
			t.Errorf("CVSSv3Vector = %q", *patch.CVSSv3Vector)
		}
	})

	t.Run("multiple affected packages with multiple ranges", func(t *testing.T) {
		t.Parallel()
		adv := osvAdvisory{
			ID: "GHSA-multi-pkg-0001",
			Affected: []osvAffected{
				{
					Package: osvPackage{Ecosystem: "Go", Name: "golang.org/x/crypto"},
					Ranges: []osvRange{
						{Type: "SEMVER", Events: json.RawMessage(`[{"introduced":"0"},{"fixed":"0.17.0"}]`)},
						{Type: "SEMVER", Events: json.RawMessage(`[{"introduced":"0.18.0"},{"fixed":"0.19.1"}]`)},
					},
				},
			},
		}
		b, _ := json.Marshal(adv)
		patch, err := parseAdvisory(strings.NewReader(string(b)))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(patch.AffectedPackages) != 2 {
			t.Fatalf("AffectedPackages len = %d, want 2", len(patch.AffectedPackages))
		}
		if patch.AffectedPackages[0].Fixed != "0.17.0" {
			t.Errorf("first range fixed = %q, want %q", patch.AffectedPackages[0].Fixed, "0.17.0")
		}
		if patch.AffectedPackages[1].Introduced != "0.18.0" {
			t.Errorf("second range introduced = %q, want %q", patch.AffectedPackages[1].Introduced, "0.18.0")
		}
	})
}

func TestExtractPackageRange(t *testing.T) {
	t.Parallel()

	t.Run("introduced and fixed events", func(t *testing.T) {
		t.Parallel()
		rng := osvRange{
			Type:   "SEMVER",
			Events: json.RawMessage(`[{"introduced":"1.0.0"},{"fixed":"1.2.3"}]`),
		}
		pkgs := extractPackageRanges("npm", "lodash", rng)
		if len(pkgs) != 1 {
			t.Fatalf("expected 1 package, got %d", len(pkgs))
		}
		pkg := pkgs[0]
		if pkg.Ecosystem != "npm" {
			t.Errorf("Ecosystem = %q, want %q", pkg.Ecosystem, "npm")
		}
		if pkg.PackageName != "lodash" {
			t.Errorf("PackageName = %q, want %q", pkg.PackageName, "lodash")
		}
		if pkg.RangeType != "SEMVER" {
			t.Errorf("RangeType = %q, want %q", pkg.RangeType, "SEMVER")
		}
		if pkg.Introduced != "1.0.0" {
			t.Errorf("Introduced = %q, want %q", pkg.Introduced, "1.0.0")
		}
		if pkg.Fixed != "1.2.3" {
			t.Errorf("Fixed = %q, want %q", pkg.Fixed, "1.2.3")
		}
		if pkg.LastAffected != "" {
			t.Errorf("LastAffected = %q, want empty", pkg.LastAffected)
		}
	})

	t.Run("last_affected event", func(t *testing.T) {
		t.Parallel()
		rng := osvRange{
			Type:   "ECOSYSTEM",
			Events: json.RawMessage(`[{"introduced":"2.0.0"},{"last_affected":"2.5.9"}]`),
		}
		pkgs := extractPackageRanges("PyPI", "requests", rng)
		if len(pkgs) != 1 {
			t.Fatalf("expected 1 package, got %d", len(pkgs))
		}
		pkg := pkgs[0]
		if pkg.Introduced != "2.0.0" {
			t.Errorf("Introduced = %q, want %q", pkg.Introduced, "2.0.0")
		}
		if pkg.LastAffected != "2.5.9" {
			t.Errorf("LastAffected = %q, want %q", pkg.LastAffected, "2.5.9")
		}
		if pkg.Fixed != "" {
			t.Errorf("Fixed = %q, want empty", pkg.Fixed)
		}
	})

	t.Run("empty events returns no packages", func(t *testing.T) {
		t.Parallel()
		rng := osvRange{
			Type:   "GIT",
			Events: nil,
		}
		pkgs := extractPackageRanges("Go", "stdlib", rng)
		if len(pkgs) != 0 {
			t.Errorf("expected 0 packages for nil events, got %d", len(pkgs))
		}
	})

	t.Run("raw events JSON preserved", func(t *testing.T) {
		t.Parallel()
		rawEvents := json.RawMessage(`[{"introduced":"0"},{"fixed":"1.0.0"}]`)
		rng := osvRange{
			Type:   "SEMVER",
			Events: rawEvents,
		}
		pkgs := extractPackageRanges("npm", "express", rng)
		if len(pkgs) != 1 {
			t.Fatalf("expected 1 package, got %d", len(pkgs))
		}
		if string(pkgs[0].Events) != string(rawEvents) {
			t.Errorf("Events = %s, want %s", string(pkgs[0].Events), string(rawEvents))
		}
	})

	t.Run("malformed event object keeps the readable range and adds one without bounds", func(t *testing.T) {
		t.Parallel()
		rng := osvRange{
			Type:   "SEMVER",
			Events: json.RawMessage(`[{"introduced":"1.0.0"},42,{"fixed":"2.0.0"}]`),
		}
		pkgs := extractPackageRanges("npm", "foo", rng)
		if len(pkgs) != 2 {
			t.Fatalf("expected 2 packages, got %d", len(pkgs))
		}
		assertNoBounds(t, pkgs[1])
		if pkgs[0].Introduced != "1.0.0" {
			t.Errorf("Introduced = %q, want %q", pkgs[0].Introduced, "1.0.0")
		}
		if pkgs[0].Fixed != "2.0.0" {
			t.Errorf("Fixed = %q, want %q", pkgs[0].Fixed, "2.0.0")
		}
	})

	t.Run("malformed events array returns a range without bounds", func(t *testing.T) {
		t.Parallel()
		rng := osvRange{
			Type:   "SEMVER",
			Events: json.RawMessage(`not-json`),
		}
		pkgs := extractPackageRanges("npm", "bar", rng)
		if len(pkgs) != 1 {
			t.Fatalf("expected 1 package for malformed JSON, got %d", len(pkgs))
		}
		assertNoBounds(t, pkgs[0])
	})
}

// assertNoBounds checks that p names a package with no version bound, which a
// version check cannot evaluate.
func assertNoBounds(t *testing.T, p feed.AffectedPackage) {
	t.Helper()
	if p.Ecosystem == "" || p.PackageName == "" || p.Introduced != "" || p.Fixed != "" || p.LastAffected != "" || p.Events != nil {
		t.Errorf("row = %+v, want a package with no bounds and no events", p)
	}
	if status, err := version.Check(p.Ecosystem, "1.0.0", version.Range{Introduced: p.Introduced, Fixed: p.Fixed, LastAffected: p.LastAffected}); status != version.CannotEvaluate {
		t.Errorf("version check = %v, %v, want cannot evaluate", status, err)
	}
}

// A range that cannot be read must stay visible beside one that can, or a version
// outside the readable range would check as not affected.
func TestParseAdvisory_UnreadableRangeIsStoredWithoutBounds(t *testing.T) {
	t.Parallel()

	const readable = `{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.2.0"}]}`
	tests := []struct {
		name, unreadable, wantType string
	}{
		{"events is an object", `{"type":"SEMVER","events":{"introduced":"2.0.0"}}`, "VERSIONS"},
		{"event is a string", `{"type":"ECOSYSTEM","events":["2.0.0"]}`, "VERSIONS"},
		{"event version is a number", `{"type":"SEMVER","events":[{"introduced":2}]}`, "VERSIONS"},
		{"event kind is unknown", `{"type":"SEMVER","events":[{"starts":"2.0.0"}]}`, "VERSIONS"},
		{"event version is null", `{"type":"SEMVER","events":[{"introduced":null}]}`, "VERSIONS"},
		{"event version is empty", `{"type":"SEMVER","events":[{"introduced":""}]}`, "VERSIONS"},
		// Commit ranges are never compared, so one cannot hide a version either way.
		{"commit range", `{"type":"GIT","events":{"introduced":"0"}}`, "GIT"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			patch, err := parseAdvisory(strings.NewReader(`{"id":"GHSA-aaaa-bbbb-cccc","affected":[{"package":{"ecosystem":"npm","name":"foo"},"ranges":[` +
				readable + `,` + tt.unreadable + `]}]}`))
			if err != nil {
				t.Fatalf("parseAdvisory: %v", err)
			}
			if len(patch.AffectedPackages) != 2 {
				t.Fatalf("rows = %+v, want the readable range and one without bounds", patch.AffectedPackages)
			}
			if patch.AffectedPackages[0].Fixed != "1.2.0" {
				t.Errorf("first row = %+v, want the readable range", patch.AffectedPackages[0])
			}
			assertNoBounds(t, patch.AffectedPackages[1])
			if got := patch.AffectedPackages[1].RangeType; got != tt.wantType {
				t.Errorf("range type = %q, want %q", got, tt.wantType)
			}
		})
	}
}

// A limit event bounds a range from above; the row leaves it out and covers more.
func TestExtractPackageRange_LimitEventIsReadable(t *testing.T) {
	t.Parallel()
	pkgs := extractPackageRanges("npm", "foo", osvRange{Type: "SEMVER", Events: json.RawMessage(`[{"introduced":"1.0.0"},{"limit":"2.0.0"}]`)})
	if len(pkgs) != 1 || pkgs[0].Introduced != "1.0.0" {
		t.Errorf("rows = %+v, want one range introduced at 1.0.0", pkgs)
	}
}

// TestParseAdvisoryInvalidJSON verifies that malformed JSON returns an error.
func TestParseAdvisoryInvalidJSON(t *testing.T) {
	t.Parallel()
	_, err := parseAdvisory(strings.NewReader("{invalid json"))
	if err == nil {
		t.Fatal("expected error for invalid JSON, got nil")
	}
}

// TestAdapterRateLimiterNonNil verifies that New always initialises the
// per-adapter rate limiter. A nil limiter would panic on Wait.
func TestAdapterRateLimiterNonNil(t *testing.T) {
	t.Parallel()

	a := New(nil)
	if a == nil {
		t.Fatal("New returned nil")
	}
	if a.pager.RateLimiter == nil {
		t.Fatal("rateLimiter is nil — adapter would panic on Wait")
	}
	if a.pager.Client == nil {
		t.Fatal("client is nil — adapter would panic on Fetch")
	}
}

// TestNullByteStripping verifies the shared StripNullBytes utility works
// correctly from the OSV package's perspective.
func TestNullByteStripping(t *testing.T) {
	t.Parallel()

	dirty := "GHSA-1234\x00-5678"
	cleaned := feed.StripNullBytes(dirty)
	want := "GHSA-1234-5678"
	if cleaned != want {
		t.Errorf("StripNullBytes(%q) = %q, want %q", dirty, cleaned, want)
	}
}

// --- Fetch integration tests ---

// buildOSVZip creates an in-memory ZIP archive from the given entries.
func buildOSVZip(t *testing.T, entries []zipEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, e := range entries {
		var fw io.Writer
		var err error
		if e.header != nil {
			e.header.Name = e.name
			fw, err = zw.CreateHeader(e.header)
		} else {
			fw, err = zw.Create(e.name)
		}
		if err != nil {
			t.Fatalf("zip create %s: %v", e.name, err)
		}
		if _, err := fw.Write(e.content); err != nil {
			t.Fatalf("zip write %s: %v", e.name, err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zip close: %v", err)
	}
	return buf.Bytes()
}

// archivesOf sorts entries named "<ecosystem>/<id>.json" into one archive for
// each ecosystem, as the bucket holds them.
func archivesOf(t *testing.T, entries []zipEntry) map[string][]byte {
	t.Helper()
	byEcosystem := map[string][]zipEntry{}
	for _, e := range entries {
		eco, name, _ := strings.Cut(e.name, "/")
		e.name = name
		byEcosystem[eco] = append(byEcosystem[eco], e)
	}
	archives := make(map[string][]byte, len(byEcosystem))
	for eco, in := range byEcosystem {
		archives[eco] = buildOSVZip(t, in)
	}
	return archives
}

// ecosystemArchives builds archives with a minimal advisory for each
// "<ecosystem>/<id>".
func ecosystemArchives(t *testing.T, keys ...string) map[string][]byte {
	t.Helper()
	entries := make([]zipEntry, 0, len(keys))
	for _, k := range keys {
		entries = append(entries, zipEntry{name: k + ".json", content: minimalOSVAdvisoryJSON(k[strings.LastIndex(k, "/")+1:], nil)})
	}
	return archivesOf(t, entries)
}

type zipEntry struct {
	name    string
	content []byte
	header  *zip.FileHeader // optional; set Modified for cursor tests
}

// minimalOSVAdvisoryJSON returns a minimal valid OSV advisory JSON.
func minimalOSVAdvisoryJSON(id string, aliases []string) []byte {
	adv := osvAdvisory{
		ID:        id,
		Aliases:   aliases,
		Published: "2024-03-01T12:00:00Z",
		Modified:  "2024-03-15T08:30:00Z",
		Details:   "Test advisory for " + id,
	}
	b, _ := json.Marshal(adv)
	return b
}

// newTestAdapter creates an Adapter whose HTTP client redirects all requests
// to the given test server.
func newTestAdapter(ts *httptest.Server) *Adapter {
	client := &http.Client{
		Transport: reroute.To(ts.URL),
	}
	return New(client)
}

func TestFetch_Success(t *testing.T) {
	t.Parallel()

	archives := archivesOf(t, []zipEntry{
		{
			name:    "Go/GHSA-xxxx-xxxx-xxxx.json",
			content: minimalOSVAdvisoryJSON("GHSA-xxxx-xxxx-xxxx", nil),
		},
	})

	ts := httptest.NewServer(newTestBucket(archives, backfillCSV))
	defer ts.Close()

	adapter := newTestAdapter(ts)
	result, err := adapter.Fetch(context.Background(), nil)
	if err != nil {
		t.Fatalf("Fetch returned error: %v", err)
	}

	if len(result.Patches) != 1 {
		t.Fatalf("Patches len = %d, want 1", len(result.Patches))
	}
	if result.Patches[0].CVEID != "GHSA-xxxx-xxxx-xxxx" {
		t.Errorf("CVEID = %q, want %q", result.Patches[0].CVEID, "GHSA-xxxx-xxxx-xxxx")
	}
	if result.SourceMeta.SourceName != "osv" {
		t.Errorf("SourceName = %q, want %q", result.SourceMeta.SourceName, "osv")
	}
	if result.NextCursor == nil {
		t.Error("NextCursor is nil, want non-nil")
	}

	if !result.LastPage {
		t.Error("LastPage should be true for single-file ZIP feed")
	}
	for i, p := range result.Patches {
		if p.RawPayload == nil {
			t.Errorf("Patches[%d].RawPayload is nil", i)
		} else if !json.Valid(p.RawPayload) {
			t.Errorf("Patches[%d].RawPayload is not valid JSON", i)
		} else if !bytes.Contains(p.RawPayload, []byte(p.CVEID)) {
			t.Errorf("Patches[%d].RawPayload does not contain CVE ID %q", i, p.CVEID)
		}
	}
}

func TestFetch_HTTPError(t *testing.T) {
	t.Parallel()

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer ts.Close()

	adapter := newTestAdapter(ts)
	_, err := adapter.Fetch(context.Background(), nil)
	if err == nil {
		t.Fatal("Fetch should return error for HTTP 500")
	}
	if !strings.Contains(err.Error(), "500") {
		t.Errorf("error = %q, want it to mention status 500", err.Error())
	}
}

func TestFetch_AliasResolution(t *testing.T) {
	t.Parallel()

	archives := archivesOf(t, []zipEntry{
		{
			name:    "Go/GHSA-alias-test-0001.json",
			content: minimalOSVAdvisoryJSON("GHSA-alias-test-0001", []string{"CVE-2024-99999"}),
		},
	})

	ts := httptest.NewServer(newTestBucket(archives, backfillCSV))
	defer ts.Close()

	adapter := newTestAdapter(ts)
	result, err := adapter.Fetch(context.Background(), nil)
	if err != nil {
		t.Fatalf("Fetch returned error: %v", err)
	}

	if len(result.Patches) != 1 {
		t.Fatalf("Patches len = %d, want 1", len(result.Patches))
	}
	patch := result.Patches[0]
	if patch.CVEID != "CVE-2024-99999" {
		t.Errorf("CVEID = %q, want %q (alias resolution)", patch.CVEID, "CVE-2024-99999")
	}
	if patch.SourceID != "GHSA-alias-test-0001" {
		t.Errorf("SourceID = %q, want %q (native ID)", patch.SourceID, "GHSA-alias-test-0001")
	}
}

func TestFetch_NonJSONEntriesSkipped(t *testing.T) {
	t.Parallel()

	archives := archivesOf(t, []zipEntry{
		{
			name:    "Go/README.txt",
			content: []byte("This is not an advisory"),
		},
		{
			name:    "Go/GHSA-json-only-0001.json",
			content: minimalOSVAdvisoryJSON("GHSA-json-only-0001", nil),
		},
	})

	ts := httptest.NewServer(newTestBucket(archives, backfillCSV))
	defer ts.Close()

	adapter := newTestAdapter(ts)
	result, err := adapter.Fetch(context.Background(), nil)
	if err != nil {
		t.Fatalf("Fetch returned error: %v", err)
	}

	if len(result.Patches) != 1 {
		t.Fatalf("Patches len = %d, want 1 (non-JSON entry should be skipped)", len(result.Patches))
	}
	if result.Patches[0].SourceID != "GHSA-json-only-0001" {
		t.Errorf("SourceID = %q, want %q", result.Patches[0].SourceID, "GHSA-json-only-0001")
	}
}

// A first backfill is returned in pages, so the feed handler checkpoints each
// page and a later job resumes the pass instead of restarting it.
func TestFetch_FirstBackfillIsPaged(t *testing.T) {
	t.Parallel()

	archives := archivesOf(t, []zipEntry{
		{name: "PyPI/PYSEC-2024-3.json", content: minimalOSVAdvisoryJSON("PYSEC-2024-3", nil)},
		{name: "Go/GO-2024-1.json", content: minimalOSVAdvisoryJSON("GO-2024-1", []string{"CVE-2024-1111"})},
		{name: "Go/GO-2024-2.json", content: minimalOSVAdvisoryJSON("GO-2024-2", nil)},
		{name: "Go/GO-2024-3.json", content: minimalOSVAdvisoryJSON("GO-2024-3", nil)},
		{name: "npm/GHSA-aaaa-bbbb-cccc.json", content: minimalOSVAdvisoryJSON("GHSA-aaaa-bbbb-cccc", nil)},
	})
	ts := httptest.NewServer(newTestBucket(archives, backfillCSV))
	defer ts.Close()

	adapter := newTestAdapter(ts)
	if adapter.pager.PageSize != feed.ArchivePageSize {
		t.Errorf("PageSize = %d, want feed.ArchivePageSize (%d)", adapter.pager.PageSize, feed.ArchivePageSize)
	}
	adapter.pager.PageSize = 2
	adapter.pager.RateLimiter = rate.NewLimiter(rate.Inf, 1)
	adapter.listLimiter = rate.NewLimiter(rate.Inf, 1)
	defer adapter.pager.Close() //nolint:errcheck

	page1, err := adapter.Fetch(context.Background(), nil)
	if err != nil {
		t.Fatalf("Fetch page 1: %v", err)
	}
	if page1.LastPage || len(page1.Patches) != 2 || page1.Patches[0].CVEID != "CVE-2024-1111" {
		t.Fatalf("page 1: LastPage=%v patches=%d; want 2 patches starting with Go/GO-2024-1 as CVE-2024-1111, not last",
			page1.LastPage, len(page1.Patches))
	}
	// Byte order puts "PyPI" before "npm".
	cursor := page1.NextCursor
	for _, want := range []string{"GO-2024-3", "PYSEC-2024-3"} {
		page, err := adapter.Fetch(context.Background(), cursor)
		if err != nil {
			t.Fatalf("Fetch the page of %s: %v", want, err)
		}
		if page.LastPage || len(page.Patches) != 1 || page.Patches[0].SourceID != want {
			t.Fatalf("LastPage=%v patches=%d; want only %s and more to come", page.LastPage, len(page.Patches), want)
		}
		cursor = page.NextCursor
	}
	last, err := adapter.Fetch(context.Background(), cursor)
	if err != nil {
		t.Fatalf("Fetch the last page: %v", err)
	}
	if !last.LastPage || len(last.Patches) != 1 || last.Patches[0].SourceID != "GHSA-aaaa-bbbb-cccc" {
		t.Fatalf("LastPage=%v patches=%d; want only GHSA-aaaa-bbbb-cccc on the last page", last.LastPage, len(last.Patches))
	}
	if last.SourceMeta.SourceName != SourceName {
		t.Errorf("SourceName = %q, want %q", last.SourceMeta.SourceName, SourceName)
	}
}
