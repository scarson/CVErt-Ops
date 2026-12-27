// ABOUTME: Unit tests for the Red Hat Security Data API feed adapter.
// ABOUTME: Covers list/detail parsing, field mapping, vendor enrichment, and end-to-end Fetch.
package redhat

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/scarson/cvert-ops/internal/feed"
	"github.com/scarson/cvert-ops/internal/testutil/reroute"

	"golang.org/x/time/rate"
)

// --- parseListResponse tests ---

func TestParseListResponse(t *testing.T) {
	t.Parallel()

	body := `[
		{
			"CVE": "CVE-2025-0001",
			"severity": "important",
			"public_date": "2025-01-15T00:00:00Z",
			"advisories": ["RHSA-2025:0001"],
			"cvss_score": 8.8,
			"resource_url": "https://access.redhat.com/hydra/rest/securitydata/cve/CVE-2025-0001.json"
		},
		{
			"CVE": "CVE-2025-0002",
			"severity": "moderate",
			"public_date": "2025-01-16T00:00:00Z",
			"advisories": [],
			"cvss_score": 5.5,
			"resource_url": "https://access.redhat.com/hydra/rest/securitydata/cve/CVE-2025-0002.json"
		}
	]`

	entries, err := parseListResponse(strings.NewReader(body))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(entries) != 2 {
		t.Fatalf("len(entries) = %d, want 2", len(entries))
	}
	if entries[0].CVE != "CVE-2025-0001" {
		t.Errorf("entries[0].CVE = %q, want %q", entries[0].CVE, "CVE-2025-0001")
	}
	if entries[1].CVE != "CVE-2025-0002" {
		t.Errorf("entries[1].CVE = %q, want %q", entries[1].CVE, "CVE-2025-0002")
	}
}

// --- parseDetailResponse tests ---

const fullDetailJSON = `{
	"name": "CVE-2025-0001",
	"threat_severity": "Important",
	"public_date": "2025-01-15T00:00:00Z",
	"cwe": "CWE-79",
	"cvss3": {
		"cvss3_base_score": "8.8",
		"cvss3_scoring_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H"
	},
	"details": ["A cross-site scripting vulnerability was found in the widget component."],
	"references": ["https://example.com/advisory"],
	"bugzilla": {
		"id": "2345678",
		"url": "https://bugzilla.redhat.com/show_bug.cgi?id=2345678",
		"description": "CVE-2025-0001 xss in widget"
	},
	"affected_release": [
		{
			"product_name": "Red Hat Enterprise Linux 9",
			"advisory": "RHSA-2025:0001",
			"cpe": "cpe:/a:redhat:enterprise_linux:9",
			"package": "widget-1.2.3-4.el9"
		}
	],
	"package_state": [
		{
			"product_name": "Red Hat Enterprise Linux 8",
			"fix_state": "Will not fix",
			"cpe": "cpe:/a:redhat:enterprise_linux:8",
			"package_name": "widget"
		}
	],
	"mitigation": {"value": "Disable the widget feature"},
	"upstream_fix": "widget 1.3.0"
}`

func TestParseDetailResponse(t *testing.T) {
	t.Parallel()

	detail, err := parseDetailResponse(strings.NewReader(fullDetailJSON))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if detail.Name != "CVE-2025-0001" {
		t.Errorf("Name = %q, want %q", detail.Name, "CVE-2025-0001")
	}
	if detail.ThreatSeverity != "Important" {
		t.Errorf("ThreatSeverity = %q, want %q", detail.ThreatSeverity, "Important")
	}
	if detail.PublicDate != "2025-01-15T00:00:00Z" {
		t.Errorf("PublicDate = %q, want %q", detail.PublicDate, "2025-01-15T00:00:00Z")
	}
	if detail.CWE != "CWE-79" {
		t.Errorf("CWE = %q, want %q", detail.CWE, "CWE-79")
	}
	if detail.CVSS3 == nil {
		t.Fatal("CVSS3 should not be nil")
	}
	if detail.CVSS3.BaseScore != "8.8" {
		t.Errorf("CVSS3.BaseScore = %q, want %q", detail.CVSS3.BaseScore, "8.8")
	}
	if detail.CVSS3.ScoringVector != "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H" {
		t.Errorf("CVSS3.ScoringVector = %q", detail.CVSS3.ScoringVector)
	}
	if len(detail.Details) != 1 {
		t.Fatalf("len(Details) = %d, want 1", len(detail.Details))
	}
	if len(detail.References) != 1 {
		t.Fatalf("len(References) = %d, want 1", len(detail.References))
	}
	if detail.Bugzilla == nil {
		t.Fatal("Bugzilla should not be nil")
	}
	if detail.Bugzilla.URL != "https://bugzilla.redhat.com/show_bug.cgi?id=2345678" {
		t.Errorf("Bugzilla.URL = %q", detail.Bugzilla.URL)
	}
	if len(detail.AffectedRelease) != 1 {
		t.Fatalf("len(AffectedRelease) = %d, want 1", len(detail.AffectedRelease))
	}
	if detail.AffectedRelease[0].CPE != "cpe:/a:redhat:enterprise_linux:9" {
		t.Errorf("AffectedRelease[0].CPE = %q", detail.AffectedRelease[0].CPE)
	}
	if len(detail.PackageState) != 1 {
		t.Fatalf("len(PackageState) = %d, want 1", len(detail.PackageState))
	}
	if detail.PackageState[0].FixState != "Will not fix" {
		t.Errorf("PackageState[0].FixState = %q", detail.PackageState[0].FixState)
	}
	if detail.Mitigation == nil {
		t.Fatal("Mitigation should not be nil")
	}
	if detail.Mitigation.Value != "Disable the widget feature" {
		t.Errorf("Mitigation.Value = %q", detail.Mitigation.Value)
	}
	if detail.UpstreamFix != "widget 1.3.0" {
		t.Errorf("UpstreamFix = %q", detail.UpstreamFix)
	}
}

// --- detailToPatch tests ---

func TestDetailToPatch(t *testing.T) {
	t.Parallel()

	detail := detailRecord{
		Name:           "CVE-2025-0001",
		ThreatSeverity: "Important",
		PublicDate:     "2025-01-15T00:00:00Z",
		CWE:            "CWE-79",
		CVSS3: &cvss3Info{
			BaseScore:     "8.8",
			ScoringVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H",
		},
		Details:    []string{"A cross-site scripting vulnerability was found."},
		References: []string{"https://example.com/advisory"},
		Bugzilla: &bugzillaInfo{
			ID:          "2345678",
			URL:         "https://bugzilla.redhat.com/show_bug.cgi?id=2345678",
			Description: "CVE-2025-0001 xss in widget",
		},
		AffectedRelease: []affectedRelease{
			{
				ProductName: "Red Hat Enterprise Linux 9",
				Advisory:    "RHSA-2025:0001",
				CPE:         "cpe:/a:redhat:enterprise_linux:9",
				Package:     "widget-1.2.3-4.el9",
			},
		},
		PackageState: []packageState{
			{
				ProductName: "Red Hat Enterprise Linux 8",
				FixState:    "Will not fix",
				CPE:         "cpe:/a:redhat:enterprise_linux:8",
				PackageName: "widget",
			},
		},
	}

	p := detailToPatch(detail)
	if p.CVEID != "CVE-2025-0001" {
		t.Errorf("CVEID = %q, want %q", p.CVEID, "CVE-2025-0001")
	}
	if p.SourceID != p.CVEID {
		t.Errorf("SourceID = %q, want %q (same as CVEID)", p.SourceID, p.CVEID)
	}
	if p.DescriptionPrimary == nil {
		t.Fatal("DescriptionPrimary should not be nil")
	}
	if *p.DescriptionPrimary != "A cross-site scripting vulnerability was found." {
		t.Errorf("DescriptionPrimary = %q", *p.DescriptionPrimary)
	}
	if p.DatePublished == nil {
		t.Fatal("DatePublished should not be nil")
	}
	if p.DatePublished.Year() != 2025 || p.DatePublished.Month() != 1 || p.DatePublished.Day() != 15 {
		t.Errorf("DatePublished = %v, want 2025-01-15", p.DatePublished)
	}

	// CVSS
	if p.CVSSv3Score == nil {
		t.Fatal("CVSSv3Score should not be nil")
	}
	if *p.CVSSv3Score != 8.8 {
		t.Errorf("CVSSv3Score = %v, want 8.8", *p.CVSSv3Score)
	}
	if p.CVSSv3Vector == nil {
		t.Fatal("CVSSv3Vector should not be nil")
	}
	if *p.CVSSv3Vector != "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H" {
		t.Errorf("CVSSv3Vector = %q", *p.CVSSv3Vector)
	}

	// CWE
	if len(p.CWEIDs) != 1 {
		t.Fatalf("len(CWEIDs) = %d, want 1", len(p.CWEIDs))
	}
	if p.CWEIDs[0] != "CWE-79" {
		t.Errorf("CWEIDs[0] = %q, want %q", p.CWEIDs[0], "CWE-79")
	}

	// References: bugzilla.url + references[]
	if len(p.References) != 2 {
		t.Fatalf("len(References) = %d, want 2", len(p.References))
	}
	// Bugzilla URL should be first
	if p.References[0].URL != "https://bugzilla.redhat.com/show_bug.cgi?id=2345678" {
		t.Errorf("References[0].URL = %q, want bugzilla URL", p.References[0].URL)
	}
	if p.References[1].URL != "https://example.com/advisory" {
		t.Errorf("References[1].URL = %q, want example advisory URL", p.References[1].URL)
	}

	// Affected CPEs from affected_release[].cpe and the unfixed package_state[].cpe
	var cpes []string
	for _, cpe := range p.AffectedCPEs {
		cpes = append(cpes, cpe.CPE)
	}
	if want := []string{
		"cpe:2.3:a:redhat:enterprise_linux:9:*:*:*:*:*:*:*",
		"cpe:2.3:a:redhat:enterprise_linux:8:*:*:*:*:*:*:*",
	}; !slices.Equal(cpes, want) {
		t.Errorf("AffectedCPEs = %q, want %q", cpes, want)
	}
}

// TestDetailToPatch_AffectedCPEs: Red Hat sends CPE 2.2 URIs. They are stored as the
// formatted strings CPE watchlist items are prefixes of, once each, without those the
// CPE specification does not allow. The enrichment keeps the CPE as Red Hat sent it.
func TestDetailToPatch_AffectedCPEs(t *testing.T) {
	t.Parallel()

	sent := []string{
		"cpe:/a:redhat:enterprise_linux:9::appstream",
		"cpe:/o:redhat:enterprise_linux:9",
		"cpe:/o:redhat:enterprise_linux:9:",         // the same name, with an empty update
		"cpe:/o:RedHat:Enterprise_Linux:9",          // the same name, in another case
		"",                                          // no CPE
		"cpe:/a:redhat:open shift:4",                // a space, which no URI holds
		"Red Hat Enterprise Linux 9",                // no CPE name
		"cpe:2.3:a:redhat:Quay:3:*:*:*:*:*:*:*",     // a formatted string
		"cpe:2.3:a:redhat:quay:3:*:*:*:*:*:*:*\x00", // the same one in lower case
	}
	detail := detailRecord{Name: "CVE-2025-0001"}
	for _, cpe := range sent {
		detail.AffectedRelease = append(detail.AffectedRelease, affectedRelease{ProductName: "Red Hat product", CPE: cpe})
	}
	p := detailToPatch(detail)

	want := []feed.AffectedCPE{
		{CPE: "cpe:2.3:a:redhat:enterprise_linux:9:*:appstream:*:*:*:*:*", CPENormalized: "cpe:2.3:a:redhat:enterprise_linux:9:*:appstream:*:*:*:*:*"},
		{CPE: "cpe:2.3:o:redhat:enterprise_linux:9:*:*:*:*:*:*:*", CPENormalized: "cpe:2.3:o:redhat:enterprise_linux:9:*:*:*:*:*:*:*"},
		{CPE: "cpe:2.3:a:redhat:Quay:3:*:*:*:*:*:*:*", CPENormalized: "cpe:2.3:a:redhat:quay:3:*:*:*:*:*:*:*"},
	}
	if !slices.Equal(p.AffectedCPEs, want) {
		t.Errorf("AffectedCPEs =\n%+v\nwant\n%+v", p.AffectedCPEs, want)
	}

	var enrichment struct {
		AffectedRelease []struct {
			CPE string `json:"cpe"`
		} `json:"affected_release"`
	}
	if err := json.Unmarshal(p.VendorEnrichment.Data, &enrichment); err != nil {
		t.Fatalf("parse enrichment: %v", err)
	}
	for i, release := range enrichment.AffectedRelease {
		if sentCPE := feed.StripNullBytes(sent[i]); release.CPE != sentCPE {
			t.Errorf("enrichment CPE %d = %q, want %q as sent", i, release.CPE, sentCPE)
		}
	}
}

// TestDetailToPatch_AffectedCPEsFromPackageState: a release Red Hat lists only in
// package_state is affected in every state but the two in which Red Hat does not say so.
func TestDetailToPatch_AffectedCPEsFromPackageState(t *testing.T) {
	t.Parallel()

	const rhel9 = "cpe:/o:redhat:enterprise_linux:9"
	stored := feed.AffectedCPE{
		CPE:           "cpe:2.3:o:redhat:enterprise_linux:9:*:*:*:*:*:*:*",
		CPENormalized: "cpe:2.3:o:redhat:enterprise_linux:9:*:*:*:*:*:*:*",
	}
	tests := []struct {
		name    string
		release []affectedRelease
		states  []string
		want    []feed.AffectedCPE
	}{
		{name: "affected", states: []string{"Affected"}, want: []feed.AffectedCPE{stored}},
		{name: "will not fix", states: []string{"Will not fix"}, want: []feed.AffectedCPE{stored}},
		{name: "fix deferred", states: []string{"Fix deferred"}, want: []feed.AffectedCPE{stored}},
		{name: "out of support", states: []string{"Out of support scope"}, want: []feed.AffectedCPE{stored}},
		{name: "a state Red Hat is not known to send", states: []string{"Pending review"}, want: []feed.AffectedCPE{stored}},
		{name: "not affected", states: []string{"Not affected"}},
		{name: "under investigation", states: []string{"Under investigation"}},
		{name: "one affected package of several", states: []string{"Not affected", "Under investigation", "Fix deferred", "Affected"}, want: []feed.AffectedCPE{stored}},
		{
			name:    "a fixed package beside one not affected",
			release: []affectedRelease{{CPE: rhel9}},
			states:  []string{"Not affected"},
			want:    []feed.AffectedCPE{stored},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			detail := detailRecord{Name: "CVE-2025-0001", AffectedRelease: tt.release}
			for _, state := range tt.states {
				detail.PackageState = append(detail.PackageState, packageState{FixState: state, CPE: rhel9, PackageName: "kernel"})
			}
			if got := detailToPatch(detail).AffectedCPEs; !slices.Equal(got, tt.want) {
				t.Errorf("AffectedCPEs = %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestDetailToPatch_VendorEnrichment(t *testing.T) {
	t.Parallel()

	detail := detailRecord{
		Name:           "CVE-2025-0001",
		ThreatSeverity: "Important",
		PublicDate:     "2025-01-15T00:00:00Z",
		Bugzilla: &bugzillaInfo{
			ID:          "2345678",
			URL:         "https://bugzilla.redhat.com/show_bug.cgi?id=2345678",
			Description: "CVE-2025-0001 xss in widget",
		},
		AffectedRelease: []affectedRelease{
			{
				ProductName: "RHEL 9",
				Advisory:    "RHSA-2025:0001",
				CPE:         "cpe:/a:redhat:enterprise_linux:9",
				Package:     "widget-1.2.3-4.el9",
			},
		},
		PackageState: []packageState{
			{
				ProductName: "RHEL 8",
				FixState:    "Affected",
				CPE:         "cpe:/a:redhat:enterprise_linux:8",
				PackageName: "widget",
			},
		},
		Mitigation:  &mitigationInfo{Value: "Disable the widget feature"},
		UpstreamFix: "widget 1.3.0",
	}

	p := detailToPatch(detail)
	if p.VendorEnrichment == nil {
		t.Fatal("VendorEnrichment should not be nil")
	}

	// VendorSeverity from threat_severity
	if p.VendorEnrichment.VendorSeverity == nil {
		t.Fatal("VendorSeverity should not be nil")
	}
	if *p.VendorEnrichment.VendorSeverity != "Important" {
		t.Errorf("VendorSeverity = %q, want %q", *p.VendorEnrichment.VendorSeverity, "Important")
	}

	// VendorFixState from worst-case package_state
	if p.VendorEnrichment.VendorFixState == nil {
		t.Fatal("VendorFixState should not be nil")
	}
	if *p.VendorEnrichment.VendorFixState != "Affected" {
		t.Errorf("VendorFixState = %q, want %q", *p.VendorEnrichment.VendorFixState, "Affected")
	}

	// Enrichment data
	var data map[string]any
	if err := json.Unmarshal(p.VendorEnrichment.Data, &data); err != nil {
		t.Fatalf("unmarshal enrichment data: %v", err)
	}

	// Check bugzilla
	bz, ok := data["bugzilla"].(map[string]any)
	if !ok {
		t.Fatalf("bugzilla not a map: %T", data["bugzilla"])
	}
	if bz["url"] != "https://bugzilla.redhat.com/show_bug.cgi?id=2345678" {
		t.Errorf("bugzilla.url = %v", bz["url"])
	}

	// Check mitigation
	if data["mitigation"] != "Disable the widget feature" {
		t.Errorf("mitigation = %v, want %q", data["mitigation"], "Disable the widget feature")
	}

	// Check upstream_fix
	if data["upstream_fix"] != "widget 1.3.0" {
		t.Errorf("upstream_fix = %v, want %q", data["upstream_fix"], "widget 1.3.0")
	}
}

// TestDetailToPatch_RedHatReleaseDate checks that each affected_release entry in
// the enrichment JSON carries Red Hat's release_date string unchanged, and that an
// entry Red Hat sent without a date has no release_date key.
func TestDetailToPatch_RedHatReleaseDate(t *testing.T) {
	t.Parallel()

	body := `{
		"name": "CVE-2025-0001",
		"affected_release": [
			{
				"product_name": "Red Hat Enterprise Linux 9",
				"release_date": "2025-01-20T00:00:00Z",
				"advisory": "RHSA-2025:0001",
				"cpe": "cpe:/a:redhat:enterprise_linux:9",
				"package": "widget-1.2.3-4.el9"
			},
			{
				"product_name": "Red Hat Enterprise Linux 8",
				"advisory": "RHSA-2025:0002",
				"cpe": "cpe:/a:redhat:enterprise_linux:8",
				"package": "widget-1.2.3-4.el8"
			}
		]
	}`
	detail, err := parseDetailResponse(strings.NewReader(body))
	if err != nil {
		t.Fatalf("parseDetailResponse: %v", err)
	}

	p := detailToPatch(*detail)
	if p.VendorEnrichment == nil {
		t.Fatal("VendorEnrichment should not be nil")
	}
	var data struct {
		AffectedRelease []map[string]string `json:"affected_release"`
	}
	if err := json.Unmarshal(p.VendorEnrichment.Data, &data); err != nil {
		t.Fatalf("unmarshal enrichment data: %v", err)
	}
	if len(data.AffectedRelease) != 2 {
		t.Fatalf("len(affected_release) = %d, want 2", len(data.AffectedRelease))
	}
	if got := data.AffectedRelease[0]["release_date"]; got != "2025-01-20T00:00:00Z" {
		t.Errorf("affected_release[0].release_date = %q, want %q", got, "2025-01-20T00:00:00Z")
	}
	if got, ok := data.AffectedRelease[1]["release_date"]; ok {
		t.Errorf("affected_release[1].release_date = %q, want no key", got)
	}
}

func TestDetailToPatch_WorstCaseFixState(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		states    []string
		wantWorst string
	}{
		{
			name:      "Affected wins over all",
			states:    []string{"Not affected", "Will not fix", "Affected", "Under investigation"},
			wantWorst: "Affected",
		},
		{
			name:      "Will not fix wins over lower",
			states:    []string{"Not affected", "Will not fix", "Fix deferred"},
			wantWorst: "Will not fix",
		},
		{
			name:      "Affected wins over Out of support scope",
			states:    []string{"Out of support scope", "Affected"},
			wantWorst: "Affected",
		},
		{
			name:      "Will not fix wins over Out of support scope",
			states:    []string{"Out of support scope", "Will not fix"},
			wantWorst: "Will not fix",
		},
		{
			name:      "Out of support scope wins over lower",
			states:    []string{"Under investigation", "Fix deferred", "Out of support scope", "Not affected"},
			wantWorst: "Out of support scope",
		},
		{
			name:      "Fix deferred wins over lower",
			states:    []string{"Under investigation", "Fix deferred", "Not affected"},
			wantWorst: "Fix deferred",
		},
		{
			name:      "Under investigation wins over Not affected",
			states:    []string{"Not affected", "Under investigation"},
			wantWorst: "Under investigation",
		},
		{
			name:      "single Not affected",
			states:    []string{"Not affected"},
			wantWorst: "Not affected",
		},
		{
			name:      "unknown state treated as unknown",
			states:    []string{"Not affected", "Something new"},
			wantWorst: "Something new",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var states []packageState
			for _, s := range tc.states {
				states = append(states, packageState{
					ProductName: "Some Product",
					FixState:    s,
					CPE:         "cpe:/a:redhat:test",
					PackageName: "test-pkg",
				})
			}

			detail := detailRecord{
				Name:         "CVE-2025-9999",
				PackageState: states,
			}

			p := detailToPatch(detail)
			if p.VendorEnrichment == nil {
				t.Fatal("VendorEnrichment should not be nil")
			}
			if p.VendorEnrichment.VendorFixState == nil {
				t.Fatal("VendorFixState should not be nil")
			}
			if *p.VendorEnrichment.VendorFixState != tc.wantWorst {
				t.Errorf("VendorFixState = %q, want %q", *p.VendorEnrichment.VendorFixState, tc.wantWorst)
			}
		})
	}
}

func TestDetailToPatch_CVSSParsing(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		cvss3      *cvss3Info
		wantScore  *float64
		wantVector *string
	}{
		{
			name: "valid score and vector",
			cvss3: &cvss3Info{
				BaseScore:     "7.5",
				ScoringVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
			},
			wantScore:  floatPtr(7.5),
			wantVector: strPtr("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
		},
		{
			name:       "nil cvss3",
			cvss3:      nil,
			wantScore:  nil,
			wantVector: nil,
		},
		{
			name: "unparseable score",
			cvss3: &cvss3Info{
				BaseScore:     "not-a-number",
				ScoringVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
			},
			wantScore:  nil,
			wantVector: nil,
		},
		{
			name: "empty score string",
			cvss3: &cvss3Info{
				BaseScore:     "",
				ScoringVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
			},
			wantScore:  nil,
			wantVector: nil,
		},
		// strconv.ParseFloat accepts these spellings without error. A non-finite
		// score cannot be marshaled to JSON, so merge.Ingest would fail on it.
		{
			name:       "NaN score",
			cvss3:      &cvss3Info{BaseScore: "NaN", ScoringVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"},
			wantScore:  nil,
			wantVector: nil,
		},
		{
			name:       "lowercase nan score",
			cvss3:      &cvss3Info{BaseScore: "nan", ScoringVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"},
			wantScore:  nil,
			wantVector: nil,
		},
		{
			name:       "Inf score",
			cvss3:      &cvss3Info{BaseScore: "Inf", ScoringVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"},
			wantScore:  nil,
			wantVector: nil,
		},
		{
			name:       "+Infinity score",
			cvss3:      &cvss3Info{BaseScore: "+Infinity", ScoringVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"},
			wantScore:  nil,
			wantVector: nil,
		},
		{
			name:       "-Inf score",
			cvss3:      &cvss3Info{BaseScore: "-Inf", ScoringVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"},
			wantScore:  nil,
			wantVector: nil,
		},
		{
			name:       "overflowing score",
			cvss3:      &cvss3Info{BaseScore: "1e400", ScoringVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"},
			wantScore:  nil,
			wantVector: nil,
		},
		{
			name: "score of 10.0",
			cvss3: &cvss3Info{
				BaseScore:     "10.0",
				ScoringVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
			},
			wantScore:  floatPtr(10.0),
			wantVector: strPtr("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"),
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			detail := detailRecord{
				Name:  "CVE-2025-0001",
				CVSS3: tc.cvss3,
			}

			p := detailToPatch(detail)

			if tc.wantScore == nil {
				if p.CVSSv3Score != nil {
					t.Errorf("CVSSv3Score = %v, want nil", *p.CVSSv3Score)
				}
			} else {
				if p.CVSSv3Score == nil {
					t.Fatal("CVSSv3Score should not be nil")
				}
				if *p.CVSSv3Score != *tc.wantScore {
					t.Errorf("CVSSv3Score = %v, want %v", *p.CVSSv3Score, *tc.wantScore)
				}
			}

			if tc.wantVector == nil {
				if p.CVSSv3Vector != nil {
					t.Errorf("CVSSv3Vector = %q, want nil", *p.CVSSv3Vector)
				}
			} else {
				if p.CVSSv3Vector == nil {
					t.Fatal("CVSSv3Vector should not be nil")
				}
				if *p.CVSSv3Vector != *tc.wantVector {
					t.Errorf("CVSSv3Vector = %q, want %q", *p.CVSSv3Vector, *tc.wantVector)
				}
			}
		})
	}
}

func TestDetailToPatch_MissingFields(t *testing.T) {
	t.Parallel()

	// Minimal detail: only name field
	detail := detailRecord{
		Name: "CVE-2025-0001",
	}

	p := detailToPatch(detail)
	if p.CVEID != "CVE-2025-0001" {
		t.Errorf("CVEID = %q, want %q", p.CVEID, "CVE-2025-0001")
	}
	if p.SourceID != p.CVEID {
		t.Errorf("SourceID = %q, want %q (same as CVEID)", p.SourceID, p.CVEID)
	}
	if p.DescriptionPrimary != nil {
		t.Errorf("DescriptionPrimary should be nil for missing details, got %q", *p.DescriptionPrimary)
	}
	if p.CVSSv3Score != nil {
		t.Errorf("CVSSv3Score should be nil, got %v", *p.CVSSv3Score)
	}
	if p.CVSSv3Vector != nil {
		t.Errorf("CVSSv3Vector should be nil, got %q", *p.CVSSv3Vector)
	}
	if p.DatePublished != nil {
		t.Errorf("DatePublished should be nil, got %v", *p.DatePublished)
	}
	if len(p.CWEIDs) != 0 {
		t.Errorf("CWEIDs should be empty, got %v", p.CWEIDs)
	}
	if len(p.References) != 0 {
		t.Errorf("References should be empty, got %v", p.References)
	}
	if len(p.AffectedCPEs) != 0 {
		t.Errorf("AffectedCPEs should be empty, got %v", p.AffectedCPEs)
	}
}

func TestDetailToPatch_CWEChainTakesFirst(t *testing.T) {
	t.Parallel()

	detail := detailRecord{
		Name: "CVE-2025-0001",
		CWE:  "CWE-79->CWE-80",
	}

	p := detailToPatch(detail)
	if len(p.CWEIDs) != 1 {
		t.Fatalf("len(CWEIDs) = %d, want 1", len(p.CWEIDs))
	}
	if p.CWEIDs[0] != "CWE-79" {
		t.Errorf("CWEIDs[0] = %q, want %q (first in chain)", p.CWEIDs[0], "CWE-79")
	}
}

// --- Fetch integration tests ---

func TestFetch_Success(t *testing.T) {
	t.Parallel()

	listResp := `[
		{"CVE": "CVE-2025-0001", "severity": "important", "public_date": "2025-01-15T00:00:00Z"},
		{"CVE": "CVE-2025-0002", "severity": "moderate", "public_date": "2025-01-16T00:00:00Z"}
	]`

	detailResp1 := `{
		"name": "CVE-2025-0001",
		"threat_severity": "Important",
		"public_date": "2025-01-15T00:00:00Z",
		"details": ["XSS vulnerability"],
		"cvss3": {"cvss3_base_score": "8.8", "cvss3_scoring_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H"}
	}`

	detailResp2 := `{
		"name": "CVE-2025-0002",
		"threat_severity": "Moderate",
		"public_date": "2025-01-16T00:00:00Z",
		"details": ["Info disclosure"]
	}`

	var requestCount atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestCount.Add(1)
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, "/cve.json"):
			_, _ = w.Write([]byte(listResp))
		case strings.HasSuffix(r.URL.Path, "/cve/CVE-2025-0001.json"):
			_, _ = w.Write([]byte(detailResp1))
		case strings.HasSuffix(r.URL.Path, "/cve/CVE-2025-0002.json"):
			_, _ = w.Write([]byte(detailResp2))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer ts.Close()

	client := &http.Client{
		Transport: reroute.To(ts.URL),
	}
	adapter := newTestAdapter(client)

	result, err := adapter.Fetch(context.Background(), walkCursor(1))
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if len(result.Patches) != 2 {
		t.Fatalf("len(Patches) = %d, want 2", len(result.Patches))
	}
	if result.Patches[0].CVEID != "CVE-2025-0001" {
		t.Errorf("Patches[0].CVEID = %q, want CVE-2025-0001", result.Patches[0].CVEID)
	}
	if result.Patches[1].CVEID != "CVE-2025-0002" {
		t.Errorf("Patches[1].CVEID = %q, want CVE-2025-0002", result.Patches[1].CVEID)
	}
	if result.SourceMeta.SourceName != SourceName {
		t.Errorf("SourceName = %q, want %q", result.SourceMeta.SourceName, SourceName)
	}

	// 1 list request + 2 detail requests = 3 total
	if requestCount.Load() != 3 {
		t.Errorf("requestCount = %d, want 3", requestCount.Load())
	}

	// NextCursor should be set even on a partial page
	if result.NextCursor == nil {
		t.Fatal("NextCursor should not be nil — the position must be saved on the last page")
	}

	// 2 entries < listPageSize, so this is the last page.
	if !result.LastPage {
		t.Error("LastPage should be true — fewer entries than page size")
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

func TestFetch_DetailNotFound(t *testing.T) {
	t.Parallel()

	listResp := `[
		{"CVE": "CVE-2025-0001", "severity": "important"},
		{"CVE": "CVE-2025-0002", "severity": "moderate"}
	]`

	detailResp2 := `{
		"name": "CVE-2025-0002",
		"threat_severity": "Moderate",
		"public_date": "2025-01-16T00:00:00Z",
		"details": ["Info disclosure"]
	}`

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, "/cve.json"):
			_, _ = w.Write([]byte(listResp))
		case strings.HasSuffix(r.URL.Path, "/cve/CVE-2025-0001.json"):
			// 404 on this detail endpoint
			w.WriteHeader(http.StatusNotFound)
		case strings.HasSuffix(r.URL.Path, "/cve/CVE-2025-0002.json"):
			_, _ = w.Write([]byte(detailResp2))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer ts.Close()

	client := &http.Client{
		Transport: reroute.To(ts.URL),
	}
	adapter := newTestAdapter(client)

	// Capture log output to verify the 404 warning
	var logBuf bytes.Buffer
	adapter.log = slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn}))

	result, err := adapter.Fetch(context.Background(), walkCursor(1))
	if err != nil {
		t.Fatalf("Fetch should not error on 404 detail, got: %v", err)
	}
	// Only the second CVE should have a patch
	if len(result.Patches) != 1 {
		t.Fatalf("len(Patches) = %d, want 1 (404 detail skipped)", len(result.Patches))
	}
	if result.Patches[0].CVEID != "CVE-2025-0002" {
		t.Errorf("Patches[0].CVEID = %q, want CVE-2025-0002", result.Patches[0].CVEID)
	}

	// Verify warning was logged for the 404
	logOutput := logBuf.String()
	if !strings.Contains(logOutput, "detail 404") {
		t.Errorf("expected log to contain 'detail 404', got %q", logOutput)
	}
	if !strings.Contains(logOutput, "CVE-2025-0001") {
		t.Errorf("expected log to contain 'CVE-2025-0001', got %q", logOutput)
	}
}

func TestFetch_NonFiniteCVSSScoreDropped(t *testing.T) {
	t.Parallel()

	listResp := `[{"CVE": "CVE-2025-0001"}]`
	detailResp := `{
		"name": "CVE-2025-0001",
		"public_date": "2025-01-15T00:00:00Z",
		"cvss3": {"cvss3_base_score": "NaN", "cvss3_scoring_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"},
		"details": ["Score field holds NaN"]
	}`

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, "/cve.json"):
			_, _ = w.Write([]byte(listResp))
		case strings.HasSuffix(r.URL.Path, "/cve/CVE-2025-0001.json"):
			_, _ = w.Write([]byte(detailResp))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer ts.Close()

	client := &http.Client{
		Transport: reroute.To(ts.URL),
	}
	adapter := newTestAdapter(client)

	var logBuf bytes.Buffer
	adapter.log = slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn}))

	result, err := adapter.Fetch(context.Background(), walkCursor(1))
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if len(result.Patches) != 1 {
		t.Fatalf("len(Patches) = %d, want 1 (the record is kept without its score)", len(result.Patches))
	}
	p := result.Patches[0]
	if p.CVSSv3Score != nil {
		t.Errorf("CVSSv3Score = %v, want nil", *p.CVSSv3Score)
	}
	if p.DescriptionPrimary == nil || *p.DescriptionPrimary != "Score field holds NaN" {
		t.Errorf("DescriptionPrimary = %v, want the record's description", p.DescriptionPrimary)
	}
	// merge.Ingest marshals the patch before anything else; a non-finite score
	// would make it refuse the whole record.
	if _, err := json.Marshal(p); err != nil {
		t.Errorf("json.Marshal(patch) = %v, want nil", err)
	}

	logOutput := logBuf.String()
	if !strings.Contains(logOutput, "redhat: dropping unusable CVSS v3 score") {
		t.Errorf("expected warning about the dropped score, got %q", logOutput)
	}
	if !strings.Contains(logOutput, "CVE-2025-0001") || !strings.Contains(logOutput, "NaN") {
		t.Errorf("expected warning to name the CVE and the raw score, got %q", logOutput)
	}
}

// TestFetch_UnusableCPELogged: a CPE that is left out is logged with its CVE, and the
// rest of the record is kept.
func TestFetch_UnusableCPELogged(t *testing.T) {
	t.Parallel()

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(r.URL.Path, "/cve.json") {
			_, _ = w.Write([]byte(`[{"CVE": "CVE-2025-0001"}]`))
			return
		}
		_, _ = w.Write([]byte(`{
			"name": "CVE-2025-0001",
			"affected_release": [
				{"product_name": "Product A", "cpe": "cpe:/a:redhat:a++"},
				{"product_name": "Product B", "cpe": "cpe:/a:redhat:b:1"},
				{"product_name": "Product C", "cpe": ""}
			],
			"package_state": [
				{"product_name": "Product D", "fix_state": "Affected", "package_name": "d1", "cpe": "cpe:/a:redhat:d++"},
				{"product_name": "Product D", "fix_state": "Affected", "package_name": "d2", "cpe": "cpe:/a:redhat:d++"},
				{"product_name": "Product E", "fix_state": "Not affected", "package_name": "e", "cpe": "cpe:/a:redhat:e++"}
			]
		}`))
	}))
	defer ts.Close()
	adapter := newTestAdapter(&http.Client{Transport: reroute.To(ts.URL)})
	var logBuf bytes.Buffer
	adapter.log = slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn}))

	result, err := adapter.Fetch(context.Background(), walkCursor(1))
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if len(result.Patches) != 1 || len(result.Patches[0].AffectedCPEs) != 1 {
		t.Fatalf("Patches = %+v, want one record with one CPE", result.Patches)
	}
	logged := logBuf.String()
	if strings.Count(logged, "\n") != 2 || strings.Count(logged, "redhat: dropping unusable CPE") != 2 ||
		strings.Count(logged, "cve_id=CVE-2025-0001") != 2 ||
		!strings.Contains(logged, "cpe_raw=cpe:/a:redhat:a++") || !strings.Contains(logged, "cpe_raw=cpe:/a:redhat:d++") {
		t.Errorf("log = %q, want one warning for each unusable CPE of an affected product", logged)
	}
}

// TestParseDetailResponse_FixStateSpelling: a state Red Hat is known to send is read in
// any letter case and spacing, so a different spelling of "Not affected" does not make
// every product it covers affected. Any other value is kept as sent.
func TestParseDetailResponse_FixStateSpelling(t *testing.T) {
	t.Parallel()

	tests := []struct{ sent, want string }{
		{"Not affected", "Not affected"},
		{"NOT AFFECTED", "Not affected"},
		{" not  affected\n", "Not affected"},
		{"Under Investigation", "Under investigation"},
		{"will not fix", "Will not fix"},
		{"Pending review", "Pending review"},
		{"", ""},
	}
	for _, tt := range tests {
		t.Run(tt.sent, func(t *testing.T) {
			t.Parallel()
			entry, err := json.Marshal(map[string]string{"fix_state": tt.sent, "package_name": "kernel", "cpe": "cpe:/o:redhat:enterprise_linux:9"})
			if err != nil {
				t.Fatalf("Marshal: %v", err)
			}
			for form, body := range map[string]string{"list": "[" + string(entry) + "]", "single": string(entry)} {
				detail, err := parseDetailResponse(strings.NewReader(`{"name": "CVE-2025-0001", "package_state": ` + body + `}`))
				if err != nil {
					t.Fatalf("%s: parseDetailResponse: %v", form, err)
				}
				if got := detail.PackageState[0].FixState; got != tt.want {
					t.Errorf("%s: FixState = %q, want %q", form, got, tt.want)
				}
			}
		})
	}
}

// TestFetch_UnknownFixStateLogged: a state Red Hat is not known to send counts as
// affected and is logged once with its CVE, however many packages have it.
func TestFetch_UnknownFixStateLogged(t *testing.T) {
	t.Parallel()

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(r.URL.Path, "/cve.json") {
			_, _ = w.Write([]byte(`[{"CVE": "CVE-2025-0001"}]`))
			return
		}
		_, _ = w.Write([]byte(`{
			"name": "CVE-2025-0001",
			"package_state": [
				{"fix_state": "Pending review", "package_name": "a", "cpe": "cpe:/a:redhat:a:1"},
				{"fix_state": "Pending review", "package_name": "b", "cpe": "cpe:/a:redhat:a:1"},
				{"fix_state": "not affected", "package_name": "c", "cpe": "cpe:/a:redhat:c:1"},
				{"fix_state": "Out of support scope", "package_name": "d", "cpe": "cpe:/a:redhat:d:1"}
			]
		}`))
	}))
	defer ts.Close()
	adapter := newTestAdapter(&http.Client{Transport: reroute.To(ts.URL)})
	var logBuf bytes.Buffer
	adapter.log = slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn}))

	result, err := adapter.Fetch(context.Background(), walkCursor(1))
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if len(result.Patches) != 1 {
		t.Fatalf("len(Patches) = %d, want 1", len(result.Patches))
	}
	var cpes []string
	for _, cpe := range result.Patches[0].AffectedCPEs {
		cpes = append(cpes, cpe.CPE)
	}
	if want := []string{"cpe:2.3:a:redhat:a:1:*:*:*:*:*:*:*", "cpe:2.3:a:redhat:d:1:*:*:*:*:*:*:*"}; !slices.Equal(cpes, want) {
		t.Errorf("AffectedCPEs = %q, want %q", cpes, want)
	}
	logged := logBuf.String()
	if strings.Count(logged, "\n") != 1 || !strings.Contains(logged, "redhat: unknown fix state counts as affected") ||
		!strings.Contains(logged, "cve_id=CVE-2025-0001") || !strings.Contains(logged, `fix_state="Pending review"`) {
		t.Errorf("log = %q, want one warning that names the CVE and the state", logged)
	}
}

func TestFetch_Pagination(t *testing.T) {
	t.Parallel()

	// Simulate a full page of 100 items to trigger pagination cursor
	listPage1 := make([]listEntry, 100)
	for i := range listPage1 {
		listPage1[i] = listEntry{CVE: "CVE-2025-" + padInt(i+1)}
	}
	listPage1JSON, _ := json.Marshal(listPage1)

	// Page 2 returns fewer than 100 items (end of pagination)
	listPage2 := `[{"CVE": "CVE-2025-0101"}]`

	var requestCount atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestCount.Add(1)
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, "/cve.json"):
			page := r.URL.Query().Get("page")
			if page == "" || page == "1" {
				_, _ = w.Write(listPage1JSON)
			} else {
				_, _ = w.Write([]byte(listPage2))
			}
		case strings.Contains(r.URL.Path, "/cve/CVE-"):
			// Return minimal detail for any CVE; extract CVE ID from path
			idx := strings.LastIndex(r.URL.Path, "/cve/")
			cveID := r.URL.Path[idx+len("/cve/"):]
			cveID = strings.TrimSuffix(cveID, ".json")
			_, _ = w.Write([]byte(`{"name":"` + cveID + `","details":["test"]}`)) //nolint:gosec // G705: test httptest server, not user input
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer ts.Close()

	client := &http.Client{
		Transport: reroute.To(ts.URL),
	}
	adapter := newTestAdapter(client)

	// First fetch: should get 100 CVEs and return a NextCursor for page 2
	result, err := adapter.Fetch(context.Background(), walkCursor(1))
	if err != nil {
		t.Fatalf("Fetch page 1: %v", err)
	}
	if len(result.Patches) != 100 {
		t.Fatalf("len(Patches) page 1 = %d, want 100", len(result.Patches))
	}
	if result.NextCursor == nil {
		t.Fatal("NextCursor should not be nil for a full page (100 items)")
	}
	if result.LastPage {
		t.Error("LastPage should be false when a full page of entries is returned")
	}

	// Verify cursor has page 2
	var cur Cursor
	if err := json.Unmarshal(result.NextCursor, &cur); err != nil {
		t.Fatalf("unmarshal cursor: %v", err)
	}
	if cur.Page != 2 {
		t.Errorf("cursor.Page = %d, want 2", cur.Page)
	}
	if cur.CaughtUp {
		t.Error("cursor.CaughtUp = true after a full first page; the walk has not finished")
	}
	if !cur.NextPass.Equal(walkNextPass) {
		t.Errorf("cursor.NextPass = %v after page 1, want the walk's %v", cur.NextPass, walkNextPass)
	}

	// Second fetch: use returned cursor for page 2
	result2, err := adapter.Fetch(context.Background(), result.NextCursor)
	if err != nil {
		t.Fatalf("Fetch page 2: %v", err)
	}
	if len(result2.Patches) != 1 {
		t.Fatalf("len(Patches) page 2 = %d, want 1", len(result2.Patches))
	}
	// Page 2 has fewer than 100, so NextCursor should leave the walk
	if result2.NextCursor == nil {
		t.Fatal("NextCursor should not be nil — the position must be saved on the last page")
	}
	var lastCur Cursor
	if err := json.Unmarshal(result2.NextCursor, &lastCur); err != nil {
		t.Fatalf("unmarshal last-page cursor: %v", err)
	}
	if lastCur.Page != 0 {
		t.Errorf("Page should be 0 (reset) on last page, got %d", lastCur.Page)
	}
	if !lastCur.CaughtUp {
		t.Error("cursor.CaughtUp = false after the last page; the walk has finished")
	}
	if !lastCur.ChangedAt.Equal(walkNextPass) || !lastCur.NextPass.IsZero() {
		t.Errorf("cursor after the walk = %+v, want a pass over changes.csv from %v", lastCur, walkNextPass)
	}
}

// padInt pads an integer to 4 digits for CVE ID generation in tests.
func padInt(n int) string {
	s := ""
	if n < 10 {
		s = "000"
	} else if n < 100 {
		s = "00"
	} else if n < 1000 {
		s = "0"
	}
	return s + itoa(n)
}

// itoa converts int to string without importing strconv in tests.
func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	digits := ""
	for n > 0 {
		digits = string(rune('0'+n%10)) + digits
		n /= 10
	}
	return digits
}

func TestFetch_InvalidCursorTime(t *testing.T) {
	t.Parallel()

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Error("should not make HTTP request with invalid cursor time")
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	client := &http.Client{
		Transport: reroute.To(ts.URL),
	}
	adapter := newTestAdapter(client)

	cursorJSON := json.RawMessage(`{"changed_at":"'; DROP TABLE cves; --","caught_up":true}`)

	_, err := adapter.Fetch(context.Background(), cursorJSON)
	if err == nil {
		t.Fatal("expected error for invalid cursor time, got nil")
	}
	if !strings.Contains(err.Error(), "redhat: parse cursor") {
		t.Errorf("error = %q, want 'redhat: parse cursor'", err.Error())
	}
}

func TestFetch_DetailHTTPError(t *testing.T) {
	t.Parallel()

	listResp := `[{"CVE": "CVE-2025-0001"}]`

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, "/cve.json"):
			_, _ = w.Write([]byte(listResp))
		case strings.Contains(r.URL.Path, "/cve/CVE-"):
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer ts.Close()

	client := &http.Client{
		Transport: reroute.To(ts.URL),
	}
	adapter := newTestAdapter(client)

	_, err := adapter.Fetch(context.Background(), walkCursor(1))
	if err == nil {
		t.Fatal("expected error for HTTP 500 on detail, got nil")
	}
	if !strings.Contains(err.Error(), "HTTP 500") {
		t.Errorf("error = %q, want 'HTTP 500'", err.Error())
	}
}

func TestParseDetailResponse_PolymorphicSingleObject(t *testing.T) {
	t.Parallel()

	// Red Hat API returns single object instead of array when exactly one entry exists.
	body := `{
		"name": "CVE-2025-9999",
		"threat_severity": "Moderate",
		"affected_release": {
			"product_name": "RHEL 9",
			"advisory": "RHSA-2025:9999",
			"cpe": "cpe:/a:redhat:enterprise_linux:9",
			"package": "widget-2.0-1.el9"
		},
		"package_state": {
			"product_name": "RHEL 8",
			"fix_state": "Not affected",
			"cpe": "cpe:/a:redhat:enterprise_linux:8",
			"package_name": "widget"
		}
	}`

	detail, err := parseDetailResponse(strings.NewReader(body))
	if err != nil {
		t.Fatalf("parseDetailResponse: %v", err)
	}
	if len(detail.AffectedRelease) != 1 {
		t.Fatalf("len(AffectedRelease) = %d, want 1", len(detail.AffectedRelease))
	}
	if detail.AffectedRelease[0].Advisory != "RHSA-2025:9999" {
		t.Errorf("AffectedRelease[0].Advisory = %q, want %q", detail.AffectedRelease[0].Advisory, "RHSA-2025:9999")
	}
	if len(detail.PackageState) != 1 {
		t.Fatalf("len(PackageState) = %d, want 1", len(detail.PackageState))
	}
	if detail.PackageState[0].FixState != "Not affected" {
		t.Errorf("PackageState[0].FixState = %q, want %q", detail.PackageState[0].FixState, "Not affected")
	}
}

func TestDetailToPatch_NilVendorEnrichment(t *testing.T) {
	t.Parallel()

	// A detail with no enrichment data should return nil VendorEnrichment.
	detail := detailRecord{
		Name: "CVE-2025-0001",
	}

	p := detailToPatch(detail)
	if p.VendorEnrichment != nil {
		t.Error("VendorEnrichment should be nil when no enrichment data exists")
	}
}

func TestFetch_ListHTTPError(t *testing.T) {
	t.Parallel()

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer ts.Close()

	client := &http.Client{
		Transport: reroute.To(ts.URL),
	}
	adapter := newTestAdapter(client)

	_, err := adapter.Fetch(context.Background(), walkCursor(1))
	if err == nil {
		t.Fatal("expected error for HTTP 500 on list, got nil")
	}
	if !strings.Contains(err.Error(), "HTTP 500") {
		t.Errorf("error = %q, want 'HTTP 500'", err.Error())
	}
}

func TestParseDetailResponse_ErrorPrefix(t *testing.T) {
	t.Parallel()

	_, err := parseDetailResponse(strings.NewReader(`{invalid`))
	if err == nil {
		t.Fatal("expected error for invalid JSON")
	}
	msg := err.Error()
	// Should NOT contain "redhat:" prefix — caller adds the prefix with CVE context
	if strings.HasPrefix(msg, "redhat:") {
		t.Errorf("parseDetailResponse should not prefix errors with 'redhat:', got: %s", msg)
	}
}

func TestFetch_LastPageAdvancesCursor(t *testing.T) {
	t.Parallel()

	// A partial page (< 100 items) signals end of pagination.
	// The adapter must still return a non-nil NextCursor, holding the position
	// in changes.csv the walk began with, so the next run sees what changed since.
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, "/cve.json"):
			_, _ = w.Write([]byte(`[{"CVE":"CVE-2025-0001"}]`))
		case strings.Contains(r.URL.Path, "/cve/CVE-"):
			_, _ = w.Write([]byte(`{"name":"CVE-2025-0001","details":["test"]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer ts.Close()

	client := &http.Client{
		Transport: reroute.To(ts.URL),
	}
	adapter := newTestAdapter(client)

	result, err := adapter.Fetch(context.Background(), walkCursor(7))
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if result.NextCursor == nil {
		t.Fatal("NextCursor must not be nil on last page — the position must be saved")
	}
	var cur Cursor
	if err := json.Unmarshal(result.NextCursor, &cur); err != nil {
		t.Fatalf("unmarshal cursor: %v", err)
	}
	if !cur.ChangedAt.Equal(walkNextPass) {
		t.Errorf("ChangedAt = %v, want the walk's NextPass %v", cur.ChangedAt, walkNextPass)
	}
	if !cur.CaughtUp {
		t.Error("CaughtUp = false after the last list page")
	}
	if cur.Page != 0 {
		t.Errorf("Page should be 0 (reset) on last page, got %d", cur.Page)
	}
}

// --- test helpers ---

// walkNextPass is the changes.csv position in the cursors walkCursor returns.
var walkNextPass = time.Date(2026, 12, 20, 14, 0, 0, 0, time.UTC)

// walkCursor returns the cursor of a walk about to fetch the given list page.
func walkCursor(page int) json.RawMessage {
	cursor, _ := json.Marshal(Cursor{Page: page, NextPass: walkNextPass})
	return cursor
}

// newTestAdapter creates an adapter with an unlimited rate limiter for fast tests.
func newTestAdapter(client *http.Client) *Adapter {
	a := New(client)
	a.rateLimiter = rate.NewLimiter(rate.Inf, 1)
	return a
}

// TestNew_RateLimitIsOneRequestPer500ms pins the limiter New configures. The other
// tests, the golden tests included, replace it so they do not wait on it.
func TestNew_RateLimitIsOneRequestPer500ms(t *testing.T) {
	t.Parallel()
	a := New(nil)
	if got, want := a.rateLimiter.Limit(), rate.Every(500*time.Millisecond); got != want {
		t.Errorf("rate limit = %v per second, want %v (one request per 500 ms)", got, want)
	}
	if got := a.rateLimiter.Burst(); got != 1 {
		t.Errorf("burst = %d, want 1", got)
	}
}

// fetchWithLimiter runs one Fetch against a fixture server that lists two CVEs,
// with the adapter's limiter replaced by lim, and returns the number of requests
// the server received and the error that ended Fetch or its page.
func fetchWithLimiter(t *testing.T, ctx context.Context, lim *rate.Limiter) (int32, error) {
	t.Helper()
	var requests atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, "/cve.json"):
			_, _ = w.Write([]byte(`[{"CVE": "CVE-2025-0001", "severity": "important", "public_date": "2025-01-15T00:00:00Z"},
				{"CVE": "CVE-2025-0002", "severity": "moderate", "public_date": "2025-01-16T00:00:00Z"}]`))
		case strings.HasSuffix(r.URL.Path, "/cve/CVE-2025-0001.json"):
			_, _ = w.Write([]byte(`{"name": "CVE-2025-0001", "threat_severity": "Important", "public_date": "2025-01-15T00:00:00Z"}`))
		case strings.HasSuffix(r.URL.Path, "/cve/CVE-2025-0002.json"):
			_, _ = w.Write([]byte(`{"name": "CVE-2025-0002", "threat_severity": "Moderate", "public_date": "2025-01-16T00:00:00Z"}`))
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
			http.Error(w, "unexpected request", http.StatusNotFound)
		}
	}))
	defer ts.Close()

	a := New(&http.Client{Transport: reroute.To(ts.URL)})
	a.rateLimiter = lim
	result, err := a.Fetch(ctx, walkCursor(1))
	if err == nil {
		err = result.Interrupted
	}
	return requests.Load(), err
}

// TestFetch_RateLimitRefusedBeforeListRequest checks Fetch waits on the limiter
// before it requests the list page: a limiter that refuses at once stops it
// before any request.
func TestFetch_RateLimitRefusedBeforeListRequest(t *testing.T) {
	t.Parallel()
	requests, err := fetchWithLimiter(t, context.Background(), rate.NewLimiter(0, 0))
	if err == nil || !strings.Contains(err.Error(), "redhat: rate limit") {
		t.Errorf("Fetch error = %v, want a redhat rate limit error", err)
	}
	if requests != 0 {
		t.Errorf("server received %d requests, want 0", requests)
	}
}

// TestFetch_RateLimitRefusedBeforeDetailRequest checks Fetch waits on the limiter
// before each detail request: the limiter grants the list request and the first
// detail request, and refuses the next wait at once, because the context has a
// deadline and no token will come. With one wait for all details, both would be
// fetched.
func TestFetch_RateLimitRefusedBeforeDetailRequest(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	requests, err := fetchWithLimiter(t, ctx, rate.NewLimiter(0, 2))
	if err == nil || !strings.Contains(err.Error(), "redhat: rate limit") {
		t.Errorf("Fetch error = %v, want a redhat rate limit error", err)
	}
	if requests != 2 {
		t.Errorf("server received %d requests, want 2 (the list page and the first detail)", requests)
	}
}

func floatPtr(f float64) *float64 { return &f }
func strPtr(s string) *string     { return &s }
