// ABOUTME: Unit tests for the KEV feed adapter's pure parse/convert functions.
// ABOUTME: Covers parseKEV streaming parser, recordToPatch conversion, and extractCWEs helper.
package kev

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/scarson/cvert-ops/internal/testutil/defaultlog"

	"github.com/scarson/cvert-ops/internal/testutil/reroute"

	"github.com/scarson/cvert-ops/internal/feed"
)

func TestParseKEV_FullCatalog(t *testing.T) {
	t.Parallel()

	body := `{
		"title": "CISA KEV Catalog",
		"catalogVersion": "2024.09.03",
		"dateReleased": "2024-09-03",
		"count": 2,
		"vulnerabilities": [
			{
				"cveID": "CVE-2024-1111",
				"vendorProject": "Acme",
				"product": "Widget",
				"vulnerabilityName": "Acme Widget RCE",
				"dateAdded": "2024-08-01",
				"shortDescription": "Remote code execution in Widget",
				"requiredAction": "Apply update",
				"dueDate": "2024-09-01",
				"knownRansomwareCampaignUse": "Known",
				"notes": "",
				"cwes": ["CWE-78"]
			},
			{
				"cveID": "CVE-2024-2222",
				"vendorProject": "Beta Corp",
				"product": "Gadget",
				"vulnerabilityName": "Beta Gadget SQLi",
				"dateAdded": "2024-09-02",
				"shortDescription": "SQL injection in Gadget",
				"requiredAction": "Apply update",
				"dueDate": "2024-10-02",
				"knownRansomwareCampaignUse": "Unknown",
				"notes": "Patch available"
			}
		]
	}`

	patches, next, err := parseKEV(strings.NewReader(body), Cursor{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if next.CatalogVersion != "2024.09.03" {
		t.Errorf("catalogVersion = %q, want %q", next.CatalogVersion, "2024.09.03")
	}
	if next.DateReleased != "2024-09-03" {
		t.Errorf("dateReleased = %q, want %q", next.DateReleased, "2024-09-03")
	}
	if len(patches) != 2 {
		t.Fatalf("len(patches) = %d, want 2", len(patches))
	}
	if patches[0].CVEID != "CVE-2024-1111" {
		t.Errorf("patches[0].CVEID = %q, want %q", patches[0].CVEID, "CVE-2024-1111")
	}
	if patches[1].CVEID != "CVE-2024-2222" {
		t.Errorf("patches[1].CVEID = %q, want %q", patches[1].CVEID, "CVE-2024-2222")
	}
}

func TestParseKEV_ShortCircuit(t *testing.T) {
	t.Parallel()

	body := `{
		"catalogVersion": "2024.09.03",
		"dateReleased": "2024-09-03",
		"vulnerabilities": [
			{
				"cveID": "CVE-2024-1111",
				"dateAdded": "2024-08-01",
				"shortDescription": "Should be skipped"
			}
		]
	}`

	patches, next, err := parseKEV(strings.NewReader(body), Cursor{CatalogVersion: "2024.09.03", PatchVersion: patchVersion})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if next.CatalogVersion != "2024.09.03" {
		t.Errorf("catalogVersion = %q, want %q", next.CatalogVersion, "2024.09.03")
	}
	if next.DateReleased != "2024-09-03" {
		t.Errorf("dateReleased = %q, want %q", next.DateReleased, "2024-09-03")
	}
	if len(patches) != 0 {
		t.Errorf("expected empty patches on short-circuit, got %d", len(patches))
	}
}

// A stored cursor whose patch version is not patchVersion was written by a
// binary that emitted a different patch shape, so its stored source rows lack
// fields: the unchanged catalogue is emitted again to rewrite them.
func TestParseKEV_PatchVersionMismatchEmitsCatalog(t *testing.T) {
	t.Parallel()

	body := `{
		"catalogVersion": "2024.09.03",
		"dateReleased": "2024-09-03",
		"vulnerabilities": [
			{
				"cveID": "CVE-2024-1111",
				"dateAdded": "2024-08-01",
				"dueDate": "2024-08-22",
				"knownRansomwareCampaignUse": "Known"
			}
		]
	}`

	for name, stored := range map[string]Cursor{
		"no patch version":    {CatalogVersion: "2024.09.03", DateReleased: "2024-09-03"},
		"other patch version": {CatalogVersion: "2024.09.03", DateReleased: "2024-09-03", PatchVersion: patchVersion + 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			patches, next, err := parseKEV(strings.NewReader(body), stored)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if next.CatalogVersion != "2024.09.03" {
				t.Errorf("catalogVersion = %q, want %q", next.CatalogVersion, "2024.09.03")
			}
			if len(patches) != 1 {
				t.Fatalf("len(patches) = %d, want 1 (catalogue emitted again)", len(patches))
			}
			if p := patches[0]; p.KEVRansomwareUse == nil || !*p.KEVRansomwareUse || p.KEVDueDate == nil {
				t.Errorf("patch KEV fields = ransomware %v, due %v; want ransomware true and a due date", p.KEVRansomwareUse, p.KEVDueDate)
			}
		})
	}
}

func TestParseKEV_BodyEndingInsideRecordReturnsError(t *testing.T) {
	t.Parallel()

	// A connection closed mid-catalog: the decoder's error is sticky, so a
	// skip-and-continue loop would spin on the unread record forever.
	body := `{
		"catalogVersion": "2024.09.03",
		"dateReleased": "2024-09-03",
		"vulnerabilities": [
			{"cveID": "CVE-2024-5555", "vendorProject": "Acme"},
			{"cveID": "CVE-2024-55`

	type result struct {
		patches []feed.CanonicalPatch
		err     error
	}
	done := make(chan result, 1)
	go func() {
		patches, _, err := parseKEV(strings.NewReader(body), Cursor{})
		done <- result{patches, err}
	}()
	select {
	case r := <-done:
		if !errors.Is(r.err, io.ErrUnexpectedEOF) {
			t.Fatalf("err = %v, want io.ErrUnexpectedEOF", r.err)
		}
		if r.patches != nil {
			t.Fatalf("patches = %d, want none from a truncated catalog", len(r.patches))
		}
	case <-time.After(5 * time.Second):
		t.Fatal("parseKEV did not return on a truncated body")
	}
}

func TestParseKEV_EmptyVulnerabilities(t *testing.T) {
	t.Parallel()

	body := `{
		"catalogVersion": "2024.09.03",
		"dateReleased": "2024-09-03",
		"vulnerabilities": []
	}`

	patches, next, err := parseKEV(strings.NewReader(body), Cursor{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if next.CatalogVersion != "2024.09.03" {
		t.Errorf("catalogVersion = %q, want %q", next.CatalogVersion, "2024.09.03")
	}
	if len(patches) != 0 {
		t.Errorf("expected empty patches, got %d", len(patches))
	}
}

func TestParseKEV_UnknownTopLevelKeys(t *testing.T) {
	t.Parallel()

	body := `{
		"title": "CISA KEV Catalog",
		"catalogVersion": "2024.09.03",
		"dateReleased": "2024-09-03",
		"unknownField": "some value",
		"anotherUnknown": 42,
		"nestedUnknown": {"key": "value"},
		"vulnerabilities": [
			{
				"cveID": "CVE-2024-5555",
				"dateAdded": "2024-01-15",
				"shortDescription": "Test vuln"
			}
		]
	}`

	patches, next, err := parseKEV(strings.NewReader(body), Cursor{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if next.CatalogVersion != "2024.09.03" {
		t.Errorf("catalogVersion = %q, want %q", next.CatalogVersion, "2024.09.03")
	}
	if len(patches) != 1 {
		t.Fatalf("len(patches) = %d, want 1", len(patches))
	}
	if patches[0].CVEID != "CVE-2024-5555" {
		t.Errorf("patches[0].CVEID = %q, want %q", patches[0].CVEID, "CVE-2024-5555")
	}
}

func TestParseKEV_EmptyCVEIDSkipped(t *testing.T) {
	t.Parallel()

	body := `{
		"catalogVersion": "2024.09.03",
		"dateReleased": "2024-09-03",
		"vulnerabilities": [
			{
				"cveID": "",
				"dateAdded": "2024-01-15",
				"shortDescription": "Should be skipped"
			},
			{
				"cveID": "CVE-2024-9999",
				"dateAdded": "2024-01-16",
				"shortDescription": "Should be included"
			}
		]
	}`

	patches, _, err := parseKEV(strings.NewReader(body), Cursor{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(patches) != 1 {
		t.Fatalf("len(patches) = %d, want 1 (empty cveID should be skipped)", len(patches))
	}
	if patches[0].CVEID != "CVE-2024-9999" {
		t.Errorf("patches[0].CVEID = %q, want %q", patches[0].CVEID, "CVE-2024-9999")
	}
}

func TestParseKEV_VulnerabilitiesBeforeVersion(t *testing.T) {
	t.Parallel()

	// When vulnerabilities appear before catalogVersion, the short-circuit
	// cannot fire (gotVersion is false), so all records are parsed.
	body := `{
		"vulnerabilities": [
			{
				"cveID": "CVE-2024-0001",
				"dateAdded": "2024-01-01",
				"shortDescription": "First"
			}
		],
		"catalogVersion": "2024.09.03",
		"dateReleased": "2024-09-03"
	}`

	patches, next, err := parseKEV(strings.NewReader(body), Cursor{CatalogVersion: "2024.09.03", PatchVersion: patchVersion})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if next.CatalogVersion != "2024.09.03" {
		t.Errorf("catalogVersion = %q, want %q", next.CatalogVersion, "2024.09.03")
	}
	// Even though storedVersion matches, vulnerabilities came first so
	// gotVersion was false when the array was encountered → records are parsed.
	if len(patches) != 1 {
		t.Fatalf("len(patches) = %d, want 1 (vulnerabilities before catalogVersion)", len(patches))
	}
}

func TestRecordToPatch(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		rec   kevRecord
		check func(t *testing.T, p *feed.CanonicalPatch)
	}{
		{
			name: "all fields populated",
			rec: kevRecord{
				CVEID:            "CVE-2024-1234",
				VendorProject:    "Acme",
				Product:          "Widget",
				DateAdded:        "2024-06-15",
				ShortDescription: "Remote code execution in Widget",
				CWEs:             json.RawMessage(`["CWE-78","CWE-79"]`),
			},
			check: func(t *testing.T, p *feed.CanonicalPatch) {
				t.Helper()
				if p == nil {
					t.Fatal("expected non-nil patch")
				}
				if p.CVEID != "CVE-2024-1234" {
					t.Errorf("CVEID = %q, want %q", p.CVEID, "CVE-2024-1234")
				}
				if p.SourceID != "CVE-2024-1234" {
					t.Errorf("SourceID = %q, want %q", p.SourceID, "CVE-2024-1234")
				}
				if p.InCISAKEV == nil || !*p.InCISAKEV {
					t.Error("InCISAKEV should be true")
				}
				if p.ExploitAvailable == nil || !*p.ExploitAvailable {
					t.Error("ExploitAvailable should be true")
				}
				if p.DatePublished == nil {
					t.Fatal("DatePublished should not be nil")
				}
				if p.DatePublished.Year() != 2024 || p.DatePublished.Month() != 6 || p.DatePublished.Day() != 15 {
					t.Errorf("DatePublished = %v, want 2024-06-15", p.DatePublished)
				}
				if p.DateModified == nil {
					t.Fatal("DateModified should not be nil")
				}
				if !p.DateModified.Equal(*p.DatePublished) {
					t.Errorf("DateModified = %v, want same as DatePublished %v", p.DateModified, p.DatePublished)
				}
				if p.DescriptionPrimary == nil {
					t.Fatal("DescriptionPrimary should not be nil")
				}
				if *p.DescriptionPrimary != "Remote code execution in Widget" {
					t.Errorf("DescriptionPrimary = %q, want %q", *p.DescriptionPrimary, "Remote code execution in Widget")
				}
				if len(p.CWEIDs) != 2 {
					t.Fatalf("len(CWEIDs) = %d, want 2", len(p.CWEIDs))
				}
				if p.CWEIDs[0] != "CWE-78" || p.CWEIDs[1] != "CWE-79" {
					t.Errorf("CWEIDs = %v, want [CWE-78, CWE-79]", p.CWEIDs)
				}
			},
		},
		{
			name: "empty cveID returns nil",
			rec: kevRecord{
				CVEID:            "",
				ShortDescription: "Should be skipped",
			},
			check: func(t *testing.T, p *feed.CanonicalPatch) {
				t.Helper()
				if p != nil {
					t.Errorf("expected nil for empty cveID, got %+v", p)
				}
			},
		},
		{
			name: "empty shortDescription yields nil DescriptionPrimary",
			rec: kevRecord{
				CVEID:            "CVE-2023-0001",
				DateAdded:        "2023-01-01",
				ShortDescription: "",
			},
			check: func(t *testing.T, p *feed.CanonicalPatch) {
				t.Helper()
				if p == nil {
					t.Fatal("expected non-nil patch")
				}
				if p.DescriptionPrimary != nil {
					t.Errorf("DescriptionPrimary should be nil for empty description, got %q", *p.DescriptionPrimary)
				}
			},
		},
		{
			name: "missing dateAdded yields nil dates",
			rec: kevRecord{
				CVEID:            "CVE-2023-0002",
				ShortDescription: "No date record",
			},
			check: func(t *testing.T, p *feed.CanonicalPatch) {
				t.Helper()
				if p == nil {
					t.Fatal("expected non-nil patch")
				}
				if p.DatePublished != nil {
					t.Errorf("DatePublished should be nil when dateAdded is empty, got %v", p.DatePublished)
				}
				if p.DateModified != nil {
					t.Errorf("DateModified should be nil when dateAdded is empty, got %v", p.DateModified)
				}
			},
		},
		{
			name: "no cwes field yields nil CWEIDs",
			rec: kevRecord{
				CVEID:     "CVE-2023-0003",
				DateAdded: "2023-03-15",
			},
			check: func(t *testing.T, p *feed.CanonicalPatch) {
				t.Helper()
				if p == nil {
					t.Fatal("expected non-nil patch")
				}
				if p.CWEIDs != nil {
					t.Errorf("CWEIDs should be nil when cwes absent, got %v", p.CWEIDs)
				}
			},
		},
		{
			name: "null cwes field yields nil CWEIDs",
			rec: kevRecord{
				CVEID:     "CVE-2023-0004",
				DateAdded: "2023-04-15",
				CWEs:      json.RawMessage(`null`),
			},
			check: func(t *testing.T, p *feed.CanonicalPatch) {
				t.Helper()
				if p == nil {
					t.Fatal("expected non-nil patch")
				}
				if p.CWEIDs != nil {
					t.Errorf("CWEIDs should be nil when cwes is null, got %v", p.CWEIDs)
				}
			},
		},
		{
			name: "vendor enrichment populated",
			rec: kevRecord{
				CVEID:                      "CVE-2024-5555",
				VendorProject:              "Acme",
				Product:                    "Widget",
				DateAdded:                  "2024-06-15",
				ShortDescription:           "RCE in Widget",
				RequiredAction:             "Apply update per vendor instructions",
				DueDate:                    "2024-07-15",
				KnownRansomwareCampaignUse: "Known",
				Notes:                      "Patch available from vendor",
			},
			check: func(t *testing.T, p *feed.CanonicalPatch) {
				t.Helper()
				if p == nil {
					t.Fatal("expected non-nil patch")
				}
				if p.VendorEnrichment == nil {
					t.Fatal("VendorEnrichment should not be nil")
				}
				if p.VendorEnrichment.VendorSeverity != nil {
					t.Error("KEV does not set VendorSeverity")
				}
				if p.VendorEnrichment.VendorFixState != nil {
					t.Error("KEV does not set VendorFixState")
				}

				var data map[string]any
				if err := json.Unmarshal(p.VendorEnrichment.Data, &data); err != nil {
					t.Fatalf("unmarshal enrichment data: %v", err)
				}
				if data["required_action"] != "Apply update per vendor instructions" {
					t.Errorf("required_action = %v, want %q", data["required_action"], "Apply update per vendor instructions")
				}
				if data["due_date"] != "2024-07-15" {
					t.Errorf("due_date = %v, want %q", data["due_date"], "2024-07-15")
				}
				if data["ransomware_use"] != true {
					t.Errorf("ransomware_use = %v, want true", data["ransomware_use"])
				}
				if data["vendor_project"] != "Acme" {
					t.Errorf("vendor_project = %v, want %q", data["vendor_project"], "Acme")
				}
				if data["product"] != "Widget" {
					t.Errorf("product = %v, want %q", data["product"], "Widget")
				}
				if data["notes"] != "Patch available from vendor" {
					t.Errorf("notes = %v, want %q", data["notes"], "Patch available from vendor")
				}
			},
		},
		{
			name: "InCISAKEV and ExploitAvailable always true",
			rec: kevRecord{
				CVEID:     "CVE-2024-7777",
				DateAdded: "2024-07-01",
			},
			check: func(t *testing.T, p *feed.CanonicalPatch) {
				t.Helper()
				if p == nil {
					t.Fatal("expected non-nil patch")
				}
				if p.InCISAKEV == nil {
					t.Fatal("InCISAKEV should not be nil")
				}
				if !*p.InCISAKEV {
					t.Error("InCISAKEV should be true for all KEV records")
				}
				if p.ExploitAvailable == nil {
					t.Fatal("ExploitAvailable should not be nil")
				}
				if !*p.ExploitAvailable {
					t.Error("ExploitAvailable should be true for all KEV records")
				}
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p := recordToPatch(tc.rec)
			tc.check(t, p)
		})
	}
}

func TestRecordToPatch_NullByteStripping(t *testing.T) {
	t.Parallel()

	rec := kevRecord{
		CVEID:            "CVE-2024\x00-8888",
		VendorProject:    "Acme",
		Product:          "Widget",
		DateAdded:        "2024-06-15",
		ShortDescription: "Remote\x00 code execution",
		CWEs:             json.RawMessage(`["CWE-\u000078"]`),
	}

	p := recordToPatch(rec)
	if p == nil {
		t.Fatal("expected non-nil patch")
	}

	if strings.Contains(p.CVEID, "\x00") {
		t.Errorf("CVEID contains null byte: %q", p.CVEID)
	}
	if p.CVEID != "CVE-2024-8888" {
		t.Errorf("CVEID = %q, want %q", p.CVEID, "CVE-2024-8888")
	}

	if strings.Contains(p.SourceID, "\x00") {
		t.Errorf("SourceID contains null byte: %q", p.SourceID)
	}

	if p.DescriptionPrimary == nil {
		t.Fatal("DescriptionPrimary is nil")
	}
	if strings.Contains(*p.DescriptionPrimary, "\x00") {
		t.Errorf("DescriptionPrimary contains null byte: %q", *p.DescriptionPrimary)
	}
	if *p.DescriptionPrimary != "Remote code execution" {
		t.Errorf("DescriptionPrimary = %q, want %q", *p.DescriptionPrimary, "Remote code execution")
	}

	if len(p.CWEIDs) != 1 {
		t.Fatalf("CWEIDs len = %d, want 1", len(p.CWEIDs))
	}
	if strings.Contains(p.CWEIDs[0], "\x00") {
		t.Errorf("CWEIDs[0] contains null byte: %q", p.CWEIDs[0])
	}
	if p.CWEIDs[0] != "CWE-78" {
		t.Errorf("CWEIDs[0] = %q, want %q", p.CWEIDs[0], "CWE-78")
	}
}

func TestRecordToPatch_NullByteInEnrichment(t *testing.T) {
	t.Parallel()

	rec := kevRecord{
		CVEID:                      "CVE-2024-9999",
		VendorProject:              "Acme\x00Corp",
		Product:                    "Widget\x00Pro",
		DateAdded:                  "2024-06-15",
		RequiredAction:             "Apply\x00update",
		DueDate:                    "2024-\x0007-15",
		Notes:                      "Critical\x00vuln",
		KnownRansomwareCampaignUse: "Known\x00",
	}

	p := recordToPatch(rec)
	if p == nil {
		t.Fatal("expected non-nil patch")
	}
	if p.VendorEnrichment == nil {
		t.Fatal("expected non-nil VendorEnrichment")
	}

	enrichmentJSON := string(p.VendorEnrichment.Data)
	if strings.Contains(enrichmentJSON, "\x00") {
		t.Errorf("VendorEnrichment.Data contains null byte: %q", enrichmentJSON)
	}

	// Verify specific fields were stripped correctly.
	var enrichment map[string]any
	if err := json.Unmarshal(p.VendorEnrichment.Data, &enrichment); err != nil {
		t.Fatalf("unmarshal enrichment: %v", err)
	}
	if got := enrichment["required_action"]; got != "Applyupdate" {
		t.Errorf("required_action = %q, want %q", got, "Applyupdate")
	}
	if got := enrichment["vendor_project"]; got != "AcmeCorp" {
		t.Errorf("vendor_project = %q, want %q", got, "AcmeCorp")
	}
	if got := enrichment["product"]; got != "WidgetPro" {
		t.Errorf("product = %q, want %q", got, "WidgetPro")
	}
	if got := enrichment["notes"]; got != "Criticalvuln" {
		t.Errorf("notes = %q, want %q", got, "Criticalvuln")
	}
	if got := enrichment["due_date"]; got != "2024-07-15" {
		t.Errorf("due_date = %q, want %q", got, "2024-07-15")
	}
	// KnownRansomwareCampaignUse had "Known\x00" — after stripping, comparison
	// to "Known" should succeed and ransomware_use should be true.
	if got, ok := enrichment["ransomware_use"].(bool); !ok || !got {
		t.Errorf("ransomware_use = %v, want true (null byte in source should not break comparison)", enrichment["ransomware_use"])
	}
}

func TestExtractCWEs(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		raw  json.RawMessage
		want []string
	}{
		{
			name: "nil raw returns nil",
			raw:  nil,
			want: nil,
		},
		{
			name: "empty raw returns nil",
			raw:  json.RawMessage(``),
			want: nil,
		},
		{
			name: "null literal returns nil",
			raw:  json.RawMessage(`null`),
			want: nil,
		},
		{
			name: "valid array",
			raw:  json.RawMessage(`["CWE-78","CWE-79","CWE-89"]`),
			want: []string{"CWE-78", "CWE-79", "CWE-89"},
		},
		{
			name: "single element array",
			raw:  json.RawMessage(`["CWE-200"]`),
			want: []string{"CWE-200"},
		},
		{
			name: "empty strings filtered out",
			raw:  json.RawMessage(`["CWE-78","","CWE-89",""]`),
			want: []string{"CWE-78", "CWE-89"},
		},
		{
			name: "all empty strings yields empty slice",
			raw:  json.RawMessage(`["",""]`),
			want: []string{},
		},
		{
			name: "empty array",
			raw:  json.RawMessage(`[]`),
			want: []string{},
		},
		{
			name: "null bytes stripped from values",
			raw:  json.RawMessage(`["CWE-\u000078","CWE-89"]`),
			want: []string{"CWE-78", "CWE-89"},
		},
		{
			name: "invalid JSON returns nil",
			raw:  json.RawMessage(`{not valid json`),
			want: nil,
		},
		{
			name: "wrong type returns nil",
			raw:  json.RawMessage(`{"cwe": "CWE-78"}`),
			want: nil,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := extractCWEs(tc.raw)

			if tc.want == nil {
				if got != nil {
					t.Errorf("extractCWEs() = %v, want nil", got)
				}
				return
			}

			if len(got) != len(tc.want) {
				t.Fatalf("extractCWEs() len = %d, want %d; got %v", len(got), len(tc.want), got)
			}
			for i := range tc.want {
				if got[i] != tc.want[i] {
					t.Errorf("extractCWEs()[%d] = %q, want %q", i, got[i], tc.want[i])
				}
			}
		})
	}
}

func TestParseKEV_TypeErrorSkipsRecord(t *testing.T) {
	// Not parallel: captures global slog.Default.

	// A type error (wrong JSON type for a field) is recoverable — the decoder
	// consumed the token, so we can continue to the next record.
	body := `{
		"catalogVersion": "2024.09.03",
		"dateReleased": "2024-09-03",
		"vulnerabilities": [
			{"cveID": "CVE-2024-0001", "vendorProject": "Good", "product": "App", "vulnerabilityName": "A", "dateAdded": "2024-01-01", "shortDescription": "ok", "requiredAction": "patch", "dueDate": "2024-02-01"},
			"this is not a valid JSON object for a kevRecord",
			{"cveID": "CVE-2024-0003", "vendorProject": "Good", "product": "App2", "vulnerabilityName": "B", "dateAdded": "2024-03-01", "shortDescription": "ok", "requiredAction": "patch", "dueDate": "2024-04-01"}
		]
	}`

	var buf bytes.Buffer
	defaultlog.Replace(t, slog.NewTextHandler(&buf, nil))

	patches, next, err := parseKEV(strings.NewReader(body), Cursor{})
	if err != nil {
		t.Fatalf("expected no error (type errors are skippable), got: %v", err)
	}
	if next.CatalogVersion != "2024.09.03" {
		t.Errorf("catalogVersion = %q, want 2024.09.03", next.CatalogVersion)
	}
	if len(patches) != 2 {
		t.Fatalf("got %d patches, want 2 (record 2 should be skipped)", len(patches))
	}
	if patches[0].CVEID != "CVE-2024-0001" || patches[1].CVEID != "CVE-2024-0003" {
		t.Errorf("wrong patches: %v, %v", patches[0].CVEID, patches[1].CVEID)
	}
	if !strings.Contains(buf.String(), "skipping malformed record") {
		t.Errorf("expected warning log about skipped record, got: %s", buf.String())
	}
}

func TestParseKEV_SyntaxErrorStopsStream(t *testing.T) {
	// Not parallel: captures global slog.Default.

	// A JSON syntax error corrupts the stream — remaining tokens are unreliable.
	// The parser should return records parsed so far and stop.
	body := `{
		"catalogVersion": "2024.09.03",
		"dateReleased": "2024-09-03",
		"vulnerabilities": [
			{"cveID": "CVE-2024-0001", "vendorProject": "Good", "product": "App", "vulnerabilityName": "A", "dateAdded": "2024-01-01", "shortDescription": "ok", "requiredAction": "patch", "dueDate": "2024-02-01"},
			{INVALID_JSON},
			{"cveID": "CVE-2024-0003", "vendorProject": "Good", "product": "App2"}
		]
	}`

	var buf bytes.Buffer
	defaultlog.Replace(t, slog.NewTextHandler(&buf, nil))

	patches, _, err := parseKEV(strings.NewReader(body), Cursor{})
	if err != nil {
		t.Fatalf("expected no error (syntax error breaks loop, returns partial), got: %v", err)
	}
	if len(patches) != 1 {
		t.Fatalf("got %d patches, want 1 (only first record before syntax error)", len(patches))
	}
	if patches[0].CVEID != "CVE-2024-0001" {
		t.Errorf("patch CVEID = %q, want CVE-2024-0001", patches[0].CVEID)
	}
	if !strings.Contains(buf.String(), "syntax error") {
		t.Errorf("expected warning log about syntax error, got: %s", buf.String())
	}
}

// A parse that did not read the vulnerabilities array to its end returns the
// records it read and the stored cursor unchanged, so the next run does not
// take the served catalogue as done and emits it in full.
func TestParseKEV_IncompleteParseKeepsStoredCursor(t *testing.T) {
	// Not parallel: captures global slog.Default.
	syntaxBroken := `{
		"catalogVersion": "2024.09.03",
		"dateReleased": "2024-09-03",
		"vulnerabilities": [
			{"cveID": "CVE-2024-0001", "dateAdded": "2024-01-01"},
			{INVALID_JSON},
			{"cveID": "CVE-2024-0003", "dateAdded": "2024-03-01"}
		]
	}`
	noArray := `{"catalogVersion": "2024.09.03", "dateReleased": "2024-09-03"}`
	previous := Cursor{CatalogVersion: "2024.09.02", DateReleased: "2024-09-02", PatchVersion: patchVersion}

	type incompleteCase struct {
		name        string
		body        string
		stored      Cursor
		wantPatches int
		wantLog     string
	}
	tests := []incompleteCase{
		{"syntax error after an earlier catalogue", syntaxBroken, previous, 1, "syntax error"},
		{"syntax error with no stored cursor", syntaxBroken, Cursor{}, 1, "syntax error"},
		{"no vulnerabilities array", noArray, previous, 0, "no complete vulnerabilities array"},
	}
	// A vulnerabilities member that is not an array, at the end of the object
	// and followed by more members, which must still be read.
	for _, value := range []string{`null`, `{}`, `{"a": [1, {"b": [2]}]}`, `"none"`, `0`} {
		tests = append(tests,
			incompleteCase{"vulnerabilities " + value + " last",
				`{"catalogVersion": "2024.09.03", "dateReleased": "2024-09-03", "vulnerabilities": ` + value + `}`,
				previous, 0, "vulnerabilities is not an array"},
			incompleteCase{"vulnerabilities " + value + " first",
				`{"vulnerabilities": ` + value + `, "catalogVersion": "2024.09.03", "dateReleased": "2024-09-03", "count": 0}`,
				previous, 0, "vulnerabilities is not an array"},
		)
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			defaultlog.Replace(t, slog.NewTextHandler(&buf, nil))

			patches, next, err := parseKEV(strings.NewReader(tt.body), tt.stored)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if len(patches) != tt.wantPatches {
				t.Errorf("len(patches) = %d, want %d", len(patches), tt.wantPatches)
			}
			if next != tt.stored {
				t.Errorf("next cursor = %+v, want the stored cursor %+v", next, tt.stored)
			}
			if !strings.Contains(buf.String(), tt.wantLog) {
				t.Errorf("log = %q, want it to contain %q", buf.String(), tt.wantLog)
			}
		})
	}
}

func TestRecordToPatch_DateAddedParsedCorrectly(t *testing.T) {
	t.Parallel()

	rec := kevRecord{
		CVEID:     "CVE-2024-3333",
		DateAdded: "2024-07-22",
	}
	p := recordToPatch(rec)
	if p == nil {
		t.Fatal("expected non-nil patch")
	}
	if p.DatePublished == nil {
		t.Fatal("DatePublished should not be nil")
	}
	if p.DatePublished.Year() != 2024 || p.DatePublished.Month() != 7 || p.DatePublished.Day() != 22 {
		t.Errorf("DatePublished = %v, want 2024-07-22", p.DatePublished)
	}
	if p.DateModified == nil {
		t.Fatal("DateModified should not be nil")
	}
	if !p.DateModified.Equal(*p.DatePublished) {
		t.Errorf("DateModified = %v, should equal DatePublished %v", p.DateModified, p.DatePublished)
	}
}

func TestRecordToPatch_KEVRansomwareUse(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		use  string
		want bool
	}{
		{name: "Known", use: "Known", want: true},
		{name: "Unknown", use: "Unknown", want: false},
		{name: "empty", use: "", want: false},
		{name: "null byte stripped before comparison", use: "Known\x00", want: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p := recordToPatch(kevRecord{
				CVEID:                      "CVE-2024-4444",
				DateAdded:                  "2024-06-15",
				KnownRansomwareCampaignUse: tc.use,
			})
			if p == nil {
				t.Fatal("expected non-nil patch")
			}
			if p.KEVRansomwareUse == nil {
				t.Fatal("KEVRansomwareUse should be set on every KEV patch")
			}
			if *p.KEVRansomwareUse != tc.want {
				t.Errorf("KEVRansomwareUse = %v, want %v", *p.KEVRansomwareUse, tc.want)
			}
		})
	}
}

func TestRecordToPatch_KEVDates(t *testing.T) {
	t.Parallel()

	utcMidnight := func(y int, m time.Month, d int) *time.Time {
		v := time.Date(y, m, d, 0, 0, 0, 0, time.UTC)
		return &v
	}

	tests := []struct {
		name      string
		dateAdded string
		dueDate   string
		wantAdded *time.Time
		wantDue   *time.Time
	}{
		{
			name:      "calendar dates stored as 00:00 UTC",
			dateAdded: "2024-06-15",
			dueDate:   "2024-07-15",
			wantAdded: utcMidnight(2024, time.June, 15),
			wantDue:   utcMidnight(2024, time.July, 15),
		},
		{
			name:      "UTC timestamps truncated to their calendar date",
			dateAdded: "2024-06-15T13:45:10Z",
			dueDate:   "2024-07-15T23:59:59.999Z",
			wantAdded: utcMidnight(2024, time.June, 15),
			wantDue:   utcMidnight(2024, time.July, 15),
		},
		{
			name:      "offset timestamps take their UTC calendar date",
			dateAdded: "2024-06-15T22:00:00-05:00",
			dueDate:   "2024-07-15T01:00:00+02:00",
			wantAdded: utcMidnight(2024, time.June, 16),
			wantDue:   utcMidnight(2024, time.July, 14),
		},
		{
			name:      "malformed dateAdded leaves KEVDateAdded nil",
			dateAdded: "not-a-date",
			dueDate:   "2024-07-15",
			wantAdded: nil,
			wantDue:   utcMidnight(2024, time.July, 15),
		},
		{
			name:      "malformed dueDate leaves KEVDueDate nil",
			dateAdded: "2024-06-15",
			dueDate:   "2024-13-45",
			wantAdded: utcMidnight(2024, time.June, 15),
			wantDue:   nil,
		},
		{
			name:      "empty dates leave both nil",
			dateAdded: "",
			dueDate:   "",
			wantAdded: nil,
			wantDue:   nil,
		},
	}

	checkDate := func(t *testing.T, field string, got, want *time.Time) {
		t.Helper()
		if want == nil {
			if got != nil {
				t.Errorf("%s = %v, want nil", field, *got)
			}
			return
		}
		if got == nil {
			t.Fatalf("%s = nil, want %v", field, *want)
		}
		if !got.Equal(*want) || got.Location() != time.UTC {
			t.Errorf("%s = %v (location %v), want %v in UTC", field, *got, got.Location(), *want)
		}
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p := recordToPatch(kevRecord{
				CVEID:                      "CVE-2024-6666",
				DateAdded:                  tc.dateAdded,
				DueDate:                    tc.dueDate,
				KnownRansomwareCampaignUse: "Known",
			})
			if p == nil {
				t.Fatal("expected non-nil patch: a bad date must not drop the record")
			}
			if p.InCISAKEV == nil || !*p.InCISAKEV {
				t.Error("InCISAKEV should be true")
			}
			checkDate(t, "KEVDateAdded", p.KEVDateAdded, tc.wantAdded)
			checkDate(t, "KEVDueDate", p.KEVDueDate, tc.wantDue)
		})
	}
}

func TestRecordToPatch_KEVFieldsLeaveEnrichmentUnchanged(t *testing.T) {
	t.Parallel()

	p := recordToPatch(kevRecord{
		CVEID:                      "CVE-2024-5556",
		VendorProject:              "Acme",
		Product:                    "Widget",
		DateAdded:                  "2024-06-15",
		RequiredAction:             "Apply update",
		DueDate:                    "2024-07-15",
		KnownRansomwareCampaignUse: "Known",
		Notes:                      "n",
	})
	if p == nil || p.VendorEnrichment == nil {
		t.Fatal("expected non-nil patch with VendorEnrichment")
	}

	var data map[string]any
	if err := json.Unmarshal(p.VendorEnrichment.Data, &data); err != nil {
		t.Fatalf("unmarshal enrichment data: %v", err)
	}
	want := map[string]any{
		"required_action": "Apply update",
		"due_date":        "2024-07-15",
		"ransomware_use":  true,
		"vendor_project":  "Acme",
		"product":         "Widget",
		"notes":           "n",
	}
	if len(data) != len(want) {
		t.Errorf("enrichment has %d keys, want %d: %v", len(data), len(want), data)
	}
	for k, v := range want {
		if data[k] != v {
			t.Errorf("enrichment[%q] = %v, want %v", k, data[k], v)
		}
	}
}

func TestCanonicalPatch_KEVFieldsJSONNames(t *testing.T) {
	t.Parallel()

	p := recordToPatch(kevRecord{
		CVEID:                      "CVE-2024-5557",
		DateAdded:                  "2024-06-15",
		DueDate:                    "2024-07-15",
		KnownRansomwareCampaignUse: "Unknown",
	})
	if p == nil {
		t.Fatal("expected non-nil patch")
	}
	data, err := json.Marshal(p)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	for _, frag := range []string{
		`"kev_ransomware_use":false`,
		`"kev_date_added":"2024-06-15T00:00:00Z"`,
		`"kev_due_date":"2024-07-15T00:00:00Z"`,
	} {
		if !strings.Contains(string(data), frag) {
			t.Errorf("serialized patch missing %s: %s", frag, data)
		}
	}

	empty, err := json.Marshal(feed.CanonicalPatch{CVEID: "CVE-2024-5558"})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if strings.Contains(string(empty), "kev_") {
		t.Errorf("unset KEV fields should be omitted, got %s", empty)
	}
}

// --- Fetch-level integration tests (httptest + reroute) ---

// validKEVCatalog is a minimal KEV JSON catalog for Fetch tests.
const validKEVCatalog = `{
	"title": "CISA KEV Catalog",
	"catalogVersion": "2025.01.15",
	"dateReleased": "2025-01-15",
	"count": 2,
	"vulnerabilities": [
		{
			"cveID": "CVE-2025-0001",
			"vendorProject": "Acme",
			"product": "Router",
			"vulnerabilityName": "Acme Router RCE",
			"dateAdded": "2025-01-10",
			"shortDescription": "Remote code execution via crafted packet",
			"requiredAction": "Apply update",
			"dueDate": "2025-02-10",
			"knownRansomwareCampaignUse": "Unknown",
			"notes": "",
			"cwes": ["CWE-787"]
		},
		{
			"cveID": "CVE-2025-0002",
			"vendorProject": "Beta",
			"product": "Firewall",
			"vulnerabilityName": "Beta Firewall Auth Bypass",
			"dateAdded": "2025-01-12",
			"shortDescription": "Authentication bypass in admin panel",
			"requiredAction": "Apply update",
			"dueDate": "2025-02-12",
			"knownRansomwareCampaignUse": "Known",
			"notes": ""
		}
	]
}`

func TestFetch_Success(t *testing.T) {
	t.Parallel()

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(validKEVCatalog))
	}))
	defer ts.Close()

	client := &http.Client{
		Transport: reroute.To(ts.URL),
	}
	adapter := New(client)

	result, err := adapter.Fetch(context.Background(), nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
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

	if result.SourceMeta.SourceName != "kev" {
		t.Errorf("SourceName = %q, want %q", result.SourceMeta.SourceName, "kev")
	}

	if result.NextCursor == nil {
		t.Fatal("NextCursor should be non-nil")
	}
	var cursor Cursor
	if err := json.Unmarshal(result.NextCursor, &cursor); err != nil {
		t.Fatalf("failed to unmarshal NextCursor: %v", err)
	}
	if cursor.CatalogVersion != "2025.01.15" {
		t.Errorf("cursor.CatalogVersion = %q, want %q", cursor.CatalogVersion, "2025.01.15")
	}
	if cursor.DateReleased != "2025-01-15" {
		t.Errorf("cursor.DateReleased = %q, want %q", cursor.DateReleased, "2025-01-15")
	}
	if cursor.PatchVersion != patchVersion {
		t.Errorf("cursor.PatchVersion = %d, want %d", cursor.PatchVersion, patchVersion)
	}

	if !result.LastPage {
		t.Error("LastPage should be true for single-file feed")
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

func TestFetch_ShortCircuit(t *testing.T) {
	t.Parallel()

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(validKEVCatalog))
	}))
	defer ts.Close()

	client := &http.Client{
		Transport: reroute.To(ts.URL),
	}
	adapter := New(client)

	// Pass a cursor with the same catalogVersion as the served catalog,
	// written by this adapter's patch version.
	cursorJSON, _ := json.Marshal(Cursor{
		CatalogVersion: "2025.01.15",
		DateReleased:   "2025-01-15",
		PatchVersion:   patchVersion,
	})

	result, err := adapter.Fetch(context.Background(), cursorJSON)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(result.Patches) != 0 {
		t.Fatalf("len(Patches) = %d, want 0 (short-circuit on matching catalogVersion)", len(result.Patches))
	}
}

// A cursor as a binary without the KEV fields wrote it, holding the served
// catalogue's version and no patch_version, does not skip the catalogue, and
// the run's cursor records the patch version.
func TestFetch_CursorWithoutPatchVersionEmitsCatalog(t *testing.T) {
	t.Parallel()

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(validKEVCatalog))
	}))
	defer ts.Close()

	client := &http.Client{
		Transport: reroute.To(ts.URL),
	}
	adapter := New(client)

	result, err := adapter.Fetch(context.Background(), json.RawMessage(`{"catalog_version":"2025.01.15","date_released":"2025-01-15"}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(result.Patches) != 2 {
		t.Fatalf("len(Patches) = %d, want 2 (catalogue emitted again)", len(result.Patches))
	}
	var cursor Cursor
	if err := json.Unmarshal(result.NextCursor, &cursor); err != nil {
		t.Fatalf("failed to unmarshal NextCursor: %v", err)
	}
	want := Cursor{CatalogVersion: "2025.01.15", DateReleased: "2025-01-15", PatchVersion: patchVersion}
	if cursor != want {
		t.Errorf("NextCursor = %+v, want %+v", cursor, want)
	}
}

// A fetch whose catalogue cannot be read in full (it breaks off in a syntax
// error, or its vulnerabilities member is not an array) merges the records read
// so far and keeps the stored cursor, so a retry that gets the same catalogue
// version intact emits every record.
func TestFetch_RetryAfterIncompleteCatalogEmitsCatalog(t *testing.T) {
	// Not parallel: captures global slog.Default.
	header := `"title": "CISA KEV Catalog", "catalogVersion": "2025.01.15", "dateReleased": "2025-01-15", "count": 2`
	tests := []struct {
		name      string
		body      string
		wantFirst []string // CVE IDs the first fetch emits
		wantLog   string
	}{
		{
			"syntax error in the second record",
			strings.Replace(validKEVCatalog, `"cveID": "CVE-2025-0002"`, `INVALID_JSON`, 1),
			[]string{"CVE-2025-0001"}, "syntax error",
		},
		{"null vulnerabilities", `{` + header + `, "vulnerabilities": null}`, nil, "vulnerabilities is not an array"},
		{"object vulnerabilities", `{` + header + `, "vulnerabilities": {}}`, nil, "vulnerabilities is not an array"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			defaultlog.Replace(t, slog.NewTextHandler(&buf, nil))

			var requests atomic.Int32
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				if requests.Add(1) == 1 {
					_, _ = w.Write([]byte(tt.body))
					return
				}
				_, _ = w.Write([]byte(validKEVCatalog))
			}))
			defer ts.Close()
			client := &http.Client{Transport: reroute.To(ts.URL)}

			// The previous run stored an earlier catalogue version.
			stored := Cursor{CatalogVersion: "2025.01.14", DateReleased: "2025-01-14", PatchVersion: patchVersion}
			storedJSON, err := json.Marshal(stored)
			if err != nil {
				t.Fatalf("marshal cursor: %v", err)
			}

			// Each run gets its own adapter, as each ingest job does, so the rate
			// limiter does not delay the retry.
			first, err := New(client).Fetch(context.Background(), storedJSON)
			if err != nil {
				t.Fatalf("first Fetch: %v", err)
			}
			var firstIDs []string
			for _, p := range first.Patches {
				firstIDs = append(firstIDs, p.CVEID)
			}
			if !slices.Equal(firstIDs, tt.wantFirst) {
				t.Fatalf("first Fetch patches = %v, want %v", firstIDs, tt.wantFirst)
			}
			var afterBroken Cursor
			if err := json.Unmarshal(first.NextCursor, &afterBroken); err != nil {
				t.Fatalf("unmarshal first NextCursor: %v", err)
			}
			if afterBroken != stored {
				t.Fatalf("first NextCursor = %+v, want the stored cursor %+v", afterBroken, stored)
			}
			if !first.LastPage {
				t.Error("first Fetch: LastPage = false, want true")
			}
			if !strings.Contains(buf.String(), tt.wantLog) {
				t.Errorf("log = %q, want it to contain %q", buf.String(), tt.wantLog)
			}

			retry, err := New(client).Fetch(context.Background(), first.NextCursor)
			if err != nil {
				t.Fatalf("retry Fetch: %v", err)
			}
			if len(retry.Patches) != 2 {
				t.Fatalf("retry Fetch patches = %d, want 2 (the whole catalogue)", len(retry.Patches))
			}
			var afterRetry Cursor
			if err := json.Unmarshal(retry.NextCursor, &afterRetry); err != nil {
				t.Fatalf("unmarshal retry NextCursor: %v", err)
			}
			want := Cursor{CatalogVersion: "2025.01.15", DateReleased: "2025-01-15", PatchVersion: patchVersion}
			if afterRetry != want {
				t.Errorf("retry NextCursor = %+v, want %+v", afterRetry, want)
			}
		})
	}
}

func TestFetch_HTTPError(t *testing.T) {
	t.Parallel()

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer ts.Close()

	client := &http.Client{
		Transport: reroute.To(ts.URL),
	}
	adapter := New(client)

	_, err := adapter.Fetch(context.Background(), nil)
	if err == nil {
		t.Fatal("expected error for HTTP 500, got nil")
	}
	if !strings.Contains(err.Error(), "HTTP 500") {
		t.Errorf("error = %q, want it to contain 'HTTP 500'", err.Error())
	}
}

func TestFetch_InvalidCursor(t *testing.T) {
	t.Parallel()

	// No httptest server needed — Fetch should fail on cursor parse before making a request.
	adapter := New(nil)

	_, err := adapter.Fetch(context.Background(), json.RawMessage(`{not valid json}`))
	if err == nil {
		t.Fatal("expected error for invalid cursor JSON, got nil")
	}
	if !strings.Contains(err.Error(), "parse cursor") {
		t.Errorf("error = %q, want it to contain 'parse cursor'", err.Error())
	}
}

// parseKEV reads a catalogue and returns its patches and the cursor of the next run.
func parseKEV(body io.Reader, stored Cursor) ([]feed.CanonicalPatch, Cursor, error) {
	catalogue, err := parseCatalogue(body, stored)
	if err != nil {
		return nil, Cursor{}, err
	}
	return catalogue.patches, catalogue.next, nil
}

// A feed without a complete array of vulnerabilities is reported as incomplete, so that the
// run fails: a catalogue that has moved to another key would go unnoticed otherwise.
func TestParseCatalogue_Incomplete(t *testing.T) {
	defaultlog.Replace(t, slog.DiscardHandler)
	const good = `{"cveID":"CVE-2026-0001"}`
	stored := Cursor{CatalogVersion: "1", PatchVersion: patchVersion}
	for _, tt := range []struct {
		name, body     string
		wantPatches    int
		wantIncomplete bool
	}{
		{"complete", `{"catalogVersion":"2","vulnerabilities":[` + good + `]}`, 1, false},
		{"unchanged", `{"catalogVersion":"1","vulnerabilities":[` + good + `]}`, 0, false},
		{"malformed JSON", `{"catalogVersion":"2","vulnerabilities":[` + good + `,{BAD}]}`, 1, true},
		{"another key", `{"catalogVersion":"2","entries":[` + good + `]}`, 0, true},
		{"null", `{"catalogVersion":"2","vulnerabilities":null}`, 0, true},
		{"an object", `{"catalogVersion":"2","vulnerabilities":{"a":[` + good + `]}}`, 0, true},
	} {
		catalogue, err := parseCatalogue(strings.NewReader(tt.body), stored)
		if err != nil {
			t.Errorf("%s: %v", tt.name, err)
			continue
		}
		if len(catalogue.patches) != tt.wantPatches || (catalogue.incomplete != nil) != tt.wantIncomplete {
			t.Errorf("%s: %d patches, incomplete %v; want %d and %v", tt.name, len(catalogue.patches), catalogue.incomplete, tt.wantPatches, tt.wantIncomplete)
		}
		if tt.wantIncomplete && catalogue.next != stored {
			t.Errorf("%s: next cursor %+v, want the stored one", tt.name, catalogue.next)
		}
	}
}
