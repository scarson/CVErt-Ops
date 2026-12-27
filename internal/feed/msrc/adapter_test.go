// ABOUTME: Unit tests for the MSRC feed adapter's parse, convert, and fetch logic.
// ABOUTME: Covers parseChangesCSV, csafToPatches, vendor enrichment, and end-to-end Fetch.
package msrc

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/scarson/cvert-ops/internal/testutil/reroute"

	"github.com/scarson/cvert-ops/internal/feed"
	"github.com/scarson/cvert-ops/internal/testutil/defaultlog"
	"golang.org/x/time/rate"
)

// --- parseChangesCSV tests ---

func TestParseChangesCSV(t *testing.T) {
	t.Parallel()
	body := "\"2026/msrc_cve-2026-3909.json\",\"2026-03-18T01:00:00Z\"\n\"2026/msrc_cve-2026-21510.json\",\"2026-03-17T07:00:00Z\"\n\"2025/msrc_cve-2025-14174.json\",\"2026-03-12T07:00:00Z\"\n"
	entries, err := parseChangesCSV(strings.NewReader(body))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(entries) != 3 {
		t.Fatalf("len(entries) = %d, want 3", len(entries))
	}
	if entries[0].Path != "2026/msrc_cve-2026-3909.json" {
		t.Errorf("entries[0].Path = %q, want %q", entries[0].Path, "2026/msrc_cve-2026-3909.json")
	}
	if entries[0].Timestamp != "2026-03-18T01:00:00Z" {
		t.Errorf("entries[0].Timestamp = %q, want %q", entries[0].Timestamp, "2026-03-18T01:00:00Z")
	}
}

// --- csafToPatches tests ---

const minimalCSAFDoc = `{
  "document": {
    "title": "February 2026 Security Updates",
    "type": "csaf_security_advisory",
    "publisher": {"name": "Microsoft", "namespace": "https://msrc.microsoft.com"},
    "tracking": {
      "id": "2026-Feb",
      "status": "final",
      "version": "1.0",
      "initial_release_date": "2026-02-11T08:00:00Z",
      "current_release_date": "2026-02-13T08:00:00Z"
    }
  },
  "product_tree": {
    "branches": [{
      "category": "vendor",
      "name": "Microsoft",
      "branches": [{
        "category": "product_name",
        "name": "Windows 11",
        "product": {"product_id": "WIN11-22H2", "name": "Windows 11 Version 22H2"}
      }]
    }]
  },
  "vulnerabilities": [{
    "cve": "CVE-2026-21001",
    "title": "Windows Hyper-V RCE",
    "notes": [
      {"type": "description", "text": "A remote code execution vulnerability in Hyper-V."},
      {"type": "faq", "text": "How could an attacker exploit this?"}
    ],
    "scores": [{
      "cvss_v3": {
        "version": "3.1",
        "baseScore": 9.8,
        "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
      },
      "products": ["WIN11-22H2"]
    }],
    "product_status": {
      "known_affected": ["WIN11-22H2"]
    },
    "remediations": [{
      "category": "vendor_fix",
      "details": "KB5034765",
      "url": "https://support.microsoft.com/kb/5034765",
      "product_ids": ["WIN11-22H2"]
    }],
    "threats": [
      {"category": "impact", "details": "Critical"},
      {"category": "exploit_status", "details": "Exploitation Less Likely"}
    ],
    "references": [
      {"url": "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-21001", "summary": "MSRC Advisory"}
    ]
  }]
}`

func TestCSAFToPatches_DescriptionNoteByCategory(t *testing.T) {
	t.Parallel()

	// CSAF 2.0 labels a note with "category", not "type".
	doc := strings.Replace(minimalCSAFDoc,
		`{"type": "description", "text": "A remote code execution vulnerability in Hyper-V."}`,
		`{"category": "description", "text": "A remote code execution vulnerability in Hyper-V."}`, 1)
	patches, err := csafToPatchesFromJSON([]byte(doc))
	if err != nil {
		t.Fatalf("csafToPatches: %v", err)
	}
	if len(patches) != 1 || patches[0].DescriptionPrimary == nil {
		t.Fatalf("want one patch with a description, got %+v", patches)
	}
	if got := *patches[0].DescriptionPrimary; got != "A remote code execution vulnerability in Hyper-V." {
		t.Errorf("DescriptionPrimary = %q", got)
	}
}

func TestCSAFToPatches(t *testing.T) {
	t.Parallel()

	patches, err := csafToPatchesFromJSON([]byte(minimalCSAFDoc))
	if err != nil {
		t.Fatalf("csafToPatches: %v", err)
	}
	if len(patches) != 1 {
		t.Fatalf("len(patches) = %d, want 1", len(patches))
	}

	p := patches[0]
	if p.CVEID != "CVE-2026-21001" {
		t.Errorf("CVEID = %q, want %q", p.CVEID, "CVE-2026-21001")
	}
	if p.SourceID != p.CVEID {
		t.Errorf("SourceID = %q, want %q (same as CVEID)", p.SourceID, p.CVEID)
	}
	if p.DescriptionPrimary == nil {
		t.Fatal("DescriptionPrimary should not be nil")
	}
	if *p.DescriptionPrimary != "A remote code execution vulnerability in Hyper-V." {
		t.Errorf("DescriptionPrimary = %q, want %q", *p.DescriptionPrimary, "A remote code execution vulnerability in Hyper-V.")
	}

	// CVSS v3
	if p.CVSSv3Score == nil {
		t.Fatal("CVSSv3Score should not be nil")
	}
	if *p.CVSSv3Score != 9.8 {
		t.Errorf("CVSSv3Score = %v, want 9.8", *p.CVSSv3Score)
	}
	if p.CVSSv3Vector == nil {
		t.Fatal("CVSSv3Vector should not be nil")
	}
	if *p.CVSSv3Vector != "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" {
		t.Errorf("CVSSv3Vector = %q", *p.CVSSv3Vector)
	}

	// Dates
	if p.DatePublished == nil {
		t.Fatal("DatePublished should not be nil")
	}
	if p.DateModified == nil {
		t.Fatal("DateModified should not be nil")
	}

	// References
	if len(p.References) != 1 {
		t.Fatalf("len(References) = %d, want 1", len(p.References))
	}
	if p.References[0].URL != "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-21001" {
		t.Errorf("References[0].URL = %q", p.References[0].URL)
	}

	// MSRC names its products and sends no CPE for them.
	if len(p.AffectedCPEs) != 0 {
		t.Errorf("AffectedCPEs = %+v, want none", p.AffectedCPEs)
	}
	if want := []feed.CNAAffected{{Vendor: "Microsoft", Product: "Windows 11 Version 22H2", Versions: []feed.CNAVersion{{Status: "affected"}}}}; !reflect.DeepEqual(p.CNAAffected, want) {
		t.Errorf("CNAAffected = %+v, want %+v", p.CNAAffected, want)
	}
}

func TestCSAFToPatches_AffectedProductNames(t *testing.T) {
	t.Parallel()

	doc := `{
  "document": {"title": "T", "tracking": {"id": "T"}},
  "product_tree": {"branches": [
    {"category": "product_name", "name": "Windows Server 2022", "branches": [
      {"category": "product_version_range", "name": "<10.0.20348.4773", "product": {"product_id": "1", "name": "Windows Server 2022 <10.0.20348.4773"}},
      {"category": "product_version_range", "name": "<10.0.20348.4711", "product": {"product_id": "2", "name": "Windows Server 2022 <10.0.20348.4711"}},
      {"category": "product_version", "name": "10.0.20348.4773", "product": {"product_id": "11923", "name": "Windows Server 2022 10.0.20348.4773"}}
    ]},
    {"category": "vendor", "name": "Microsoft", "branches": [
      {"category": "product_name", "name": "Inclusive\u0000 Product", "branches": [
        {"category": "product_version_range", "name": "<=4.2", "product": {"product_id": "3", "name": "Inclusive Product <=4.2"}},
        {"category": "product_version_range", "name": "<= 9.5\u0000", "product": {"product_id": "6", "name": "Inclusive Product <=9.5"}}
      ]}
    ]},
    {"category": "product_name", "name": "Microsoft Office LTSC 2024", "branches": [
      {"category": "product_version_range", "name": "<https://aka.ms/OfficeSecurityReleases", "product": {"product_id": "4", "name": "Microsoft Office LTSC 2024 <https://aka.ms/OfficeSecurityReleases"}}
    ]},
    {"category": "product_name", "name": "Azure Service", "product": {"product_id": "5", "name": "Azure Service"}}
  ]},
  "vulnerabilities": [{
    "cve": "CVE-2026-21002",
    "product_status": {"fixed": ["11923", "5"], "known_affected": ["1", "2", "1", "3", "6", "4", "missing"]}
  }]
}`
	patches, err := csafToPatchesFromJSON([]byte(doc))
	if err != nil {
		t.Fatalf("csafToPatches: %v", err)
	}
	if len(patches) != 1 {
		t.Fatalf("len(patches) = %d, want 1", len(patches))
	}
	want := []feed.CNAAffected{
		{Vendor: "Microsoft", Product: "Windows Server 2022", Versions: []feed.CNAVersion{
			{LessThan: "10.0.20348.4773", Status: "affected"},
			{LessThan: "10.0.20348.4711", Status: "affected"},
		}},
		{Vendor: "Microsoft", Product: "Inclusive Product", Versions: []feed.CNAVersion{
			{LessThanOrEqual: "4.2", Status: "affected"},
			{LessThanOrEqual: "9.5", Status: "affected"},
		}},
		// The range is a link, not a version: MSRC says the product is affected, and not
		// in which versions.
		{Vendor: "Microsoft", Product: "Microsoft Office LTSC 2024", Versions: []feed.CNAVersion{{Status: "affected"}}},
	}
	if got := patches[0].CNAAffected; !reflect.DeepEqual(got, want) {
		t.Errorf("CNAAffected =\n%+v\nwant\n%+v", got, want)
	}
	if got := patches[0].AffectedCPEs; len(got) != 0 {
		t.Errorf("AffectedCPEs = %+v, want none", got)
	}
}

func TestCSAFToPatches_MultipleVulnerabilities(t *testing.T) {
	t.Parallel()

	doc := `{
  "document": {
    "title": "March 2026 Security Updates",
    "type": "csaf_security_advisory",
    "publisher": {"name": "Microsoft", "namespace": "https://msrc.microsoft.com"},
    "tracking": {
      "id": "2026-Mar",
      "status": "final",
      "version": "1.0",
      "initial_release_date": "2026-03-10T08:00:00Z",
      "current_release_date": "2026-03-12T08:00:00Z"
    }
  },
  "product_tree": {
    "branches": [{
      "category": "vendor",
      "name": "Microsoft",
      "branches": [{
        "category": "product_name",
        "name": "Office 365",
        "product": {"product_id": "O365", "name": "Microsoft Office 365"}
      }]
    }]
  },
  "vulnerabilities": [
    {
      "cve": "CVE-2026-30001",
      "title": "Office RCE",
      "notes": [{"type": "description", "text": "RCE in Office macro handling."}],
      "scores": [{"cvss_v3": {"version": "3.1", "baseScore": 8.8, "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H"}, "products": ["O365"]}],
      "product_status": {"known_affected": ["O365"]},
      "threats": [{"category": "impact", "details": "Important"}]
    },
    {
      "cve": "CVE-2026-30002",
      "title": "Office Info Disclosure",
      "notes": [{"type": "description", "text": "Information disclosure via document parsing."}],
      "scores": [{"cvss_v3": {"version": "3.1", "baseScore": 5.5, "vectorString": "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N"}, "products": ["O365"]}],
      "product_status": {"known_affected": ["O365"]},
      "threats": [{"category": "impact", "details": "Moderate"}]
    }
  ]
}`

	patches, err := csafToPatchesFromJSON([]byte(doc))
	if err != nil {
		t.Fatalf("csafToPatches: %v", err)
	}
	if len(patches) != 2 {
		t.Fatalf("len(patches) = %d, want 2", len(patches))
	}
	if patches[0].CVEID != "CVE-2026-30001" {
		t.Errorf("patches[0].CVEID = %q, want %q", patches[0].CVEID, "CVE-2026-30001")
	}
	if patches[1].CVEID != "CVE-2026-30002" {
		t.Errorf("patches[1].CVEID = %q, want %q", patches[1].CVEID, "CVE-2026-30002")
	}
}

func TestCSAFToPatches_VendorEnrichment(t *testing.T) {
	t.Parallel()

	patches, err := csafToPatchesFromJSON([]byte(minimalCSAFDoc))
	if err != nil {
		t.Fatalf("csafToPatches: %v", err)
	}
	if len(patches) != 1 {
		t.Fatalf("len(patches) = %d, want 1", len(patches))
	}

	p := patches[0]
	if p.VendorEnrichment == nil {
		t.Fatal("VendorEnrichment should not be nil")
	}

	// VendorSeverity from threats[category=impact]
	if p.VendorEnrichment.VendorSeverity == nil {
		t.Fatal("VendorSeverity should not be nil")
	}
	if *p.VendorEnrichment.VendorSeverity != "Critical" {
		t.Errorf("VendorSeverity = %q, want %q", *p.VendorEnrichment.VendorSeverity, "Critical")
	}

	// VendorFixState from remediations[category=vendor_fix]
	if p.VendorEnrichment.VendorFixState == nil {
		t.Fatal("VendorFixState should not be nil")
	}
	if *p.VendorEnrichment.VendorFixState != "Vendor Fix" {
		t.Errorf("VendorFixState = %q, want %q", *p.VendorEnrichment.VendorFixState, "Vendor Fix")
	}

	// Enrichment Data: exploitability, kb_articles, remediation_urls, product_statuses
	var data map[string]any
	if err := json.Unmarshal(p.VendorEnrichment.Data, &data); err != nil {
		t.Fatalf("unmarshal enrichment data: %v", err)
	}

	if data["exploitability"] != "Exploitation Less Likely" {
		t.Errorf("exploitability = %v, want %q", data["exploitability"], "Exploitation Less Likely")
	}

	kbArticles, ok := data["kb_articles"].([]any)
	if !ok {
		t.Fatalf("kb_articles not a slice: %T", data["kb_articles"])
	}
	if len(kbArticles) != 1 || kbArticles[0] != "KB5034765" {
		t.Errorf("kb_articles = %v, want [KB5034765]", kbArticles)
	}

	remURLs, ok := data["remediation_urls"].([]any)
	if !ok {
		t.Fatalf("remediation_urls not a slice: %T", data["remediation_urls"])
	}
	if len(remURLs) != 1 || remURLs[0] != "https://support.microsoft.com/kb/5034765" {
		t.Errorf("remediation_urls = %v, want [https://support.microsoft.com/kb/5034765]", remURLs)
	}

	prodStatuses, ok := data["product_statuses"].([]any)
	if !ok {
		t.Fatalf("product_statuses not a slice: %T", data["product_statuses"])
	}
	if len(prodStatuses) != 1 || prodStatuses[0] != "Windows 11 Version 22H2" {
		t.Errorf("product_statuses = %v, want [Windows 11 Version 22H2]", prodStatuses)
	}
}

func TestCSAFToPatches_HighestCVSSAcrossProducts(t *testing.T) {
	t.Parallel()

	doc := `{
  "document": {
    "title": "Test Multiple Scores",
    "type": "csaf_security_advisory",
    "publisher": {"name": "Microsoft", "namespace": "https://msrc.microsoft.com"},
    "tracking": {
      "id": "2026-Test",
      "status": "final",
      "version": "1.0",
      "initial_release_date": "2026-01-01T00:00:00Z",
      "current_release_date": "2026-01-02T00:00:00Z"
    }
  },
  "product_tree": {
    "branches": [{
      "category": "vendor",
      "name": "Microsoft",
      "branches": [
        {"category": "product_name", "name": "Win10", "product": {"product_id": "W10", "name": "Windows 10"}},
        {"category": "product_name", "name": "Win11", "product": {"product_id": "W11", "name": "Windows 11"}},
        {"category": "product_name", "name": "WinSrv", "product": {"product_id": "WS22", "name": "Windows Server 2022"}}
      ]
    }]
  },
  "vulnerabilities": [{
    "cve": "CVE-2026-99001",
    "title": "Multi-score vuln",
    "notes": [{"type": "description", "text": "Vuln with multiple scores."}],
    "scores": [
      {
        "cvss_v3": {"version": "3.1", "baseScore": 7.5, "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"},
        "products": ["W10"]
      },
      {
        "cvss_v3": {"version": "3.1", "baseScore": 9.8, "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
        "products": ["W11"]
      },
      {
        "cvss_v3": {"version": "3.1", "baseScore": 8.1, "vectorString": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"},
        "products": ["WS22"]
      }
    ],
    "product_status": {"known_affected": ["W10", "W11", "WS22"]},
    "threats": [{"category": "impact", "details": "Critical"}]
  }]
}`

	patches, err := csafToPatchesFromJSON([]byte(doc))
	if err != nil {
		t.Fatalf("csafToPatches: %v", err)
	}
	if len(patches) != 1 {
		t.Fatalf("len(patches) = %d, want 1", len(patches))
	}

	p := patches[0]
	if p.CVSSv3Score == nil {
		t.Fatal("CVSSv3Score should not be nil")
	}
	// Must take highest score across all products: 9.8
	if *p.CVSSv3Score != 9.8 {
		t.Errorf("CVSSv3Score = %v, want 9.8 (highest across products)", *p.CVSSv3Score)
	}
	if p.CVSSv3Vector == nil {
		t.Fatal("CVSSv3Vector should not be nil")
	}
	if *p.CVSSv3Vector != "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" {
		t.Errorf("CVSSv3Vector = %q, want the vector corresponding to highest score", *p.CVSSv3Vector)
	}
}

func TestCSAFToPatches_CVSSZeroIsValid(t *testing.T) {
	t.Parallel()

	// CVSS 0.0 is a valid score meaning "NONE" severity / informational.
	// It must not be discarded as "no score."
	csafJSON := `{
    "document": {
      "tracking": {"id": "CVSSZero", "initial_release_date": "2025-01-01T00:00:00Z", "current_release_date": "2025-01-01T00:00:00Z"},
      "title": "Test CVSS Zero"
    },
    "vulnerabilities": [{
      "cve": "CVE-2025-0000",
      "title": "CVSS zero test vuln",
      "scores": [{"cvss_v3": {"version": "3.1", "baseScore": 0.0, "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"}, "products": ["win11"]}],
      "notes": [{"type": "description", "text": "informational"}]
    }]
  }`

	patches, err := csafToPatchesFromJSON([]byte(csafJSON))
	if err != nil {
		t.Fatalf("csafToPatches: %v", err)
	}
	if len(patches) != 1 {
		t.Fatalf("len(patches) = %d, want 1", len(patches))
	}
	p := patches[0]
	if p.CVSSv3Score == nil {
		t.Fatal("CVSSv3Score should not be nil — 0.0 is a valid CVSS score")
	}
	if *p.CVSSv3Score != 0.0 {
		t.Errorf("CVSSv3Score = %v, want 0.0", *p.CVSSv3Score)
	}
	if p.CVSSv3Vector == nil {
		t.Fatal("CVSSv3Vector should not be nil when score is 0.0")
	}
	if *p.CVSSv3Vector != "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N" {
		t.Errorf("CVSSv3Vector = %q", *p.CVSSv3Vector)
	}
}

// --- Fetch tests ---

func TestFetch_Success(t *testing.T) {
	t.Parallel()

	changesCSV := `"2026/msrc_cve-2026-21001.json","2026-03-12T08:00:00Z"` + "\n"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, "/changes.csv"):
			w.Header().Set("Content-Type", "text/csv")
			_, _ = w.Write([]byte(changesCSV))
		case strings.HasSuffix(r.URL.Path, ".json"):
			_, _ = w.Write([]byte(minimalCSAFDoc))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client := &http.Client{
		Transport: reroute.To(srv.URL),
	}
	adapter := New(client)
	adapter.rateLimiter = rate.NewLimiter(rate.Inf, 1) // the test checks the patches, not pacing

	result, err := adapter.Fetch(context.Background(), nil)
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if len(result.Patches) != 1 {
		t.Fatalf("len(Patches) = %d, want 1", len(result.Patches))
	}
	if result.Patches[0].CVEID != "CVE-2026-21001" {
		t.Errorf("CVEID = %q, want CVE-2026-21001", result.Patches[0].CVEID)
	}
	if result.SourceMeta.SourceName != SourceName {
		t.Errorf("SourceName = %q, want %q", result.SourceMeta.SourceName, SourceName)
	}
	if result.NextCursor == nil {
		t.Fatal("NextCursor should not be nil")
	}

	var cur Cursor
	if err := json.Unmarshal(result.NextCursor, &cur); err != nil {
		t.Fatalf("unmarshal cursor: %v", err)
	}
	if cur.LastUpdated != "2026-03-12T08:00:00Z" {
		t.Errorf("cursor.LastUpdated = %q, want %q", cur.LastUpdated, "2026-03-12T08:00:00Z")
	}

	if !result.LastPage {
		t.Error("LastPage should be true for single-pass CSAF feed")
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

	changesCSV := `"2026/msrc_cve-2026-21001.json","2026-03-12T08:00:00Z"` + "\n"

	var requestCount atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestCount.Add(1)
		switch {
		case strings.HasSuffix(r.URL.Path, "/changes.csv"):
			w.Header().Set("Content-Type", "text/csv")
			_, _ = w.Write([]byte(changesCSV))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client := &http.Client{
		Transport: reroute.To(srv.URL),
	}
	adapter := New(client)

	cursorJSON, _ := json.Marshal(Cursor{
		LastUpdated: "2026-03-12T08:00:00Z",
		LastPath:    "2026/msrc_cve-2026-21001.json",
	})

	result, err := adapter.Fetch(context.Background(), cursorJSON)
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if len(result.Patches) != 0 {
		t.Errorf("len(Patches) = %d, want 0 (short-circuit)", len(result.Patches))
	}
	// Should have made the /changes.csv request but NOT any .json requests
	if requestCount.Load() != 1 {
		t.Errorf("requestCount = %d, want 1 (only /changes.csv, no .json)", requestCount.Load())
	}
}

// csafRecordingServer serves changesCSV and minimalCSAFDoc for every CSAF path,
// and records each CSAF path requested, in order.
func csafRecordingServer(t *testing.T, changesCSV string) (*Adapter, func() []string) {
	t.Helper()
	var mu sync.Mutex
	var requested []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/changes.csv"):
			w.Header().Set("Content-Type", "text/csv")
			_, _ = w.Write([]byte(changesCSV))
		case strings.HasSuffix(r.URL.Path, ".json"):
			mu.Lock()
			requested = append(requested, strings.TrimPrefix(r.URL.Path, "/csaf/advisories/"))
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(minimalCSAFDoc))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)

	adapter := New(&http.Client{
		Transport: reroute.To(srv.URL),
	})
	adapter.rateLimiter = rate.NewLimiter(rate.Inf, 1)
	return adapter, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(requested)
	}
}

func TestFetch_PagesInTimestampThenPathOrder(t *testing.T) {
	t.Parallel()

	// changes.csv lists the newest files first; several share a timestamp.
	changesCSV := strings.Join([]string{
		`"2026/msrc_cve-2026-0005.json","2026-03-12T08:00:00Z"`,
		`"2026/msrc_cve-2026-0003.json","2026-03-10T08:00:00Z"`,
		`"2026/msrc_cve-2026-0001.json","2026-03-10T08:00:00Z"`,
		`"2026/msrc_cve-2026-0002.json","2026-03-10T08:00:00Z"`,
		`"2025/msrc_cve-2025-0009.json","2025-01-01T07:00:00Z"`,
	}, "\n") + "\n"
	adapter, requested := csafRecordingServer(t, changesCSV)
	adapter.pageSize = 2

	var pageSizes []int
	var lastPages []bool
	var cursors []Cursor
	var cursor json.RawMessage
	for range 10 {
		result, err := adapter.Fetch(context.Background(), cursor)
		if err != nil {
			t.Fatalf("Fetch: %v", err)
		}
		pageSizes = append(pageSizes, len(result.Patches))
		lastPages = append(lastPages, result.LastPage)
		var cur Cursor
		if err := json.Unmarshal(result.NextCursor, &cur); err != nil {
			t.Fatalf("unmarshal cursor: %v", err)
		}
		cursors = append(cursors, cur)
		cursor = result.NextCursor
		if result.LastPage {
			break
		}
	}

	wantRequested := []string{
		"2025/msrc_cve-2025-0009.json",
		"2026/msrc_cve-2026-0001.json",
		"2026/msrc_cve-2026-0002.json",
		"2026/msrc_cve-2026-0003.json",
		"2026/msrc_cve-2026-0005.json",
	}
	if got := requested(); !slices.Equal(got, wantRequested) {
		t.Errorf("requested files = %v, want %v", got, wantRequested)
	}
	if want := []int{2, 2, 1}; !slices.Equal(pageSizes, want) {
		t.Errorf("page sizes = %v, want %v", pageSizes, want)
	}
	if want := []bool{false, false, true}; !slices.Equal(lastPages, want) {
		t.Errorf("LastPage per page = %v, want %v", lastPages, want)
	}
	wantCursors := []Cursor{
		{LastUpdated: "2026-03-10T08:00:00Z", LastPath: "2026/msrc_cve-2026-0001.json"},
		{LastUpdated: "2026-03-10T08:00:00Z", LastPath: "2026/msrc_cve-2026-0003.json"},
		{LastUpdated: "2026-03-12T08:00:00Z", LastPath: "2026/msrc_cve-2026-0005.json", CaughtUp: true},
	}
	if !slices.Equal(cursors, wantCursors) {
		t.Errorf("cursors = %+v, want %+v", cursors, wantCursors)
	}
}

func TestFetch_ResumesPartwayThroughSharedTimestamp(t *testing.T) {
	t.Parallel()

	changesCSV := strings.Join([]string{
		`"2026/msrc_cve-2026-0003.json","2026-03-10T08:00:00Z"`,
		`"2026/msrc_cve-2026-0001.json","2026-03-10T08:00:00Z"`,
		`"2026/msrc_cve-2026-0002.json","2026-03-10T08:00:00Z"`,
		`"2025/msrc_cve-2025-0009.json","2025-01-01T07:00:00Z"`,
	}, "\n") + "\n"
	adapter, requested := csafRecordingServer(t, changesCSV)

	cursorJSON, _ := json.Marshal(Cursor{
		LastUpdated: "2026-03-10T08:00:00Z",
		LastPath:    "2026/msrc_cve-2026-0001.json",
	})
	result, err := adapter.Fetch(context.Background(), cursorJSON)
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}

	want := []string{"2026/msrc_cve-2026-0002.json", "2026/msrc_cve-2026-0003.json"}
	if got := requested(); !slices.Equal(got, want) {
		t.Errorf("requested files = %v, want %v", got, want)
	}
	if !result.LastPage {
		t.Error("LastPage = false, want true when every remaining file fits in one page")
	}
}

func TestFetch_HTTPError(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	client := &http.Client{
		Transport: reroute.To(srv.URL),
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

func TestFetch_CSAFHTTPError(t *testing.T) {
	t.Parallel()

	changesCSV := `"2026/msrc_cve-2026-21001.json","2026-04-01T00:00:00Z"` + "\n"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/changes.csv"):
			w.Header().Set("Content-Type", "text/csv")
			_, _ = w.Write([]byte(changesCSV))
		case strings.HasSuffix(r.URL.Path, ".json"):
			w.WriteHeader(http.StatusInternalServerError)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client := &http.Client{
		Transport: reroute.To(srv.URL),
	}
	adapter := New(client)
	adapter.rateLimiter = rate.NewLimiter(rate.Inf, 1) // the test checks the error path, not pacing

	_, err := adapter.Fetch(context.Background(), nil)
	if err == nil {
		t.Fatal("expected error when CSAF returns 500, got nil")
	}
	if !strings.Contains(err.Error(), "HTTP 500") {
		t.Errorf("error = %q, want 'HTTP 500'", err.Error())
	}
}

func TestCSAFToPatches_CVSSv4(t *testing.T) {
	t.Parallel()

	doc := `{
  "document": {
    "title": "Test CVSSv4",
    "type": "csaf_security_advisory",
    "publisher": {"name": "Microsoft", "namespace": "https://msrc.microsoft.com"},
    "tracking": {"id": "2026-Test", "status": "final", "version": "1.0",
      "initial_release_date": "2026-01-01T00:00:00Z", "current_release_date": "2026-01-02T00:00:00Z"}
  },
  "product_tree": {"branches": [{"category": "vendor", "name": "Microsoft",
    "branches": [{"category": "product_name", "name": "Win11",
      "product": {"product_id": "W11", "name": "Windows 11"}}]}]},
  "vulnerabilities": [{
    "cve": "CVE-2026-40001",
    "title": "CVSSv4 test vuln",
    "scores": [{
      "cvss_v4": {"version": "4.0", "baseScore": 8.2, "vectorString": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:L/VA:N/SC:N/SI:N/SA:N"},
      "products": ["W11"]
    }],
    "product_status": {"known_affected": ["W11"]},
    "threats": [{"category": "impact", "details": "Important"}]
  }]
}`

	patches, err := csafToPatchesFromJSON([]byte(doc))
	if err != nil {
		t.Fatalf("csafToPatches: %v", err)
	}
	if len(patches) != 1 {
		t.Fatalf("len(patches) = %d, want 1", len(patches))
	}

	p := patches[0]
	if p.CVSSv4Score == nil {
		t.Fatal("CVSSv4Score should not be nil")
	}
	if *p.CVSSv4Score != 8.2 {
		t.Errorf("CVSSv4Score = %v, want 8.2", *p.CVSSv4Score)
	}
	if p.CVSSv4Vector == nil {
		t.Fatal("CVSSv4Vector should not be nil")
	}
	if *p.CVSSv4Vector != "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:L/VA:N/SC:N/SI:N/SA:N" {
		t.Errorf("CVSSv4Vector = %q", *p.CVSSv4Vector)
	}
	// Should not have CVSSv3
	if p.CVSSv3Score != nil {
		t.Errorf("CVSSv3Score should be nil when only CVSSv4 present, got %v", *p.CVSSv3Score)
	}
}

func TestCSAFToPatches_EmptyCVESkipped(t *testing.T) {
	t.Parallel()

	doc := `{
  "document": {
    "title": "Test",
    "type": "csaf_security_advisory",
    "publisher": {"name": "Microsoft", "namespace": "https://msrc.microsoft.com"},
    "tracking": {"id": "2026-Test", "status": "final", "version": "1.0",
      "initial_release_date": "2026-01-01T00:00:00Z", "current_release_date": "2026-01-02T00:00:00Z"}
  },
  "product_tree": {"branches": []},
  "vulnerabilities": [
    {"cve": "", "title": "No CVE ID"},
    {"cve": "CVE-2026-50001", "title": "Real vuln"}
  ]
}`

	patches, err := csafToPatchesFromJSON([]byte(doc))
	if err != nil {
		t.Fatalf("csafToPatches: %v", err)
	}
	if len(patches) != 1 {
		t.Fatalf("len(patches) = %d, want 1 (empty CVE skipped)", len(patches))
	}
	if patches[0].CVEID != "CVE-2026-50001" {
		t.Errorf("CVEID = %q, want CVE-2026-50001", patches[0].CVEID)
	}
}

func TestCSAFToPatches_NoEnrichmentReturnsNil(t *testing.T) {
	t.Parallel()

	doc := `{
  "document": {
    "title": "Test",
    "type": "csaf_security_advisory",
    "publisher": {"name": "Microsoft", "namespace": "https://msrc.microsoft.com"},
    "tracking": {"id": "2026-Test", "status": "final", "version": "1.0",
      "initial_release_date": "2026-01-01T00:00:00Z", "current_release_date": "2026-01-02T00:00:00Z"}
  },
  "product_tree": {"branches": []},
  "vulnerabilities": [{
    "cve": "CVE-2026-60001",
    "title": "No threats or remediations",
    "scores": [{"cvss_v3": {"version": "3.1", "baseScore": 5.0, "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L"}, "products": []}],
    "product_status": {"known_affected": []}
  }]
}`

	patches, err := csafToPatchesFromJSON([]byte(doc))
	if err != nil {
		t.Fatalf("csafToPatches: %v", err)
	}
	if len(patches) != 1 {
		t.Fatalf("len(patches) = %d, want 1", len(patches))
	}
	if patches[0].VendorEnrichment != nil {
		t.Error("VendorEnrichment should be nil when no threats or remediations exist")
	}
}

// --- helper: parse CSAF JSON and convert to patches ---

func csafToPatchesFromJSON(data []byte) ([]feed.CanonicalPatch, error) {
	doc, err := parseCSAFDocument(data)
	if err != nil {
		return nil, err
	}
	return csafToPatches(doc), nil
}

// TestNew_RateLimitIsOneRequestPerSecond pins the limiter New configures. The other
// tests, the golden test included, replace it so they do not wait on it.
func TestNew_RateLimitIsOneRequestPerSecond(t *testing.T) {
	t.Parallel()
	a := New(nil)
	if got, want := a.rateLimiter.Limit(), rate.Every(time.Second); got != want {
		t.Errorf("rate limit = %v per second, want %v (one request per second)", got, want)
	}
	if got := a.rateLimiter.Burst(); got != 1 {
		t.Errorf("burst = %d, want 1", got)
	}
}

// fetchWithLimiter runs one Fetch against a fixture server whose changes.csv lists
// two documents, with the adapter's limiter replaced by lim, and returns the number
// of requests the server received and the error that ended Fetch or its page.
func fetchWithLimiter(t *testing.T, ctx context.Context, lim *rate.Limiter) (int32, error) {
	t.Helper()
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		switch {
		case strings.HasSuffix(r.URL.Path, "/changes.csv"):
			w.Header().Set("Content-Type", "text/csv")
			_, _ = w.Write([]byte(`"2026/msrc_cve-2026-21001.json","2026-03-12T08:00:00Z"` + "\n" +
				`"2026/msrc_cve-2026-21002.json","2026-03-12T09:00:00Z"` + "\n"))
		case strings.HasSuffix(r.URL.Path, ".json"):
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(minimalCSAFDoc))
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
			http.Error(w, "unexpected request", http.StatusNotFound)
		}
	}))
	defer srv.Close()

	a := New(&http.Client{Transport: reroute.To(srv.URL)})
	a.rateLimiter = lim
	result, err := a.Fetch(ctx, nil)
	if err == nil {
		err = result.Interrupted
	}
	return requests.Load(), err
}

// TestFetch_RateLimitRefusedBeforeChangesRequest checks Fetch waits on the limiter
// before it downloads changes.csv: a limiter that refuses at once stops it before
// any request.
func TestFetch_RateLimitRefusedBeforeChangesRequest(t *testing.T) {
	t.Parallel()
	requests, err := fetchWithLimiter(t, context.Background(), rate.NewLimiter(0, 0))
	if err == nil || !strings.Contains(err.Error(), "msrc: rate limit") {
		t.Errorf("Fetch error = %v, want an msrc rate limit error", err)
	}
	if requests != 0 {
		t.Errorf("server received %d requests, want 0", requests)
	}
}

// TestFetch_RateLimitRefusedBeforeDocumentRequest checks Fetch waits on the limiter
// before each CSAF document: the limiter grants the changes.csv request and the
// first document, and refuses the next wait at once, because the context has a
// deadline and no token will come. With one wait for all documents, both would be
// fetched.
func TestFetch_RateLimitRefusedBeforeDocumentRequest(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	requests, err := fetchWithLimiter(t, ctx, rate.NewLimiter(0, 2))
	if err == nil || !strings.Contains(err.Error(), "msrc: rate limit") {
		t.Errorf("Fetch error = %v, want an msrc rate limit error", err)
	}
	if requests != 2 {
		t.Errorf("server received %d requests, want 2 (changes.csv and the first document)", requests)
	}
}

// A vulnerability is read under a CVE ID, or under MSRC's own ID in an advisory about no
// CVE. A document that lists none is counted too: its members may have other names.
func TestFetch_CountsUnreadableVulnerabilities(t *testing.T) {
	defaultlog.Replace(t, slog.DiscardHandler)
	for _, tt := range []struct {
		name, body     string
		want           []string
		wantUnreadable int
	}{
		{"a CVE", `{"vulnerabilities":[{"cve":"CVE-2026-0001"}]}`, []string{"CVE-2026-0001"}, 0},
		{"an MSRC advisory", `{"vulnerabilities":[{"cve":"ADV260001"}]}`, []string{"ADV260001"}, 0},
		{"another ID", `{"vulnerabilities":[{"cve":"CVE-2026-0001"},{"cve":"KB1"},{"cve":""},{}]}`, []string{"CVE-2026-0001"}, 3},
		{"no vulnerabilities", `{"vulnerabilities":[]}`, nil, 1},
		{"another key", `{"flaws":[{"cve":"CVE-2026-0001"}]}`, nil, 1},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "changes.csv") {
				_, _ = io.WriteString(w, "\"2026/a.json\",\"2026-01-01T00:00:00Z\"\n")
				return
			}
			_, _ = io.WriteString(w, tt.body)
		}))
		t.Cleanup(srv.Close)
		result, err := NewUnlimited(&http.Client{Transport: reroute.To(srv.URL)}).Fetch(t.Context(), nil)
		if err != nil {
			t.Errorf("%s: %v", tt.name, err)
			continue
		}
		var ids []string
		for _, p := range result.Patches {
			ids = append(ids, p.CVEID)
		}
		if !slices.Equal(ids, tt.want) || result.Unreadable.Count != tt.wantUnreadable {
			t.Errorf("%s: patches %v, %d unreadable; want %v and %d", tt.name, ids, result.Unreadable.Count, tt.want, tt.wantUnreadable)
		}
	}
}
