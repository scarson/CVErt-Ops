// ABOUTME: Regression test for GHSA adapter CVSS 0.0 rejection bug.
// ABOUTME: Validates that a CVSS base score of 0.0 is accepted, not silently dropped.
package ghsa

import (
	"encoding/json"
	"testing"
)

func TestParseAdvisory_CVSSv3ZeroScore(t *testing.T) {
	t.Parallel()

	cveID := "CVE-2024-00000"
	rec := ghsaAdvisory{
		GHSAID:      "GHSA-test-0000-0000",
		CVEID:       &cveID,
		Severity:    "NONE",
		Summary:     "No impact",
		PublishedAt: "2024-01-01T00:00:00Z",
		UpdatedAt:   "2024-01-01T00:00:00Z",
		CVSSSeverities: &ghsaCVSSSeverities{
			CVSSv3: &ghsaCVSSEntry{
				Score:        new(0.0),
				VectorString: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
			},
		},
	}

	patch := parseAdvisory(rec)
	if patch == nil {
		t.Fatal("parseAdvisory returned nil")
	}
	if patch.CVSSv3Score == nil {
		t.Fatal("CVSSv3Score is nil; 0.0 score was rejected")
	}
	if *patch.CVSSv3Score != 0.0 {
		t.Errorf("CVSSv3Score = %v, want 0.0", *patch.CVSSv3Score)
	}
}

func TestParseAdvisory_CVSSv4ZeroScore(t *testing.T) {
	t.Parallel()

	cveID := "CVE-2024-00001"
	rec := ghsaAdvisory{
		GHSAID:      "GHSA-test-0000-0001",
		CVEID:       &cveID,
		Severity:    "NONE",
		Summary:     "No impact V4",
		PublishedAt: "2024-01-01T00:00:00Z",
		UpdatedAt:   "2024-01-01T00:00:00Z",
		CVSSSeverities: &ghsaCVSSSeverities{
			CVSSv4: &ghsaCVSSEntry{
				Score:        new(0.0),
				VectorString: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N",
			},
		},
	}

	patch := parseAdvisory(rec)
	if patch == nil {
		t.Fatal("parseAdvisory returned nil")
	}
	if patch.CVSSv4Score == nil {
		t.Fatal("CVSSv4Score is nil; 0.0 score was rejected")
	}
	if *patch.CVSSv4Score != 0.0 {
		t.Errorf("CVSSv4Score = %v, want 0.0", *patch.CVSSv4Score)
	}
}

func TestParseAdvisory_CVSSFallbackZeroScore(t *testing.T) {
	t.Parallel()

	// Test the fallback path: top-level cvss field (no version distinction).
	cveID := "CVE-2024-00002"
	rec := ghsaAdvisory{
		GHSAID:      "GHSA-test-0000-0002",
		CVEID:       &cveID,
		Severity:    "NONE",
		Summary:     "No impact fallback",
		PublishedAt: "2024-01-01T00:00:00Z",
		UpdatedAt:   "2024-01-01T00:00:00Z",
		CVSS: &ghsaCVSSEntry{
			Score:        new(0.0),
			VectorString: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
		},
	}

	patch := parseAdvisory(rec)
	if patch == nil {
		t.Fatal("parseAdvisory returned nil")
	}
	if patch.CVSSv3Score == nil {
		t.Fatal("CVSSv3Score is nil; fallback 0.0 score was rejected")
	}
	if *patch.CVSSv3Score != 0.0 {
		t.Errorf("CVSSv3Score = %v, want 0.0", *patch.CVSSv3Score)
	}
}

// GitHub sends {"vector_string": null, "score": 0.0} for an advisory that has no
// score in one CVSS version, and {"vector_string": null, "score": null} in the
// top-level cvss field.
func TestParseAdvisory_CVSSEntryWithoutVectorOrScore(t *testing.T) {
	t.Parallel()

	const (
		v3Vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"
		v4Vector = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
	)
	tests := []struct {
		name             string
		record           string
		wantV3, wantV4   *float64
		wantV3V, wantV4V string
	}{
		{
			name:   "v3 only",
			record: `"cvss":{"vector_string":"` + v3Vector + `","score":10.0},"cvss_severities":{"cvss_v3":{"vector_string":"` + v3Vector + `","score":10.0},"cvss_v4":{"vector_string":null,"score":0.0}}`,
			wantV3: new(10.0), wantV3V: v3Vector,
		},
		{
			name:   "v4 only",
			record: `"cvss":{"vector_string":null,"score":null},"cvss_severities":{"cvss_v3":{"vector_string":null,"score":0.0},"cvss_v4":{"vector_string":"` + v4Vector + `","score":9.3}}`,
			wantV4: new(9.3), wantV4V: v4Vector,
		},
		{
			name:   "neither",
			record: `"cvss":{"vector_string":null,"score":null},"cvss_severities":{"cvss_v3":{"vector_string":null,"score":0.0},"cvss_v4":{"vector_string":"","score":0.0}}`,
		},
		{
			name:   "top-level entry with a zero score and no vector",
			record: `"cvss":{"vector_string":null,"score":0.0}`,
		},
		{
			name:   "top-level entry replaces a v3 entry without a vector",
			record: `"cvss":{"vector_string":"` + v3Vector + `","score":10.0},"cvss_severities":{"cvss_v3":{"vector_string":null,"score":0.0},"cvss_v4":null}`,
			wantV3: new(10.0), wantV3V: v3Vector,
		},
		{
			name:   "top-level v4 vector is not a v3 score",
			record: `"cvss":{"vector_string":"` + v4Vector + `","score":9.3},"cvss_severities":{"cvss_v3":{"vector_string":null,"score":0.0},"cvss_v4":{"vector_string":"` + v4Vector + `","score":9.3}}`,
			wantV4: new(9.3), wantV4V: v4Vector,
		},
		{
			name:    "vector with a null score",
			record:  `"cvss_severities":{"cvss_v3":{"vector_string":"` + v3Vector + `","score":null},"cvss_v4":null}`,
			wantV3V: v3Vector,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var rec ghsaAdvisory
			if err := json.Unmarshal([]byte(`{"ghsa_id":"GHSA-aaaa-bbbb-cccc",`+tt.record+`}`), &rec); err != nil {
				t.Fatalf("decode advisory: %v", err)
			}
			patch := parseAdvisory(rec)
			if patch == nil {
				t.Fatal("parseAdvisory returned nil")
			}
			checkCVSS(t, "v3", patch.CVSSv3Score, patch.CVSSv3Vector, tt.wantV3, tt.wantV3V)
			checkCVSS(t, "v4", patch.CVSSv4Score, patch.CVSSv4Vector, tt.wantV4, tt.wantV4V)
		})
	}
}

// checkCVSS compares one CVSS version's score and vector; an empty wantVector
// means no vector.
func checkCVSS(t *testing.T, version string, score *float64, vector *string, wantScore *float64, wantVector string) {
	t.Helper()
	switch {
	case (score == nil) != (wantScore == nil):
		t.Errorf("%s score present = %v, want %v", version, score != nil, wantScore != nil)
	case score != nil && *score != *wantScore:
		t.Errorf("%s score = %v, want %v", version, *score, *wantScore)
	}
	var gotVector string
	if vector != nil {
		gotVector = *vector
	}
	if gotVector != wantVector {
		t.Errorf("%s vector = %q, want %q", version, gotVector, wantVector)
	}
}
