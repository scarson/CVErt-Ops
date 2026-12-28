// ABOUTME: Unit and integration tests for the CVE list, detail and cursor handlers.
// ABOUTME: Integration cases use real Postgres via testutil.NewTestDB and the merge pipeline.
package api

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/scarson/cvert-ops/internal/feed"
	"github.com/scarson/cvert-ops/internal/merge"
	generated "github.com/scarson/cvert-ops/internal/store/generated"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// ── cursor encode/decode ──────────────────────────────────────────────────────

func TestCursorRoundTrip(t *testing.T) {
	t.Parallel()

	// Build a synthetic CVE row with a known date and ID.
	ts := time.Date(2026, 2, 25, 12, 0, 0, 0, time.UTC)
	row := generated.CVE{
		CveID:                 "CVE-2024-99999",
		DateModifiedCanonical: ts,
	}

	encoded := encodeCursor(row)
	if encoded == "" {
		t.Fatal("encodeCursor returned empty string")
	}

	decoded, err := decodeCursor(encoded)
	if err != nil {
		t.Fatalf("decodeCursor: %v", err)
	}
	if decoded == nil {
		t.Fatal("decodeCursor returned nil")
	}
	if decoded.CVEID != "CVE-2024-99999" {
		t.Errorf("CVEID = %q, want %q", decoded.CVEID, "CVE-2024-99999")
	}

	// SortDate must round-trip back to the same instant.
	parsed, err := time.Parse(time.RFC3339Nano, decoded.SortDate)
	if err != nil {
		t.Fatalf("parse SortDate %q: %v", decoded.SortDate, err)
	}
	if !parsed.UTC().Equal(ts) {
		t.Errorf("SortDate round-trip: got %v, want %v", parsed.UTC(), ts)
	}
}

func TestDecodeCursorEmpty(t *testing.T) {
	t.Parallel()

	cur, err := decodeCursor("")
	if err != nil {
		t.Fatalf("decodeCursor(\"\") should return nil,nil; got error %v", err)
	}
	if cur != nil {
		t.Errorf("decodeCursor(\"\") = %+v, want nil", cur)
	}
}

func TestDecodeCursorInvalidBase64(t *testing.T) {
	t.Parallel()

	_, err := decodeCursor("!!!not-base64!!!")
	if err == nil {
		t.Error("expected error for invalid base64, got nil")
	}
}

func TestDecodeCursorMissingCVEID(t *testing.T) {
	t.Parallel()

	// Valid base64 of JSON with no cve_id.
	_, err := decodeCursor("e30") // base64url of "{}"
	if err == nil {
		t.Error("expected error for cursor missing cve_id, got nil")
	}
}

// TestDecodeCursor_RefusesEditedCursor checks that a CVE list cursor whose JSON
// a caller has edited is refused instead of partly applied.
func TestDecodeCursor_RefusesEditedCursor(t *testing.T) {
	t.Parallel()

	cases := map[string]string{
		"unknown member": `{"d":"2026-02-25T12:00:00Z","id":"CVE-2024-99999","x":1}`,
		"case variant":   `{"D":"2026-02-25T12:00:00Z","id":"CVE-2024-99999"}`,
		"duplicate name": `{"d":"2026-02-25T12:00:00Z","id":"CVE-2024-99999","id":"CVE-2024-00001"}`,
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			cur, err := decodeCursor(base64.RawURLEncoding.EncodeToString([]byte(raw)))
			if err == nil {
				t.Errorf("decodeCursor(%s) accepted the cursor as %+v", raw, cur)
			}
		})
	}
}

// ── nilIfEmpty ────────────────────────────────────────────────────────────────

func TestNilIfEmpty(t *testing.T) {
	t.Parallel()

	if got := nilIfEmpty(""); got != nil {
		t.Errorf("nilIfEmpty(\"\") = %v, want nil", got)
	}

	s := "hello"
	got := nilIfEmpty(s)
	if got == nil {
		t.Fatal("nilIfEmpty(non-empty) returned nil")
	}
	if *got != s {
		t.Errorf("nilIfEmpty(%q) = %q, want %q", s, *got, s)
	}
}

// ── parseQueryDate ────────────────────────────────────────────────────────────

func TestParseQueryDate(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		input   string
		wantNil bool
		wantUTC time.Time
	}{
		{
			name:    "RFC3339",
			input:   "2026-02-25T12:00:00Z",
			wantUTC: time.Date(2026, 2, 25, 12, 0, 0, 0, time.UTC),
		},
		{
			name:    "date only",
			input:   "2026-02-25",
			wantUTC: time.Date(2026, 2, 25, 0, 0, 0, 0, time.UTC),
		},
		{
			name:    "invalid",
			input:   "not-a-date",
			wantNil: true,
		},
		{
			name:    "empty",
			input:   "",
			wantNil: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := parseQueryDate(tc.input)
			if tc.wantNil {
				if got != nil {
					t.Errorf("parseQueryDate(%q) = %v, want nil", tc.input, got)
				}
				return
			}
			if got == nil {
				t.Fatalf("parseQueryDate(%q) = nil, want %v", tc.input, tc.wantUTC)
			}
			if !got.UTC().Equal(tc.wantUTC) {
				t.Errorf("parseQueryDate(%q) = %v, want %v", tc.input, got.UTC(), tc.wantUTC)
			}
		})
	}
}

// ── ListCVEsInput.resolveOptionalFilters ─────────────────────────────────────

// TestResolveOptionalFilters tests the filter parsing logic directly via the
// internal helper, avoiding the need to implement the full huma.Context interface.
func TestResolveOptionalFilters(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		params      map[string]string
		wantErrs    int
		wantCVSSMin *float64
		wantCVSSMax *float64
		wantEPSSMin *float64
		wantEPSSMax *float64
		wantKEV     *bool
		wantExploit *bool
	}{
		{
			name:   "all empty — no filters",
			params: map[string]string{},
		},
		{
			name:        "valid cvss_min",
			params:      map[string]string{"cvss_min": "7.5"},
			wantCVSSMin: floatPtr(7.5),
		},
		{
			name:        "cvss_min zero is valid",
			params:      map[string]string{"cvss_min": "0"},
			wantCVSSMin: floatPtr(0),
		},
		{
			name:        "valid epss_max",
			params:      map[string]string{"epss_max": "0.95"},
			wantEPSSMax: floatPtr(0.95),
		},
		{
			name:     "cvss_min out of range",
			params:   map[string]string{"cvss_min": "11"},
			wantErrs: 1,
		},
		{
			name:     "epss_min negative",
			params:   map[string]string{"epss_min": "-0.1"},
			wantErrs: 1,
		},
		{
			name:     "cvss_max not a number",
			params:   map[string]string{"cvss_max": "high"},
			wantErrs: 1,
		},
		{
			name:     "cvss_min NaN — fails both range comparisons, so is refused explicitly",
			params:   map[string]string{"cvss_min": "NaN"},
			wantErrs: 1,
		},
		{
			name:     "epss_max nan in lower case",
			params:   map[string]string{"epss_max": "nan"},
			wantErrs: 1,
		},
		{
			name:     "cvss_max infinity",
			params:   map[string]string{"cvss_max": "+Inf"},
			wantErrs: 1,
		},
		{
			name:     "epss_min negative infinity",
			params:   map[string]string{"epss_min": "-Infinity"},
			wantErrs: 1,
		},
		{
			name:        "epss_min zero is valid",
			params:      map[string]string{"epss_min": "0"},
			wantEPSSMin: floatPtr(0),
		},
		{
			name:    "in_cisa_kev true",
			params:  map[string]string{"in_cisa_kev": "true"},
			wantKEV: boolPtr(true),
		},
		{
			name:    "in_cisa_kev false — false is a valid filter value",
			params:  map[string]string{"in_cisa_kev": "false"},
			wantKEV: boolPtr(false),
		},
		{
			name:        "exploit_available true",
			params:      map[string]string{"exploit_available": "true"},
			wantExploit: boolPtr(true),
		},
		{
			name:        "multiple valid params",
			params:      map[string]string{"cvss_min": "5", "cvss_max": "9", "in_cisa_kev": "true"},
			wantCVSSMin: floatPtr(5),
			wantCVSSMax: floatPtr(9),
			wantKEV:     boolPtr(true),
		},
		{
			name:    "in_cisa_kev TRUE (uppercase) — must not silently coerce to false",
			params:  map[string]string{"in_cisa_kev": "TRUE"},
			wantKEV: boolPtr(true),
		},
		{
			name:    "in_cisa_kev FALSE (uppercase) — case-insensitive comparison",
			params:  map[string]string{"in_cisa_kev": "FALSE"},
			wantKEV: boolPtr(false),
		},
		{
			name:        "exploit_available TRUE (uppercase)",
			params:      map[string]string{"exploit_available": "TRUE"},
			wantExploit: boolPtr(true),
		},
		{
			name:    "in_cisa_kev True (mixed case) — EqualFold accepts any casing",
			params:  map[string]string{"in_cisa_kev": "True"},
			wantKEV: boolPtr(true),
		},
		{
			name:     "in_cisa_kev yes — invalid boolean value",
			params:   map[string]string{"in_cisa_kev": "yes"},
			wantErrs: 1,
		},
		{
			name:     "in_cisa_kev 1 — invalid boolean value",
			params:   map[string]string{"in_cisa_kev": "1"},
			wantErrs: 1,
		},
		{
			name:        "exploit_available True (mixed case)",
			params:      map[string]string{"exploit_available": "True"},
			wantExploit: boolPtr(true),
		},
		{
			name:     "exploit_available yes — invalid boolean value",
			params:   map[string]string{"exploit_available": "yes"},
			wantErrs: 1,
		},
		{
			name:     "exploit_available 1 — invalid boolean value",
			params:   map[string]string{"exploit_available": "1"},
			wantErrs: 1,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Simulate huma binding the string fields.
			input := &ListCVEsInput{
				InCISAKEV:    tc.params["in_cisa_kev"],
				ExploitAvail: tc.params["exploit_available"],
				CVSSMin:      tc.params["cvss_min"],
				CVSSMax:      tc.params["cvss_max"],
				EPSSMin:      tc.params["epss_min"],
				EPSSMax:      tc.params["epss_max"],
			}
			errs := input.resolveOptionalFilters()

			if len(errs) != tc.wantErrs {
				t.Errorf("resolveOptionalFilters errors: got %d, want %d — %v", len(errs), tc.wantErrs, errs)
			}
			if tc.wantErrs > 0 {
				return
			}

			checkFloatPtr(t, "cvssMin", input.cvssMin, tc.wantCVSSMin)
			checkFloatPtr(t, "cvssMax", input.cvssMax, tc.wantCVSSMax)
			checkFloatPtr(t, "epssMin", input.epssMin, tc.wantEPSSMin)
			checkFloatPtr(t, "epssMax", input.epssMax, tc.wantEPSSMax)
			checkBoolPtr(t, "inCISAKEVBool", input.inCISAKEVBool, tc.wantKEV)
			checkBoolPtr(t, "exploitAvailBool", input.exploitAvailBool, tc.wantExploit)
		})
	}
}

// TestResolveOptionalFilters_KEVFields checks kev_ransomware_use parses as
// in_cisa_kev does, and kev_added_since accepts only a YYYY-MM-DD date, read as
// 00:00 UTC on that date. An invalid value yields one error located at its param.
func TestResolveOptionalFilters_KEVFields(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name           string
		ransomware     string
		addedSince     string
		wantErrAt      string // location of the one expected error; empty for none
		wantRansomware *bool
		wantAddedSince *time.Time
	}{
		{name: "both empty — no filters"},
		{name: "ransomware true", ransomware: "true", wantRansomware: boolPtr(true)},
		{name: "ransomware FALSE", ransomware: "FALSE", wantRansomware: boolPtr(false)},
		{name: "ransomware True", ransomware: "True", wantRansomware: boolPtr(true)},
		{name: "ransomware yes", ransomware: "yes", wantErrAt: "query.kev_ransomware_use"},
		{name: "ransomware 1", ransomware: "1", wantErrAt: "query.kev_ransomware_use"},
		{
			name:           "added since a date",
			addedSince:     "2025-12-12",
			wantAddedSince: new(time.Date(2025, 12, 12, 0, 0, 0, 0, time.UTC)),
		},
		{name: "added since a timestamp", addedSince: "2025-12-12T00:00:00Z", wantErrAt: "query.kev_added_since"},
		{name: "added since a month 13", addedSince: "2025-13-01", wantErrAt: "query.kev_added_since"},
		{name: "added since February 30", addedSince: "2025-02-30", wantErrAt: "query.kev_added_since"},
		{name: "added since unpadded", addedSince: "2025-1-5", wantErrAt: "query.kev_added_since"},
		{name: "added since text", addedSince: "yesterday", wantErrAt: "query.kev_added_since"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			input := &ListCVEsInput{KEVRansomwareUse: tc.ransomware, KEVAddedSince: tc.addedSince}
			errs := input.resolveOptionalFilters()

			if tc.wantErrAt != "" {
				if len(errs) != 1 {
					t.Fatalf("errors = %v, want one at %s", errs, tc.wantErrAt)
				}
				detail, ok := errs[0].(*huma.ErrorDetail)
				if !ok || detail.Location != tc.wantErrAt {
					t.Errorf("error = %#v, want a *huma.ErrorDetail at %s", errs[0], tc.wantErrAt)
				}
				return
			}
			if len(errs) != 0 {
				t.Fatalf("errors = %v, want none", errs)
			}
			checkBoolPtr(t, "kevRansomwareUseBool", input.kevRansomwareUseBool, tc.wantRansomware)
			switch {
			case tc.wantAddedSince == nil && input.kevAddedSinceTime != nil:
				t.Errorf("kevAddedSinceTime = %v, want nil", *input.kevAddedSinceTime)
			case tc.wantAddedSince != nil && (input.kevAddedSinceTime == nil || !input.kevAddedSinceTime.Equal(*tc.wantAddedSince)):
				t.Errorf("kevAddedSinceTime = %v, want %v", input.kevAddedSinceTime, *tc.wantAddedSince)
			}
		})
	}
}

// ── cveToItem ─────────────────────────────────────────────────────────────────

func TestCVEToItemMinimal(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 2, 25, 12, 0, 0, 0, time.UTC)
	row := generated.CVE{
		CveID:                 "CVE-2024-12345",
		DateModifiedCanonical: now,
		DateFirstSeen:         now,
		// All optional fields left as zero (invalid sql.Null*).
	}
	item := cveToItem(row)

	if item.CVEID != "CVE-2024-12345" {
		t.Errorf("CVEID = %q, want %q", item.CVEID, "CVE-2024-12345")
	}
	if item.Status != nil {
		t.Errorf("Status = %v, want nil (null NullString)", item.Status)
	}
	if item.DatePublished != nil {
		t.Errorf("DatePublished = %v, want nil (null NullTime)", item.DatePublished)
	}
	if item.DescriptionPrimary != nil {
		t.Errorf("DescriptionPrimary = %v, want nil (null NullString)", item.DescriptionPrimary)
	}
	if item.Severity != nil {
		t.Errorf("Severity = %v, want nil (null NullString)", item.Severity)
	}
	if item.CVSSv3Score != nil {
		t.Errorf("CVSSv3Score = %v, want nil (null NullFloat64)", item.CVSSv3Score)
	}
	if item.CVSSv4Score != nil {
		t.Errorf("CVSSv4Score = %v, want nil (null NullFloat64)", item.CVSSv4Score)
	}
	if item.EPSSScore != nil {
		t.Errorf("EPSSScore = %v, want nil (null NullFloat64)", item.EPSSScore)
	}
	if item.KEVRansomwareUse {
		t.Error("KEVRansomwareUse = true, want false")
	}
	if item.KEVDateAdded != nil {
		t.Errorf("KEVDateAdded = %v, want nil (null NullTime)", *item.KEVDateAdded)
	}
	if item.KEVDueDate != nil {
		t.Errorf("KEVDueDate = %v, want nil (null NullTime)", *item.KEVDueDate)
	}
}

// TestCVEToItemKEVFields checks the KEV dates render as the UTC calendar date of
// the stored value, also when the driver returns the instant in another zone.
func TestCVEToItemKEVFields(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 2, 25, 12, 0, 0, 0, time.UTC)
	eastOfUTC := time.FixedZone("UTC-5", -5*60*60)
	row := generated.CVE{
		CveID:                 "CVE-2021-44228",
		DateModifiedCanonical: now,
		DateFirstSeen:         now,
		InCisaKev:             true,
		KevRansomwareUse:      true,
		KevDateAdded:          sql.NullTime{Time: time.Date(2021, 12, 10, 0, 0, 0, 0, time.UTC).In(eastOfUTC), Valid: true},
		KevDueDate:            sql.NullTime{Time: time.Date(2021, 12, 24, 0, 0, 0, 0, time.UTC), Valid: true},
	}
	item := cveToItem(row)

	if !item.KEVRansomwareUse {
		t.Error("KEVRansomwareUse = false, want true")
	}
	if item.KEVDateAdded == nil || *item.KEVDateAdded != "2021-12-10" {
		t.Errorf("KEVDateAdded = %v, want 2021-12-10", item.KEVDateAdded)
	}
	if item.KEVDueDate == nil || *item.KEVDueDate != "2021-12-24" {
		t.Errorf("KEVDueDate = %v, want 2021-12-24", item.KEVDueDate)
	}
}

func TestCVEToItemNilCWEIDsBecomesEmptySlice(t *testing.T) {
	t.Parallel()

	now := time.Now().UTC()
	row := generated.CVE{
		CveID:                 "CVE-2024-99999",
		DateModifiedCanonical: now,
		DateFirstSeen:         now,
		CweIds:                nil, // database may return nil for empty array
	}
	item := cveToItem(row)
	if item.CWEIDs == nil {
		t.Error("CWEIDs should be an empty slice, not nil (avoids JSON null)")
	}
}

func TestCVEToItemOptionalFieldsSet(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 2, 25, 12, 0, 0, 0, time.UTC)
	cvssScore := 9.8
	epssScore := 0.97
	row := generated.CVE{
		CveID:                 "CVE-2024-54321",
		DateModifiedCanonical: now,
		DateFirstSeen:         now,
		Status:                sql.NullString{String: "Published", Valid: true},
		DatePublished:         sql.NullTime{Time: now, Valid: true},
		DescriptionPrimary:    sql.NullString{String: "A critical bug", Valid: true},
		Severity:              sql.NullString{String: "CRITICAL", Valid: true},
		CvssV3Score:           sql.NullFloat64{Float64: cvssScore, Valid: true},
		CvssV4Score:           sql.NullFloat64{Float64: 9.5, Valid: true},
		EpssScore:             sql.NullFloat64{Float64: epssScore, Valid: true},
		InCisaKev:             true,
		ExploitAvailable:      true,
		CvssScoreDiverges:     true,
		CweIds:                []string{"CWE-79"},
	}
	item := cveToItem(row)

	if item.Status == nil || *item.Status != "Published" {
		t.Errorf("Status = %v, want %q", item.Status, "Published")
	}
	if item.DatePublished == nil {
		t.Error("DatePublished should not be nil when valid")
	}
	if item.DescriptionPrimary == nil || *item.DescriptionPrimary != "A critical bug" {
		t.Errorf("DescriptionPrimary = %v, want %q", item.DescriptionPrimary, "A critical bug")
	}
	if item.Severity == nil || *item.Severity != "CRITICAL" {
		t.Errorf("Severity = %v, want %q", item.Severity, "CRITICAL")
	}
	if item.CVSSv3Score == nil || *item.CVSSv3Score != cvssScore {
		t.Errorf("CVSSv3Score = %v, want %v", item.CVSSv3Score, cvssScore)
	}
	if item.EPSSScore == nil || *item.EPSSScore != epssScore {
		t.Errorf("EPSSScore = %v, want %v", item.EPSSScore, epssScore)
	}
	if !item.InCISAKEV {
		t.Error("InCISAKEV should be true")
	}
	if !item.ExploitAvailable {
		t.Error("ExploitAvailable should be true")
	}
	if !item.CVSSScoreDiverges {
		t.Error("CVSSScoreDiverges should be true")
	}
}

func TestCVEToItemTimestampsRFC3339(t *testing.T) {
	t.Parallel()

	ts := time.Date(2026, 2, 25, 12, 0, 0, 0, time.UTC)
	row := generated.CVE{
		CveID:                 "CVE-2024-11111",
		DateModifiedCanonical: ts,
		DateFirstSeen:         ts,
	}
	item := cveToItem(row)

	// Should be RFC3339 formatted, not RFC3339Nano or custom.
	want := "2026-02-25T12:00:00Z"
	if item.DateModified != want {
		t.Errorf("DateModified = %q, want %q", item.DateModified, want)
	}
	if item.DateFirstSeen != want {
		t.Errorf("DateFirstSeen = %q, want %q", item.DateFirstSeen, want)
	}
}

// ── helpers ───────────────────────────────────────────────────────────────────

func floatPtr(f float64) *float64 { return &f }
func boolPtr(b bool) *bool        { return &b }

func checkFloatPtr(t *testing.T, name string, got, want *float64) {
	t.Helper()
	if want == nil {
		if got != nil {
			t.Errorf("%s: got %v, want nil", name, *got)
		}
		return
	}
	if got == nil {
		t.Errorf("%s: got nil, want %v", name, *want)
		return
	}
	if *got != *want {
		t.Errorf("%s: got %v, want %v", name, *got, *want)
	}
}

func checkBoolPtr(t *testing.T, name string, got, want *bool) {
	t.Helper()
	if want == nil {
		if got != nil {
			t.Errorf("%s: got %v, want nil", name, *got)
		}
		return
	}
	if got == nil {
		t.Errorf("%s: got nil, want %v", name, *want)
		return
	}
	if *got != *want {
		t.Errorf("%s: got %v, want %v", name, *got, *want)
	}
}

// ── HTTP-level CVE handler tests ──────────────────────────────────────────

// newCVETestServer builds a Server + httptest.Server backed by a real TestDB.
// Returns the test server and a JWT access token for an authenticated user.
func newCVETestServer(t *testing.T, db *testutil.TestDB) (*httptest.Server, string) {
	t.Helper()
	_, ts := newRegisterServer(t, db, "open")
	ctx := context.Background()
	_ = doRegister(t, ctx, ts, "cve-test@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "cve-test@example.com", "test-password-1234")
	token := cookieValue(loginResp, "access_token")
	loginResp.Body.Close() //nolint:errcheck,gosec // test
	return ts, token
}

// cveListResponse mirrors the JSON response from GET /api/v1/cves.
type cveListResponse struct {
	Items      []json.RawMessage `json:"items"`
	NextCursor string            `json:"next_cursor,omitempty"`
}

// cveDetailResponse mirrors the JSON response from GET /api/v1/cves/{cve_id}.
type cveDetailResponse struct {
	CVEID            string            `json:"cve_id"`
	Status           *string           `json:"status,omitempty"`
	Severity         *string           `json:"severity,omitempty"`
	AffectedPackages []json.RawMessage `json:"affected_packages"`
	AffectedCPEs     []json.RawMessage `json:"affected_cpes"`
	References       []json.RawMessage `json:"references"`
	CWEIDs           []string          `json:"cwe_ids"`
}

// cveSourcesResponse mirrors the JSON response from GET /api/v1/cves/{cve_id}/sources.
type cveSourcesResponse struct {
	Sources []json.RawMessage `json:"sources"`
}

// TestListCVEs_EmptyDB verifies that GET /cves returns 200 with an empty items
// array when no CVEs exist in the database.
func TestListCVEs_EmptyDB(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ts, token := newCVETestServer(t, db)
	ctx := context.Background()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/cves", nil)
	req.Header.Set("Cookie", "access_token="+token)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive: ts.URL is httptest.Server, not user input
	if err != nil {
		t.Fatalf("GET /cves: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /cves: got status %d, want %d", resp.StatusCode, http.StatusOK)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/json" {
		t.Errorf("Content-Type = %q, want %q", ct, "application/json")
	}

	var body cveListResponse
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	if body.Items == nil {
		t.Error("items should be an empty array, not null")
	}
	if len(body.Items) != 0 {
		t.Errorf("items length = %d, want 0", len(body.Items))
	}
	if body.NextCursor != "" {
		t.Errorf("next_cursor = %q, want empty", body.NextCursor)
	}
}

// TestListCVEs_WithSeededData verifies that GET /cves returns seeded CVEs
// with correct JSON shape and default ordering (date_modified desc).
func TestListCVEs_WithSeededData(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ts, token := newCVETestServer(t, db)
	ctx := context.Background()

	// Seed CVEs with distinct modification dates so ordering is deterministic.
	earlier := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	later := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	db.SeedTestCVE(t, "CVE-2026-0001", "HIGH", &testutil.SeedCVEOpts{
		DateModifiedCanonical: &earlier,
	})
	db.SeedTestCVE(t, "CVE-2026-0002", "CRITICAL", &testutil.SeedCVEOpts{
		DateModifiedCanonical: &later,
	})

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/cves", nil)
	req.Header.Set("Cookie", "access_token="+token)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive: ts.URL is httptest.Server, not user input
	if err != nil {
		t.Fatalf("GET /cves: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /cves: got status %d, want %d", resp.StatusCode, http.StatusOK)
	}

	var body cveListResponse
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	if len(body.Items) != 2 {
		t.Fatalf("items length = %d, want 2", len(body.Items))
	}

	// Verify ordering: most recently modified first.
	var first, second struct {
		CVEID string `json:"cve_id"`
	}
	if err := json.Unmarshal(body.Items[0], &first); err != nil {
		t.Fatalf("unmarshal first item: %v", err)
	}
	if err := json.Unmarshal(body.Items[1], &second); err != nil {
		t.Fatalf("unmarshal second item: %v", err)
	}
	if first.CVEID != "CVE-2026-0002" {
		t.Errorf("first item cve_id = %q, want %q (most recent)", first.CVEID, "CVE-2026-0002")
	}
	if second.CVEID != "CVE-2026-0001" {
		t.Errorf("second item cve_id = %q, want %q", second.CVEID, "CVE-2026-0001")
	}
}

// TestListCVEs_SeverityFilter verifies that the severity query parameter filters results.
func TestListCVEs_SeverityFilter(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ts, token := newCVETestServer(t, db)
	ctx := context.Background()

	db.SeedTestCVE(t, "CVE-2026-1001", "CRITICAL", nil)
	db.SeedTestCVE(t, "CVE-2026-1002", "LOW", nil)
	db.SeedTestCVE(t, "CVE-2026-1003", "CRITICAL", nil)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/cves?severity=CRITICAL", nil)
	req.Header.Set("Cookie", "access_token="+token)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive: ts.URL is httptest.Server, not user input
	if err != nil {
		t.Fatalf("GET /cves?severity=CRITICAL: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /cves?severity=CRITICAL: got status %d, want %d", resp.StatusCode, http.StatusOK)
	}

	var body cveListResponse
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	if len(body.Items) != 2 {
		t.Fatalf("items length = %d, want 2 (CRITICAL only)", len(body.Items))
	}

	// Verify all returned items are CRITICAL.
	for i, raw := range body.Items {
		var item struct {
			Severity *string `json:"severity"`
		}
		if err := json.Unmarshal(raw, &item); err != nil {
			t.Fatalf("unmarshal item[%d]: %v", i, err)
		}
		if item.Severity == nil || *item.Severity != "CRITICAL" {
			t.Errorf("item[%d] severity = %v, want CRITICAL", i, item.Severity)
		}
	}
}

// TestListCVEs_EcosystemFilterValidatesName checks a name outside the canonical vocabulary
// is rejected with the accepted names, and a canonical name is accepted.
func TestListCVEs_EcosystemFilterValidatesName(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ts, token := newCVETestServer(t, db)
	ctx := context.Background()

	get := func(t *testing.T, value string) *http.Response {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/cves?ecosystem="+value, nil)
		if err != nil {
			t.Fatalf("new request: %v", err)
		}
		req.Header.Set("Cookie", "access_token="+token)
		resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive: ts.URL is httptest.Server, not user input
		if err != nil {
			t.Fatalf("GET /cves?ecosystem=%s: %v", value, err)
		}
		return resp
	}

	t.Run("name in the wrong case is rejected", func(t *testing.T) {
		resp := get(t, "pypi")
		defer resp.Body.Close() //nolint:errcheck
		if resp.StatusCode != http.StatusUnprocessableEntity {
			t.Fatalf("got status %d, want 422", resp.StatusCode)
		}
		var problem struct {
			Detail string `json:"detail"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&problem); err != nil {
			t.Fatalf("decode problem: %v", err)
		}
		if !strings.Contains(problem.Detail, "PyPI") {
			t.Errorf("detail = %q, want it to name PyPI", problem.Detail)
		}
	})

	t.Run("canonical name is accepted", func(t *testing.T) {
		resp := get(t, "PyPI")
		defer resp.Body.Close() //nolint:errcheck
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("got status %d, want 200", resp.StatusCode)
		}
	})
}

// TestListCVEs_SeverityFilterMatchesStoredCase verifies the filter accepts either
// case and matches a stored severity in either case: the test seeds both upper- and
// lower-case severities itself.
func TestListCVEs_SeverityFilterMatchesStoredCase(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ts, token := newCVETestServer(t, db)
	ctx := context.Background()

	db.SeedTestCVE(t, "CVE-2026-1101", "CRITICAL", nil)
	db.SeedTestCVE(t, "CVE-2026-1102", "critical", nil)
	db.SeedTestCVE(t, "CVE-2026-1103", "LOW", nil)

	for _, value := range []string{"critical", "CRITICAL"} {
		t.Run(value, func(t *testing.T) {
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/cves?severity="+value, nil)
			if err != nil {
				t.Fatalf("new request: %v", err)
			}
			req.Header.Set("Cookie", "access_token="+token)
			resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive: ts.URL is httptest.Server, not user input
			if err != nil {
				t.Fatalf("GET /cves: %v", err)
			}
			defer resp.Body.Close() //nolint:errcheck

			var body cveListResponse
			if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
				t.Fatalf("decode body: %v", err)
			}
			if len(body.Items) != 2 {
				t.Fatalf("items length = %d, want 2", len(body.Items))
			}
		})
	}
}

// TestListCVEs_ResponseShape verifies the JSON structure of list response items
// includes all expected fields.
func TestListCVEs_ResponseShape(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ts, token := newCVETestServer(t, db)
	ctx := context.Background()

	cvss := 9.1
	epss := 0.85
	db.SeedTestCVE(t, "CVE-2026-2001", "HIGH", &testutil.SeedCVEOpts{
		CvssV3Score:      &cvss,
		EpssScore:        &epss,
		ExploitAvailable: true,
		InCisaKev:        true,
	})

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/cves", nil)
	req.Header.Set("Cookie", "access_token="+token)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive: ts.URL is httptest.Server, not user input
	if err != nil {
		t.Fatalf("GET /cves: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /cves: got status %d, want %d", resp.StatusCode, http.StatusOK)
	}

	var body cveListResponse
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	if len(body.Items) != 1 {
		t.Fatalf("items length = %d, want 1", len(body.Items))
	}

	// Decode into a generic map to verify field presence.
	var item map[string]interface{}
	if err := json.Unmarshal(body.Items[0], &item); err != nil {
		t.Fatalf("unmarshal item: %v", err)
	}

	requiredFields := []string{
		"cve_id", "date_modified", "date_first_seen",
		"cwe_ids", "cvss_score_diverges", "exploit_available", "in_cisa_kev",
	}
	for _, f := range requiredFields {
		if _, ok := item[f]; !ok {
			t.Errorf("response item missing required field %q", f)
		}
	}

	// Verify the seeded values appear correctly.
	if id, _ := item["cve_id"].(string); id != "CVE-2026-2001" {
		t.Errorf("cve_id = %q, want %q", id, "CVE-2026-2001")
	}
	if exploit, _ := item["exploit_available"].(bool); !exploit {
		t.Error("exploit_available should be true")
	}
	if kev, _ := item["in_cisa_kev"].(bool); !kev {
		t.Error("in_cisa_kev should be true")
	}

	// CWE IDs should be a JSON array (not null).
	cweRaw, ok := item["cwe_ids"]
	if !ok {
		t.Fatal("cwe_ids missing")
	}
	if cweRaw == nil {
		t.Error("cwe_ids should be [] not null")
	}
}

// TestGetCVE_Exists verifies that GET /cves/{cve_id} returns 200 with the
// correct CVE detail including child-table arrays.
func TestGetCVE_Exists(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ts, token := newCVETestServer(t, db)
	ctx := context.Background()

	db.SeedTestCVE(t, "CVE-2026-3001", "MEDIUM", nil)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/cves/CVE-2026-3001", nil)
	req.Header.Set("Cookie", "access_token="+token)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive: ts.URL is httptest.Server, not user input
	if err != nil {
		t.Fatalf("GET /cves/CVE-2026-3001: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /cves/CVE-2026-3001: got status %d, want %d", resp.StatusCode, http.StatusOK)
	}

	var detail cveDetailResponse
	if err := json.NewDecoder(resp.Body).Decode(&detail); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	if detail.CVEID != "CVE-2026-3001" {
		t.Errorf("cve_id = %q, want %q", detail.CVEID, "CVE-2026-3001")
	}
	if detail.Severity == nil || *detail.Severity != "MEDIUM" {
		t.Errorf("severity = %v, want MEDIUM", detail.Severity)
	}

	// Child-table arrays should be present (empty, not null).
	if detail.AffectedPackages == nil {
		t.Error("affected_packages should be [] not null")
	}
	if detail.AffectedCPEs == nil {
		t.Error("affected_cpes should be [] not null")
	}
	if detail.References == nil {
		t.Error("references should be [] not null")
	}
	if detail.CWEIDs == nil {
		t.Error("cwe_ids should be [] not null")
	}
}

// getCVEVersionData fetches a CVE and decodes its version range fields.
func getCVEVersionData(t *testing.T, ts *httptest.Server, token, cveID string) CVEDetail {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, ts.URL+"/api/v1/cves/"+cveID, nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Cookie", "access_token="+token)
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive: ts.URL is httptest.Server, not user input
	if err != nil {
		t.Fatalf("GET /cves/%s: %v", cveID, err)
	}
	defer resp.Body.Close() //nolint:errcheck
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /cves/%s: got status %d, want %d", cveID, resp.StatusCode, http.StatusOK)
	}
	var detail CVEDetail
	if err := json.NewDecoder(resp.Body).Decode(&detail); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	return detail
}

func strRef(s string) *string { return &s }

// A CVE NVD has analysed returns its ranges, one per release branch, from real golden records.
func TestGetCVE_ReturnsCPEMatchRanges(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ts, token := newCVETestServer(t, db)
	ctx := context.Background()
	const nodeJS = "cpe:2.3:a:nodejs:node.js:*:*:*:*:-:*:*:*"

	const cveID = "CVE-2026-111497"
	if err := merge.Ingest(ctx, db.Store, testutil.GoldenPatch(t, "nvd", cveID), "nvd"); err != nil {
		t.Fatalf("Ingest: %v", err)
	}

	detail := getCVEVersionData(t, ts, token, cveID)

	want := CPEMatchResponse{
		CPE:                   nodeJS,
		CPENormalized:         nodeJS,
		VersionStartIncluding: strRef("23.0.0"),
		VersionEndExcluding:   strRef("24.22.1"),
	}
	if !slices.ContainsFunc(detail.AffectedCPEMatches, func(m CPEMatchResponse) bool { return reflect.DeepEqual(m, want) }) {
		t.Errorf("affected_cpe_matches missing %+v; got %d entries", want, len(detail.AffectedCPEMatches))
	}
	var nodeRanges int
	for _, m := range detail.AffectedCPEMatches {
		if m.CPENormalized == nodeJS {
			nodeRanges++
		}
	}
	if nodeRanges != 3 {
		t.Errorf("got %d Node.js ranges, want 3 (one per branch)", nodeRanges)
	}
	if detail.CNAAffected == nil {
		t.Error("cna_affected should be [] not null")
	}
}

// affected_cpe_matches answers what is affected, so it skips a "running on"
// platform. affected_cpes still names it, which is what CPE watchlist items match.
func TestGetCVE_CPEMatchesSkipNotVulnerablePlatform(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ts, token := newCVETestServer(t, db)
	ctx := context.Background()
	const hardware = "cpe:2.3:h:hp:integrated_lights-out_4:-:*:*:*:*:*:*:*"

	const cveID = "CVE-2017-12542"
	if err := merge.Ingest(ctx, db.Store, testutil.GoldenPatch(t, "nvd", cveID), "nvd"); err != nil {
		t.Fatalf("Ingest: %v", err)
	}

	detail := getCVEVersionData(t, ts, token, cveID)

	if len(detail.AffectedCPEMatches) != 1 {
		t.Fatalf("affected_cpe_matches = %+v, want the firmware only", detail.AffectedCPEMatches)
	}
	if got := detail.AffectedCPEMatches[0]; got.CPENormalized == hardware || got.VersionEndExcluding == nil || *got.VersionEndExcluding != "2.53" {
		t.Errorf("affected_cpe_matches[0] = %+v, want the firmware below 2.53", got)
	}
	if !slices.ContainsFunc(detail.AffectedCPEs, func(c AffectedCPEResponse) bool { return c.CPENormalized == hardware }) {
		t.Errorf("affected_cpes = %+v, want the hardware CPE kept", detail.AffectedCPEs)
	}
}

// A CVE NVD has not analysed has no configurations, so the CNA's data is the answer.
func TestGetCVE_ReturnsCNAAffectedBeforeNVDAnalysis(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ts, token := newCVETestServer(t, db)
	ctx := context.Background()

	// The NVD record alone: NVD relays the CNA's data before it analyses a CVE.
	const cveID = "CVE-2026-107832"
	if err := merge.Ingest(ctx, db.Store, testutil.GoldenPatch(t, "nvd", cveID), "nvd"); err != nil {
		t.Fatalf("Ingest: %v", err)
	}

	detail := getCVEVersionData(t, ts, token, cveID)

	if detail.AffectedCPEMatches == nil || len(detail.AffectedCPEMatches) != 0 {
		t.Errorf("affected_cpe_matches = %+v, want []", detail.AffectedCPEMatches)
	}
	want := []CNAAffectedResponse{{
		Vendor:        strRef("fastify"),
		Product:       strRef("fastify"),
		DefaultStatus: strRef("unaffected"),
		Versions: []CNAVersionResponse{
			{Version: "5.12.2", LessThan: "5.12.6", Status: "affected", VersionType: "semver"},
			{Version: "5.12.6", Status: "unaffected", VersionType: "semver"},
		},
	}}
	if !reflect.DeepEqual(detail.CNAAffected, want) {
		t.Errorf("cna_affected = %+v, want %+v", detail.CNAAffected, want)
	}
}

// MSRC names the products it reports and sends no CPE for them. The record of this
// CVE is Chrome's and does not name Microsoft Edge.
func TestGetCVE_ShowsMSRCProductNames(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ts, token := newCVETestServer(t, db)
	ctx := context.Background()

	const cveID = "CVE-2025-14174"
	for _, source := range []string{"mitre", "msrc"} {
		if err := merge.Ingest(ctx, db.Store, testutil.GoldenPatch(t, source, cveID), source); err != nil {
			t.Fatalf("Ingest %s: %v", source, err)
		}
	}

	detail := getCVEVersionData(t, ts, token, cveID)

	if len(detail.AffectedCPEs) != 0 {
		t.Errorf("affected_cpes = %+v, want []", detail.AffectedCPEs)
	}
	want := CNAAffectedResponse{
		Vendor:   strRef("Microsoft"),
		Product:  strRef("Microsoft Edge (Chromium-based)"),
		Versions: []CNAVersionResponse{{LessThan: "143.0.3650.80", Status: "affected"}},
	}
	if !slices.ContainsFunc(detail.CNAAffected, func(got CNAAffectedResponse) bool { return reflect.DeepEqual(got, want) }) {
		t.Errorf("cna_affected = %+v, want one of them %+v", detail.CNAAffected, want)
	}
}

// Every stored field reaches the response under the right name. The response type
// decodes versions from the feed type's JSON, so a tag mismatch would drop a value
// silently.
func TestGetCVE_ReturnsEveryRangeAndVersionField(t *testing.T) {
	db := testutil.NewTestDB(t)
	ts, token := newCVETestServer(t, db)
	ctx := context.Background()

	const cveID = "CVE-2024-99960"
	if err := merge.Ingest(ctx, db.Store, feed.CanonicalPatch{
		CVEID:  cveID,
		Status: "published",
		CPEMatches: []feed.CPEMatch{{
			CPE:                   "cpe:2.3:a:Acme:Widget:*",
			CPENormalized:         "cpe:2.3:a:acme:widget:*",
			VersionStartIncluding: "1",
			VersionStartExcluding: "2",
			VersionEndIncluding:   "3",
			VersionEndExcluding:   "4",
			Vulnerable:            true,
		}},
		CNAAffected: []feed.CNAAffected{{
			Vendor:        "Acme",
			Product:       "Widget",
			PackageName:   "widget",
			CollectionURL: "https://example.com/packages",
			DefaultStatus: "unknown",
			Versions: []feed.CNAVersion{{
				Version:         "1.0",
				LessThan:        "1.5",
				LessThanOrEqual: "1.4",
				Status:          "affected",
				VersionType:     "semver",
				Changes:         []feed.CNAVersionChange{{At: "1.2", Status: "unaffected"}},
			}},
		}},
	}, "mitre"); err != nil {
		t.Fatalf("Ingest: %v", err)
	}

	detail := getCVEVersionData(t, ts, token, cveID)

	wantMatches := []CPEMatchResponse{{
		CPE:                   "cpe:2.3:a:Acme:Widget:*",
		CPENormalized:         "cpe:2.3:a:acme:widget:*",
		VersionStartIncluding: strRef("1"),
		VersionStartExcluding: strRef("2"),
		VersionEndIncluding:   strRef("3"),
		VersionEndExcluding:   strRef("4"),
	}}
	if !reflect.DeepEqual(detail.AffectedCPEMatches, wantMatches) {
		t.Errorf("affected_cpe_matches = %+v, want %+v", detail.AffectedCPEMatches, wantMatches)
	}
	wantCNA := []CNAAffectedResponse{{
		Vendor:        strRef("Acme"),
		Product:       strRef("Widget"),
		PackageName:   strRef("widget"),
		CollectionURL: strRef("https://example.com/packages"),
		DefaultStatus: strRef("unknown"),
		Versions: []CNAVersionResponse{{
			Version:         "1.0",
			LessThan:        "1.5",
			LessThanOrEqual: "1.4",
			Status:          "affected",
			VersionType:     "semver",
			Changes:         []CNAVersionChangeResponse{{At: "1.2", Status: "unaffected"}},
		}},
	}}
	if !reflect.DeepEqual(detail.CNAAffected, wantCNA) {
		t.Errorf("cna_affected = %+v, want %+v", detail.CNAAffected, wantCNA)
	}
}

// TestGetCVE_AffectedPackagesCarryLastAffected checks a package range's
// inclusive upper bound reaches the detail response as last_affected, and that
// the member is absent from a range that has none, as fixed and introduced are.
func TestGetCVE_AffectedPackagesCarryLastAffected(t *testing.T) {
	db := testutil.NewTestDB(t)
	ts, token := newCVETestServer(t, db)
	ctx := context.Background()

	const cveID = "CVE-2024-99961"
	if err := merge.Ingest(ctx, db.Store, feed.CanonicalPatch{
		CVEID:  cveID,
		Status: "published",
		AffectedPackages: []feed.AffectedPackage{
			{Ecosystem: "npm", PackageName: "widget-a", RangeType: "SEMVER", Introduced: "1.0.0", Fixed: "1.4.0"},
			{Ecosystem: "npm", PackageName: "widget-b", RangeType: "SEMVER", Introduced: "2.0.0", LastAffected: "2.3.1"},
		},
	}, "osv"); err != nil {
		t.Fatalf("Ingest: %v", err)
	}

	status, raw := getCVEJSON(t, ts, token, "/api/v1/cves/"+cveID)
	if status != http.StatusOK {
		t.Fatalf("GET /cves/%s: status %d, body %s", cveID, status, raw)
	}
	var detail struct {
		AffectedPackages []map[string]any `json:"affected_packages"`
	}
	if err := json.Unmarshal(raw, &detail); err != nil {
		t.Fatalf("decode detail body: %v", err)
	}
	want := []map[string]any{
		{"ecosystem": "npm", "package_name": "widget-a", "range_type": "SEMVER", "introduced": "1.0.0", "fixed": "1.4.0"},
		{"ecosystem": "npm", "package_name": "widget-b", "range_type": "SEMVER", "introduced": "2.0.0", "last_affected": "2.3.1"},
	}
	if !reflect.DeepEqual(detail.AffectedPackages, want) {
		t.Errorf("affected_packages = %v, want %v", detail.AffectedPackages, want)
	}
}

// TestGetCVE_NotFound verifies that GET /cves/{cve_id} returns 404 for a
// nonexistent CVE ID.
func TestGetCVE_NotFound(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ts, token := newCVETestServer(t, db)
	ctx := context.Background()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/cves/CVE-9999-99999", nil)
	req.Header.Set("Cookie", "access_token="+token)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive: ts.URL is httptest.Server, not user input
	if err != nil {
		t.Fatalf("GET /cves/CVE-9999-99999: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck

	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("GET /cves/CVE-9999-99999: got status %d, want %d", resp.StatusCode, http.StatusNotFound)
	}
}

// TestGetCVESources_Exists verifies that GET /cves/{cve_id}/sources returns 200
// for an existing CVE (with an empty sources array when no sources are seeded).
func TestGetCVESources_Exists(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ts, token := newCVETestServer(t, db)
	ctx := context.Background()

	db.SeedTestCVE(t, "CVE-2026-4001", "LOW", nil)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/cves/CVE-2026-4001/sources", nil)
	req.Header.Set("Cookie", "access_token="+token)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive: ts.URL is httptest.Server, not user input
	if err != nil {
		t.Fatalf("GET /cves/CVE-2026-4001/sources: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /cves/CVE-2026-4001/sources: got status %d, want %d", resp.StatusCode, http.StatusOK)
	}

	var body cveSourcesResponse
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	if body.Sources == nil {
		t.Error("sources should be [] not null")
	}
}

// TestGetCVESources_NotFound verifies that GET /cves/{cve_id}/sources returns
// 404 for a nonexistent CVE ID.
func TestGetCVESources_NotFound(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ts, token := newCVETestServer(t, db)
	ctx := context.Background()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/cves/CVE-9999-88888/sources", nil)
	req.Header.Set("Cookie", "access_token="+token)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive: ts.URL is httptest.Server, not user input
	if err != nil {
		t.Fatalf("GET /cves/CVE-9999-88888/sources: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck

	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("GET /cves/CVE-9999-88888/sources: got status %d, want %d", resp.StatusCode, http.StatusNotFound)
	}
}

// TestListCVEs_Pagination verifies that the keyset cursor pagination works
// end-to-end via HTTP: a small limit produces a next_cursor, and fetching
// with that cursor returns the remaining rows.
func TestListCVEs_Pagination(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ts, token := newCVETestServer(t, db)
	ctx := context.Background()

	// Seed 3 CVEs with distinct timestamps.
	for i, id := range []string{"CVE-2026-5001", "CVE-2026-5002", "CVE-2026-5003"} {
		seedTime := time.Date(2026, 1, 1+i, 0, 0, 0, 0, time.UTC)
		db.SeedTestCVE(t, id, "MEDIUM", &testutil.SeedCVEOpts{
			DateModifiedCanonical: &seedTime,
		})
	}

	// Page 1: limit=2, should get 2 items + next_cursor.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/cves?limit=2", nil)
	req.Header.Set("Cookie", "access_token="+token)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive: ts.URL is httptest.Server, not user input
	if err != nil {
		t.Fatalf("GET /cves?limit=2: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("page 1: got status %d, want %d", resp.StatusCode, http.StatusOK)
	}

	var page1 cveListResponse
	if err := json.NewDecoder(resp.Body).Decode(&page1); err != nil {
		t.Fatalf("decode page 1: %v", err)
	}
	if len(page1.Items) != 2 {
		t.Fatalf("page 1 items = %d, want 2", len(page1.Items))
	}
	if page1.NextCursor == "" {
		t.Fatal("page 1 next_cursor should not be empty when more rows exist")
	}

	// Page 2: use cursor, should get 1 item + no next_cursor.
	req2, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/cves?limit=2&cursor="+page1.NextCursor, nil)
	req2.Header.Set("Cookie", "access_token="+token)
	if err != nil {
		t.Fatalf("new request page 2: %v", err)
	}
	resp2, err := ts.Client().Do(req2) //nolint:gosec // G704 false positive: ts.URL is httptest.Server, not user input
	if err != nil {
		t.Fatalf("GET /cves page 2: %v", err)
	}
	defer resp2.Body.Close() //nolint:errcheck

	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("page 2: got status %d, want %d", resp2.StatusCode, http.StatusOK)
	}

	var page2 cveListResponse
	if err := json.NewDecoder(resp2.Body).Decode(&page2); err != nil {
		t.Fatalf("decode page 2: %v", err)
	}
	if len(page2.Items) != 1 {
		t.Errorf("page 2 items = %d, want 1", len(page2.Items))
	}
	if page2.NextCursor != "" {
		t.Errorf("page 2 next_cursor = %q, want empty (last page)", page2.NextCursor)
	}
}

// TestListCVEs_InvalidCursor verifies that a malformed cursor returns 400.
func TestListCVEs_InvalidCursor(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ts, token := newCVETestServer(t, db)
	ctx := context.Background()

	list := func(t *testing.T, cursor string) *http.Response {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/cves?cursor="+url.QueryEscape(cursor), nil)
		if err != nil {
			t.Fatalf("new request: %v", err)
		}
		req.Header.Set("Cookie", "access_token="+token)
		resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive: ts.URL is httptest.Server, not user input
		if err != nil {
			t.Fatalf("GET /cves with cursor %q: %v", cursor, err)
		}
		return resp
	}
	encode := func(raw string) string {
		return base64.RawURLEncoding.EncodeToString([]byte(raw))
	}

	t.Run("valid cursor", func(t *testing.T) {
		resp := list(t, encode(`{"d":"2026-01-01T00:00:00Z","id":"CVE-2024-99999"}`))
		defer resp.Body.Close() //nolint:errcheck
		if resp.StatusCode != http.StatusOK {
			t.Errorf("status = %d, want 200", resp.StatusCode)
		}
	})

	invalid := map[string]string{
		"malformed": "not-valid-base64!!!",
		"edited":    encode(`{"d":"2026-01-01T00:00:00Z","id":"CVE-2024-99999","x":1}`),
		"bad date":  encode(`{"d":"yesterday","id":"CVE-2024-99999"}`),
	}
	for name, cursor := range invalid {
		t.Run(name, func(t *testing.T) {
			resp := list(t, cursor)
			defer resp.Body.Close() //nolint:errcheck
			assertInvalidCursorProblem(t, resp)
		})
	}
}

// TestListCVEs_Unauthenticated verifies that CVE list returns 401 without auth.
func TestListCVEs_Unauthenticated(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ts, _ := newCVETestServer(t, db)
	ctx := context.Background()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/cves", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive: ts.URL is httptest.Server, not user input
	if err != nil {
		t.Fatalf("GET /cves (no auth): %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck

	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("unauthenticated: got status %d, want %d", resp.StatusCode, http.StatusUnauthorized)
	}
}

// TestGetCVE_Unauthenticated verifies that CVE detail returns 401 without auth.
func TestGetCVE_Unauthenticated(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ts, _ := newCVETestServer(t, db)
	ctx := context.Background()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/cves/CVE-2026-0001", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive: ts.URL is httptest.Server, not user input
	if err != nil {
		t.Fatalf("GET /cves/CVE-2026-0001 (no auth): %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck

	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("unauthenticated: got status %d, want %d", resp.StatusCode, http.StatusUnauthorized)
	}
}

// getCVEJSON sends an authenticated GET to path and returns the status and the
// raw response body.
func getCVEJSON(t *testing.T, ts *httptest.Server, token, path string) (int, []byte) {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, ts.URL+path, nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Cookie", "access_token="+token)
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive: ts.URL is httptest.Server, not user input
	if err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	defer resp.Body.Close() //nolint:errcheck
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body of GET %s: %v", path, err)
	}
	return resp.StatusCode, body
}

// listCVEItems fetches one page of GET /cves with query and decodes each item
// into a map, keyed by CVE ID, so a test can check which members are present.
func listCVEItems(t *testing.T, ts *httptest.Server, token, query string) map[string]map[string]any {
	t.Helper()
	status, raw := getCVEJSON(t, ts, token, "/api/v1/cves?limit=100&"+query)
	if status != http.StatusOK {
		t.Fatalf("GET /cves?%s: status %d, body %s", query, status, raw)
	}
	var body struct {
		Items      []map[string]any `json:"items"`
		NextCursor string           `json:"next_cursor"`
	}
	if err := json.Unmarshal(raw, &body); err != nil {
		t.Fatalf("decode list body: %v", err)
	}
	if body.NextCursor != "" {
		t.Fatalf("GET /cves?%s returned more than one page", query)
	}
	items := make(map[string]map[string]any, len(body.Items))
	for _, item := range body.Items {
		id, _ := item["cve_id"].(string)
		items[id] = item
	}
	return items
}

// TestCVEs_KEVFieldsOnSeededCorpus checks the KEV fields of the CVE endpoints
// against the KEV records of the seeded corpus: CVE-2021-44228 is in KEV with
// known ransomware use, added 2021-12-10 and due 2021-12-24; CVE-2022-46169 is in
// KEV without it; CVE-2026-111497 is not in KEV.
func TestCVEs_KEVFieldsOnSeededCorpus(t *testing.T) {
	t.Parallel()
	db := testutil.NewCorpusDB(t)
	ts, token := newCVETestServer(t, db)

	t.Run("list items carry the KEV fields", func(t *testing.T) {
		items := listCVEItems(t, ts, token, "")
		tests := []struct {
			cveID          string
			ransomware     bool
			added, dueDate any // nil means the member is absent
		}{
			{"CVE-2021-44228", true, "2021-12-10", "2021-12-24"},
			{"CVE-2022-46169", false, "2023-02-16", "2023-03-09"},
			{"CVE-2026-111497", false, nil, nil},
		}
		for _, tt := range tests {
			item, ok := items[tt.cveID]
			if !ok {
				t.Errorf("%s missing from the list", tt.cveID)
				continue
			}
			if got, present := item["kev_ransomware_use"]; !present || got != tt.ransomware {
				t.Errorf("%s kev_ransomware_use = %v (present %v), want %v", tt.cveID, got, present, tt.ransomware)
			}
			for _, m := range []struct {
				name string
				want any
			}{{"kev_date_added", tt.added}, {"kev_due_date", tt.dueDate}} {
				// A JSON null decodes to a present nil, so absence is checked
				// with the two-value lookup.
				got, present := item[m.name]
				if m.want == nil {
					if present {
						t.Errorf("%s %s = %v, want the member absent", tt.cveID, m.name, got)
					}
				} else if got != m.want {
					t.Errorf("%s %s = %v (present %v), want %v", tt.cveID, m.name, got, present, m.want)
				}
			}
		}
	})

	t.Run("detail omits KEV dates for a CVE not in KEV", func(t *testing.T) {
		const cveID = "CVE-2026-111497"
		status, raw := getCVEJSON(t, ts, token, "/api/v1/cves/"+cveID)
		if status != http.StatusOK {
			t.Fatalf("GET /cves/%s: status %d, body %s", cveID, status, raw)
		}
		var detail map[string]any
		if err := json.Unmarshal(raw, &detail); err != nil {
			t.Fatalf("decode detail body: %v", err)
		}
		if got, present := detail["kev_ransomware_use"]; !present || got != false {
			t.Errorf("kev_ransomware_use = %v (present %v), want false", got, present)
		}
		for _, name := range []string{"kev_date_added", "kev_due_date"} {
			if got, present := detail[name]; present {
				t.Errorf("%s = %v, want the member absent", name, got)
			}
		}
	})

	t.Run("detail carries the KEV fields", func(t *testing.T) {
		detail := getCVEVersionData(t, ts, token, "CVE-2021-44228")
		if !detail.KEVRansomwareUse {
			t.Error("kev_ransomware_use = false, want true")
		}
		if detail.KEVDateAdded == nil || *detail.KEVDateAdded != "2021-12-10" {
			t.Errorf("kev_date_added = %v, want 2021-12-10", detail.KEVDateAdded)
		}
		if detail.KEVDueDate == nil || *detail.KEVDueDate != "2021-12-24" {
			t.Errorf("kev_due_date = %v, want 2021-12-24", detail.KEVDueDate)
		}
	})

	ransomwareCVEs := []string{"CVE-2017-5638", "CVE-2018-7600", "CVE-2021-44228", "CVE-2024-23897", "CVE-2024-27198"}
	sortedIDs := func(items map[string]map[string]any) []string {
		ids := make([]string, 0, len(items))
		for id := range items {
			ids = append(ids, id)
		}
		slices.Sort(ids)
		return ids
	}

	t.Run("kev_ransomware_use=true returns the ransomware CVEs", func(t *testing.T) {
		if got := sortedIDs(listCVEItems(t, ts, token, "kev_ransomware_use=true")); !slices.Equal(got, ransomwareCVEs) {
			t.Errorf("got %v, want %v", got, ransomwareCVEs)
		}
	})

	t.Run("kev_ransomware_use=true applies on every cursor page", func(t *testing.T) {
		var got []string
		cursor := ""
		for page := 0; ; page++ {
			if page > len(ransomwareCVEs) {
				t.Fatalf("more pages than ransomware CVEs; collected %v", got)
			}
			path := "/api/v1/cves?limit=2&kev_ransomware_use=true"
			if cursor != "" {
				path += "&cursor=" + url.QueryEscape(cursor)
			}
			status, raw := getCVEJSON(t, ts, token, path)
			if status != http.StatusOK {
				t.Fatalf("GET %s: status %d, body %s", path, status, raw)
			}
			var body struct {
				Items      []map[string]any `json:"items"`
				NextCursor string           `json:"next_cursor"`
			}
			if err := json.Unmarshal(raw, &body); err != nil {
				t.Fatalf("decode list body: %v", err)
			}
			for _, item := range body.Items {
				id, _ := item["cve_id"].(string)
				got = append(got, id)
			}
			if body.NextCursor == "" {
				break
			}
			cursor = body.NextCursor
		}
		slices.Sort(got)
		if !slices.Equal(got, ransomwareCVEs) {
			t.Errorf("paged ids = %v, want each of %v exactly once", got, ransomwareCVEs)
		}
	})

	t.Run("kev_ransomware_use=false returns every other CVE", func(t *testing.T) {
		all := listCVEItems(t, ts, token, "")
		got := listCVEItems(t, ts, token, "kev_ransomware_use=false")
		for _, id := range ransomwareCVEs {
			if _, ok := got[id]; ok {
				t.Errorf("%s returned with kev_ransomware_use=false", id)
			}
		}
		if len(got) != len(all)-len(ransomwareCVEs) {
			t.Errorf("got %d CVEs, want %d (all %d minus the ransomware ones)", len(got), len(all)-len(ransomwareCVEs), len(all))
		}
	})

	t.Run("kev_added_since includes the bound's date", func(t *testing.T) {
		// CVE-2025-14174 was added on 2025-12-12; the two CVEs added later are from 2026.
		tests := []struct {
			since string
			want  []string
		}{
			{"2025-12-12", []string{"CVE-2025-14174", "CVE-2026-21510", "CVE-2026-3909"}},
			{"2025-12-13", []string{"CVE-2026-21510", "CVE-2026-3909"}},
		}
		for _, tt := range tests {
			if got := sortedIDs(listCVEItems(t, ts, token, "kev_added_since="+tt.since)); !slices.Equal(got, tt.want) {
				t.Errorf("kev_added_since=%s: got %v, want %v", tt.since, got, tt.want)
			}
		}
	})

	t.Run("invalid values are refused with 422", func(t *testing.T) {
		tests := []struct{ query, location string }{
			{"kev_ransomware_use=yes", "query.kev_ransomware_use"},
			{"kev_added_since=2025-13-01", "query.kev_added_since"},
			{"kev_added_since=" + url.QueryEscape("2025-12-12T00:00:00Z"), "query.kev_added_since"},
		}
		for _, tt := range tests {
			status, raw := getCVEJSON(t, ts, token, "/api/v1/cves?"+tt.query)
			if status != http.StatusUnprocessableEntity {
				t.Errorf("GET /cves?%s: status %d, want 422", tt.query, status)
				continue
			}
			var problem struct {
				Errors []struct {
					Location string `json:"location"`
				} `json:"errors"`
			}
			if err := json.Unmarshal(raw, &problem); err != nil {
				t.Fatalf("decode problem: %v", err)
			}
			if len(problem.Errors) != 1 || problem.Errors[0].Location != tt.location {
				t.Errorf("GET /cves?%s: errors %s, want one at %s", tt.query, raw, tt.location)
			}
		}
	})
}

// TestListCVEs_DateFilters checks what each form of date_from and date_to
// selects: a YYYY-MM-DD date covers its whole UTC day in either parameter, and an
// RFC 3339 timestamp is that instant, included. Values that parse as neither are
// refused with 422 at the parameter.
func TestListCVEs_DateFilters(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ts, token := newCVETestServer(t, db)

	seeded := map[string]time.Time{
		"CVE-2026-6001": time.Date(2026, 11, 30, 23, 59, 59, 0, time.UTC),
		"CVE-2026-6002": time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC),
		"CVE-2026-6003": time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC),
		"CVE-2026-6004": time.Date(2026, 12, 1, 23, 59, 59, 999999000, time.UTC),
		"CVE-2026-6005": time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC),
	}
	for id, modified := range seeded {
		db.SeedTestCVE(t, id, "HIGH", &testutil.SeedCVEOpts{DateModifiedCanonical: &modified})
	}

	tests := []struct {
		query string
		want  []string
	}{
		{"date_to=2026-12-01", []string{"CVE-2026-6001", "CVE-2026-6002", "CVE-2026-6003", "CVE-2026-6004"}},
		{"date_to=" + url.QueryEscape("2026-12-01T12:00:00Z"), []string{"CVE-2026-6001", "CVE-2026-6002", "CVE-2026-6003"}},
		{"date_to=" + url.QueryEscape("2026-12-01T07:00:00-05:00"), []string{"CVE-2026-6001", "CVE-2026-6002", "CVE-2026-6003"}},
		{"date_to=" + url.QueryEscape("2026-12-01T11:59:59.5Z"), []string{"CVE-2026-6001", "CVE-2026-6002"}},
		{"date_from=2026-12-01", []string{"CVE-2026-6002", "CVE-2026-6003", "CVE-2026-6004", "CVE-2026-6005"}},
		{"date_from=" + url.QueryEscape("2026-12-01T12:00:00Z"), []string{"CVE-2026-6003", "CVE-2026-6004", "CVE-2026-6005"}},
		{"date_from=2026-12-01&date_to=2026-12-01", []string{"CVE-2026-6002", "CVE-2026-6003", "CVE-2026-6004"}},
	}
	for _, tt := range tests {
		items := listCVEItems(t, ts, token, tt.query)
		got := make([]string, 0, len(items))
		for id := range items {
			got = append(got, id)
		}
		slices.Sort(got)
		if !slices.Equal(got, tt.want) {
			t.Errorf("GET /cves?%s: got %v, want %v", tt.query, got, tt.want)
		}
	}

	for _, value := range []string{"2026-12-1", "20261201", "2026-12-01T12:00Z", "2026-12-01 12:00:00Z", "2026-12-01T12:00:00"} {
		for _, param := range []string{"date_from", "date_to"} {
			query := param + "=" + url.QueryEscape(value)
			status, raw := getCVEJSON(t, ts, token, "/api/v1/cves?"+query)
			var problem struct {
				Errors []struct {
					Location string `json:"location"`
				} `json:"errors"`
			}
			_ = json.Unmarshal(raw, &problem)
			if status != http.StatusUnprocessableEntity || len(problem.Errors) != 1 || problem.Errors[0].Location != "query."+param {
				t.Errorf("GET /cves?%s: status %d, want 422 with one error at query.%s: %s", query, status, param, raw)
			}
		}
	}
}

// TestListCVEs_PackageNameRequiresEcosystem checks that package_name without
// ecosystem is refused with 422 at query.package_name, rather than answered
// without a package filter, and that ecosystem alone or both together are accepted.
func TestListCVEs_PackageNameRequiresEcosystem(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ts, token := newCVETestServer(t, db)

	status, raw := getCVEJSON(t, ts, token, "/api/v1/cves?package_name=lodash")
	if status != http.StatusUnprocessableEntity {
		t.Fatalf("package_name alone: status %d, want 422: %s", status, raw)
	}
	var problem struct {
		Errors []struct {
			Message  string `json:"message"`
			Location string `json:"location"`
		} `json:"errors"`
	}
	if err := json.Unmarshal(raw, &problem); err != nil {
		t.Fatalf("decode problem: %v", err)
	}
	if len(problem.Errors) != 1 || problem.Errors[0].Location != "query.package_name" ||
		!strings.Contains(problem.Errors[0].Message, "ecosystem is required") {
		t.Errorf("errors = %s, want one at query.package_name saying ecosystem is required", raw)
	}

	for _, query := range []string{"ecosystem=npm", "ecosystem=npm&package_name=lodash"} {
		if status, raw := getCVEJSON(t, ts, token, "/api/v1/cves?"+query); status != http.StatusOK {
			t.Errorf("GET /cves?%s: status %d, want 200: %s", query, status, raw)
		}
	}
}

// TestListCVEs_EcosystemRefused checks that GET /cves refuses an ecosystem it has no data
// for, and says whether the name is unknown or its data is not imported.
func TestListCVEs_EcosystemRefused(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ts, token := newCVETestServer(t, db)
	for ecosystem, want := range map[string]string{
		"Wolfi": "CVErt Ops does not import Wolfi data",
		"NPM":   "unknown ecosystem; valid names: ",
	} {
		status, raw := getCVEJSON(t, ts, token, "/api/v1/cves?ecosystem="+ecosystem)
		if status != http.StatusUnprocessableEntity || !strings.Contains(string(raw), want) {
			t.Errorf("ecosystem %s: status %d, want 422 with %q: %s", ecosystem, status, want, raw)
		}
	}
}

// TestListCVEs_ScoreFilters checks the CVSS and EPSS filters of GET /cves through
// real requests: an explicit 0 bound is a filter, unlike an absent one; the CVSS
// filters compare the v4 score where a CVE has one; a CVE without the score never
// matches a filter on it; and NaN and infinities are refused with 422.
func TestListCVEs_ScoreFilters(t *testing.T) {
	t.Parallel()
	f := newSecurityFixture(t)
	ctx := t.Context()

	const (
		zeroScores = "CVE-2026-7001" // CVSS v3 0.0, EPSS 0
		v4Below    = "CVE-2026-7002" // CVSS v3 9.8 and v4 4.0, EPSS 0.9
		v3Only     = "CVE-2026-7003" // CVSS v3 5.0, EPSS 0.5
		noScores   = "CVE-2026-7004" // no CVSS score, no EPSS score
	)
	for _, c := range []struct {
		id     string
		v3, v4 *float64
	}{
		{zeroScores, floatPtr(0), nil},
		{v4Below, floatPtr(9.8), floatPtr(4.0)},
		{v3Only, floatPtr(5.0), nil},
		{noScores, nil, nil},
	} {
		if err := merge.Ingest(ctx, f.db.Store, feed.CanonicalPatch{
			CVEID: c.id, Status: "published", CVSSv3Score: c.v3, CVSSv4Score: c.v4,
		}, "mitre"); err != nil {
			t.Fatalf("Ingest %s: %v", c.id, err)
		}
	}
	applyEPSSScores(t, f, map[string]string{zeroScores: "0.00000", v4Below: "0.9", v3Only: "0.5"})

	all := []string{zeroScores, v4Below, v3Only, noScores}
	tests := []struct {
		query string
		want  []string
	}{
		{"", all},
		{"cvss_min=0", []string{zeroScores, v4Below, v3Only}},
		{"cvss_max=0", []string{zeroScores}},
		{"cvss_min=5", []string{v3Only}},
		{"cvss_max=4.5", []string{zeroScores, v4Below}},
		{"epss_min=0", []string{zeroScores, v4Below, v3Only}},
		{"epss_max=0", []string{zeroScores}},
		{"epss_min=0.6", []string{v4Below}},
		{"epss_max=0.6", []string{zeroScores, v3Only}},
	}
	for _, tt := range tests {
		t.Run("query "+tt.query, func(t *testing.T) {
			items := listCVEItems(t, f.server, f.session, tt.query)
			got := make([]string, 0, len(items))
			for id := range items {
				got = append(got, id)
			}
			slices.Sort(got)
			want := slices.Sorted(slices.Values(tt.want))
			if !slices.Equal(got, want) {
				t.Errorf("GET /cves?%s: got %v, want %v", tt.query, got, want)
			}
		})
	}

	for _, tt := range []struct{ param, value string }{
		{"cvss_min", "NaN"}, {"cvss_max", "Inf"}, {"epss_min", "nan"}, {"epss_max", "-Infinity"},
	} {
		t.Run("refuses "+tt.param+"="+tt.value, func(t *testing.T) {
			status, raw := getCVEJSON(t, f.server, f.session, "/api/v1/cves?"+tt.param+"="+tt.value)
			if status != http.StatusUnprocessableEntity {
				t.Fatalf("status %d, want 422: %s", status, raw)
			}
			var problem struct {
				Errors []struct {
					Location string `json:"location"`
				} `json:"errors"`
			}
			if err := json.Unmarshal(raw, &problem); err != nil {
				t.Fatalf("decode problem: %v", err)
			}
			if len(problem.Errors) != 1 || problem.Errors[0].Location != "query."+tt.param {
				t.Errorf("errors = %s, want one at query.%s", raw, tt.param)
			}
		})
	}
}

// TestListCVEsSpec_ScoreFiltersDocumented checks the published spec lists the
// CVSS and EPSS score filters of GET /cves as optional query parameters with
// their ranges, so a generated client can send them.
func TestListCVEsSpec_ScoreFiltersDocumented(t *testing.T) {
	spec := buildOpenAPISpec(t)
	op := spec["paths"].(map[string]any)["/cves"].(map[string]any)["get"].(map[string]any)
	params := map[string]map[string]any{}
	for _, raw := range op["parameters"].([]any) {
		p := raw.(map[string]any)
		params[p["name"].(string)] = p
	}

	for name, wantInDoc := range map[string][]string{
		"cvss_min": {"0 to 10", "CVSS v4"},
		"cvss_max": {"0 to 10", "CVSS v4"},
		"epss_min": {"0 to 1", "probability"},
		"epss_max": {"0 to 1", "probability"},
	} {
		p, ok := params[name]
		if !ok {
			t.Errorf("%s is not a parameter of GET /cves", name)
			continue
		}
		if p["in"] != "query" || p["required"] == true {
			t.Errorf("%s: in = %v, required = %v; want an optional query parameter", name, p["in"], p["required"])
		}
		// A string, so an absent parameter stays distinct from an explicit 0.
		if schema, _ := p["schema"].(map[string]any); schema["type"] != "string" {
			t.Errorf("%s: schema = %v, want type string", name, p["schema"])
		}
		doc, _ := p["description"].(string)
		for _, want := range wantInDoc {
			if !strings.Contains(doc, want) {
				t.Errorf("%s description %q does not say %q", name, doc, want)
			}
		}
	}
}
