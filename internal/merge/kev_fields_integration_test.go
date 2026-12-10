// ABOUTME: Integration tests for the KEV ransomware use, date added and due date columns of cves.
// ABOUTME: Merges real KEV golden records and checks the cves row, tombstones and the re-check signal.
package merge_test

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/scarson/cvert-ops/internal/feed"
	"github.com/scarson/cvert-ops/internal/merge"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// kevState is the part of a cves row that holds CISA KEV values.
type kevState struct {
	inKEV         bool
	ransomwareUse bool
	dateAdded     sql.NullTime
	dueDate       sql.NullTime
}

func readKEVState(t *testing.T, s *testutil.TestDB, cveID string) kevState {
	t.Helper()
	cve, err := s.GetCVE(context.Background(), cveID)
	if err != nil {
		t.Fatalf("GetCVE %s: %v", cveID, err)
	}
	if cve == nil {
		t.Fatalf("%s: no cves row", cveID)
	}
	return kevState{
		inKEV:         cve.InCisaKev,
		ransomwareUse: cve.KevRansomwareUse,
		dateAdded:     cve.KevDateAdded,
		dueDate:       cve.KevDueDate,
	}
}

// wantKEVState fails the test unless st holds KEV membership with the given
// ransomware use and dates (YYYY-MM-DD, 00:00 UTC).
func wantKEVState(t *testing.T, cveID string, st kevState, ransomware bool, added, due string) {
	t.Helper()
	if !st.inKEV {
		t.Errorf("%s: in_cisa_kev = false, want true", cveID)
	}
	if st.ransomwareUse != ransomware {
		t.Errorf("%s: kev_ransomware_use = %v, want %v", cveID, st.ransomwareUse, ransomware)
	}
	for _, c := range []struct {
		name string
		got  sql.NullTime
		want string
	}{{"kev_date_added", st.dateAdded, added}, {"kev_due_date", st.dueDate, due}} {
		want, err := time.Parse(time.DateOnly, c.want)
		if err != nil {
			t.Fatalf("parse %s: %v", c.want, err)
		}
		if !c.got.Valid || !c.got.Time.Equal(want) {
			t.Errorf("%s: %s = %v, want %s 00:00 UTC", cveID, c.name, c.got, c.want)
		}
	}
}

func TestIngest_KEVFieldsFromGoldenCatalog(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)

	for _, c := range []struct {
		cveID      string
		ransomware bool
		added, due string
	}{
		{"CVE-2021-44228", true, "2021-12-10", "2021-12-24"},
		{"CVE-2023-23752", false, "2024-01-08", "2024-01-29"},
	} {
		ingestOrFatal(t, s, testutil.GoldenPatch(t, "kev", c.cveID), merge.SourceKEV)
		wantKEVState(t, c.cveID, readKEVState(t, s, c.cveID), c.ransomware, c.added, c.due)
	}
}

// TestIngest_RejectionClearsKEVFields rejects a CVE whose KEV source row is
// still live. The resolver keeps that row's KEV values, so the tombstone must
// clear all four.
func TestIngest_RejectionClearsKEVFields(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	const cveID = "CVE-2021-44228"

	ingestOrFatal(t, s, testutil.GoldenPatch(t, "kev", cveID), merge.SourceKEV)
	wantKEVState(t, cveID, readKEVState(t, s, cveID), true, "2021-12-10", "2021-12-24")

	ingestOrFatal(t, s, feed.CanonicalPatch{CVEID: cveID, Status: "REJECTED", IsWithdrawn: true}, merge.SourceMITRE)

	if st := readKEVState(t, s, cveID); st != (kevState{}) {
		t.Errorf("KEV values after rejection = %+v, want false and NULL", st)
	}
}

// TestIngest_KEVDateCorrectionRechecksWithoutMaterialChange corrects only the
// KEV due date of a real KEV record. Dates are rule match inputs but not
// material, so the CVE is re-checked without a material change.
func TestIngest_KEVDateCorrectionRechecksWithoutMaterialChange(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	const cveID = "CVE-2021-44228"
	patch := testutil.GoldenPatch(t, "kev", cveID)
	ingestOrFatal(t, s, patch, merge.SourceKEV)

	setRecheckStamp(t, s, cveID)
	before := readRecheckState(t, s, cveID)
	corrected := patch.KEVDueDate.AddDate(0, 0, 14)
	patch.KEVDueDate = &corrected
	ingestOrFatal(t, s, patch, merge.SourceKEV)
	after := readRecheckState(t, s, cveID)

	if after.materialHash != before.materialHash {
		t.Errorf("material_hash moved: %s -> %s", before.materialHash, after.materialHash)
	}
	if !after.dateModified.Equal(before.dateModified) {
		t.Errorf("date_modified_canonical moved: %v -> %v", before.dateModified, after.dateModified)
	}
	if after.matchInputsHash == before.matchInputsHash {
		t.Errorf("match_inputs_hash unchanged (%s), want a new hash", after.matchInputsHash.String)
	}
	if !after.dateInputsChanged.Valid || stampKept(after) {
		t.Errorf("date_match_inputs_changed = %v, want a new merge stamp", after.dateInputsChanged)
	}
	wantKEVState(t, cveID, readKEVState(t, s, cveID), true, "2021-12-10", "2022-01-07")
}
