// ABOUTME: Integration tests for what counts as a material change (PLAN.md section 5.3), through the real merge.
// ABOUTME: Status words and letter case do not move material_hash in any arrival order; a retraction and its reversal do.
package merge_test

import (
	"context"
	"database/sql"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/scarson/cvert-ops/internal/check"
	"github.com/scarson/cvert-ops/internal/feed"
	generated "github.com/scarson/cvert-ops/internal/store/generated"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// delivery is one patch and the source that sends it.
type delivery struct {
	source string
	patch  feed.CanonicalPatch
}

// scoredPatch is a source's copy of a CVE that every source scores alike.
func scoredPatch(cveID, sourceID, status, severity string) feed.CanonicalPatch {
	score, vector := 8.1, "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"
	return feed.CanonicalPatch{
		CVEID: cveID, SourceID: sourceID, Status: status,
		Severity: &severity, CVSSv3Score: &score, CVSSv3Vector: &vector,
	}
}

func storedStatus(t *testing.T, s *testutil.TestDB, cveID string) string {
	t.Helper()
	var status sql.NullString
	if err := s.DB().QueryRowContext(context.Background(), `SELECT status FROM cves WHERE cve_id = $1`, cveID).Scan(&status); err != nil {
		t.Fatalf("read status of %s: %v", cveID, err)
	}
	return status.String
}

// TestIngest_StatusWordsAreNotMaterial takes one CVE from its first advisory through
// NVD's analysis states and MITRE's publication. Nothing about the vulnerability
// changes, so material_hash and date_modified_canonical keep the first merge's values
// in every arrival order, while cves.status follows the sources.
func TestIngest_StatusWordsAreNotMaterial(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)

	ghsa := func(id string) delivery {
		return delivery{"ghsa", scoredPatch(id, "GHSA-"+id, "", "HIGH")}
	}
	nvd := func(id, status string) delivery { return delivery{"nvd", scoredPatch(id, id, status, "HIGH")} }
	mitre := func(id string) delivery { return delivery{"mitre", scoredPatch(id, id, "PUBLISHED", "HIGH")} }
	custom := func(id string) delivery { return delivery{"acme-feed", scoredPatch(id, id, "", "high")} }
	nvdStates := func(id string) []delivery {
		var out []delivery
		for _, status := range []string{"Received", "Awaiting Analysis", "Undergoing Analysis", "Analyzed", "Modified"} {
			out = append(out, nvd(id, status))
		}
		return out
	}

	orders := []struct {
		name       string
		deliveries func(id string) []delivery
	}{
		{"advisory, NVD, MITRE", func(id string) []delivery {
			return slices.Concat([]delivery{ghsa(id)}, nvdStates(id), []delivery{mitre(id)})
		}},
		{"MITRE, NVD, advisory", func(id string) []delivery {
			return slices.Concat([]delivery{mitre(id)}, nvdStates(id), []delivery{ghsa(id)})
		}},
		{"NVD, then the others between its states", func(id string) []delivery {
			states := nvdStates(id)
			return slices.Concat(states[:1], []delivery{ghsa(id)}, states[1:4], []delivery{mitre(id)}, states[4:])
		}},
		{"custom feed in lower case, NVD, advisory, MITRE", func(id string) []delivery {
			return slices.Concat([]delivery{custom(id)}, nvdStates(id), []delivery{ghsa(id), mitre(id)})
		}},
	}

	var hashes []string
	for i, order := range orders {
		cveID := fmt.Sprintf("CVE-2026-4100%d", i)
		deliveries := order.deliveries(cveID)
		mustIngest(t, s, deliveries[0].patch, deliveries[0].source)
		first := readRecheckState(t, s, cveID)
		hashes = append(hashes, first.materialHash)

		fromMITRE := deliveries[0].source == "mitre"
		for _, d := range deliveries[1:] {
			mustIngest(t, s, d.patch, d.source)
			fromMITRE = fromMITRE || d.source == "mitre"
			step := fmt.Sprintf("%s: after %s %q", order.name, d.source, d.patch.Status)

			got := readRecheckState(t, s, cveID)
			if got.materialHash != first.materialHash {
				t.Errorf("%s: material_hash moved", step)
			}
			if !got.dateModified.Equal(first.dateModified) {
				t.Errorf("%s: date_modified_canonical moved %v -> %v", step, first.dateModified, got.dateModified)
			}
			want := d.patch.Status
			if fromMITRE {
				want = "PUBLISHED"
			}
			if status := storedStatus(t, s, cveID); want != "" && status != want {
				t.Errorf("%s: cves.status = %q, want %q", step, status, want)
			}
		}
	}
	for i, h := range hashes {
		if h != hashes[0] {
			t.Errorf("%s: material_hash %s, want %s as in the other orders", orders[i].name, h, hashes[0])
		}
	}
}

// TestIngest_RetractionIsMaterial: rejecting a CVE and restoring it each move
// material_hash and date_modified_canonical, which the EPSS evaluator needs to find
// retracted CVEs. A second source's own spelling of the rejection moves neither.
func TestIngest_RetractionIsMaterial(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	const cveID = "CVE-2026-41010"
	retracted := func(status string) feed.CanonicalPatch {
		p := scoredPatch(cveID, cveID, status, "HIGH")
		p.IsWithdrawn = true
		return p
	}
	steps := []struct {
		d         delivery
		wantMoved bool
	}{
		{delivery{"nvd", scoredPatch(cveID, cveID, "Analyzed", "HIGH")}, true},
		{delivery{"nvd", retracted("Rejected")}, true},
		{delivery{"mitre", retracted("REJECTED")}, false},
		{delivery{"nvd", scoredPatch(cveID, cveID, "Analyzed", "HIGH")}, false}, // MITRE still rejects it
		{delivery{"mitre", scoredPatch(cveID, cveID, "PUBLISHED", "HIGH")}, true},
	}
	var states []recheckState
	for i, step := range steps {
		mustIngest(t, s, step.d.patch, step.d.source)
		got := readRecheckState(t, s, cveID)
		if i > 0 {
			prev := states[i-1]
			if moved := got.materialHash != prev.materialHash; moved != step.wantMoved {
				t.Errorf("step %d (%s %s): material_hash moved = %v, want %v", i, step.d.source, step.d.patch.Status, moved, step.wantMoved)
			}
			if moved := !got.dateModified.Equal(prev.dateModified); moved != step.wantMoved {
				t.Errorf("step %d (%s %s): date_modified_canonical moved = %v, want %v", i, step.d.source, step.d.patch.Status, moved, step.wantMoved)
			}
		}
		states = append(states, got)
	}
	if first, last := states[0], states[len(states)-1]; first.materialHash != last.materialHash {
		t.Errorf("material_hash after the rejection was reversed = %s, want the first value %s", last.materialHash, first.materialHash)
	}
}

// TestIngest_RetractedStatusHasOneMeaning: the merge's tombstone, the hash input and the
// SQL of the EPSS write and the digest all call the same stored statuses retracted as
// check.IsRetracted, whether or not the source also marked its record withdrawn.
func TestIngest_RetractedStatusHasOneMeaning(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	q := generated.New(s.DB())
	activeHash := ""

	for i, status := range []string{"", "PUBLISHED", "Deferred", "Modified", "Rejected", "REJECTED", "rejected", "withdrawn", "Withdrawn"} {
		cveID := fmt.Sprintf("CVE-2026-4102%d", i)
		mustIngest(t, s, scoredPatch(cveID, cveID, status, "HIGH"), "nvd")
		if i == 0 {
			activeHash = readRecheckState(t, s, cveID).materialHash
		}
		if err := q.UpdateCVEEPSS(ctx, generated.UpdateCVEEPSSParams{CveID: cveID, EpssScore: sql.NullFloat64{Float64: 0.5, Valid: true}}); err != nil {
			t.Fatalf("UpdateCVEEPSS(%s): %v", cveID, err)
		}
		row, err := q.GetCVE(ctx, cveID)
		if err != nil {
			t.Fatalf("GetCVE(%s): %v", cveID, err)
		}
		digest, err := q.DigestCVEs(ctx, generated.DigestCVEsParams{DateModifiedCanonical: time.Now().Add(-time.Hour), Column3: []byte("[]")})
		if err != nil {
			t.Fatalf("DigestCVEs: %v", err)
		}
		inDigest := slices.ContainsFunc(digest, func(r generated.DigestCVEsRow) bool { return r.CveID == cveID })

		want := check.IsRetracted(status)
		for reader, got := range map[string]bool{
			"tombstone":     !row.CvssV3Score.Valid,
			"material_hash": row.MaterialHash.String != activeHash,
			"EPSS write":    !row.EpssScore.Valid,
			"digest":        !inDigest,
		} {
			if got != want {
				t.Errorf("status %q: %s treats it as retracted = %v, want %v", status, reader, got, want)
			}
		}
	}
}

// TestIngest_NotDefinedCVSSMetricsAreNotMaterial: NVD's copy of an advisory's CVSS v4
// vector adds every optional metric as X (Not Defined), which states nothing.
func TestIngest_NotDefinedCVSSMetricsAreNotMaterial(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	const cveID, base = "CVE-2026-41030", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
	patch := func(vector string) feed.CanonicalPatch {
		score := 9.3
		return feed.CanonicalPatch{CVEID: cveID, CVSSv4Score: &score, CVSSv4Vector: &vector}
	}
	mustIngest(t, s, patch(base), "ghsa")
	first := readRecheckState(t, s, cveID)
	full := base + "/E:X/CR:X/IR:X/AR:X/MAV:X/MAC:X/MAT:X/MPR:X/MUI:X/MVC:X/MVI:X/MVA:X/MSC:X/MSI:X/MSA:X/S:X/AU:X/R:X/V:X/RE:X/U:X"
	mustIngest(t, s, patch(full), "nvd")

	if got := readRecheckState(t, s, cveID); got.materialHash != first.materialHash || !got.dateModified.Equal(first.dateModified) {
		t.Errorf("NVD's copy moved material_hash %s -> %s, date_modified_canonical %v -> %v",
			first.materialHash, got.materialHash, first.dateModified, got.dateModified)
	}
	if stored := s.MustGetCVE(t, context.Background(), cveID).CvssV4Vector.String; stored != full {
		t.Errorf("stored vector = %q, want the source's own %q", stored, full)
	}
}
