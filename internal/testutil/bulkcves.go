// ABOUTME: Bulk CVE setup for tests through the real write paths: IngestCVEs through merge,
// ABOUTME: ApplyEPSSScores through the EPSS adapter, and SetModifiedCanonical for cursor positions.
package testutil

import (
	"bytes"
	"compress/gzip"
	"context"
	"database/sql"
	"fmt"
	"maps"
	"math"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lib/pq"

	"github.com/scarson/cvert-ops/internal/feed"
	"github.com/scarson/cvert-ops/internal/feed/epss"
	"github.com/scarson/cvert-ops/internal/merge"
)

// CVESpec is one CVE for IngestCVEs, holding the fields the bulk fixtures set,
// each passed to merge as the source's own value. Empty strings and nil
// pointers are left unset, which merge stores as NULL.
type CVESpec struct {
	ID          string
	Status      string
	Description string
	Severity    string
	CVSSv3      *float64
	Published   *time.Time
}

// ingestWorkers is how many CVEs IngestCVEs merges at once.
const ingestWorkers = 8

// IngestCVEs ingests each spec as source's advisory through merge.Ingest, the
// production write path, so material_hash, the child tables and the search
// index are written as an ingest writes them. Eight workers ingest in
// parallel; the rows do not depend on their order. It fails t before writing
// if source is empty, an ID is not a canonical CVE ID, or an ID repeats. After
// all workers finish, it fails t with every ingest error, from the test's own
// goroutine.
func (tdb *TestDB) IngestCVEs(t testing.TB, ctx context.Context, source string, specs []CVESpec) {
	t.Helper()
	ids := make([]string, len(specs))
	for i, s := range specs {
		ids[i] = s.ID
	}
	var problems []string
	if source == "" {
		problems = append(problems, "empty source")
	}
	problems = append(problems, cveIDProblems(ids, feed.IsCVEID)...)
	if len(problems) > 0 {
		t.Fatalf("IngestCVEs: invalid input, nothing ingested: %s", strings.Join(problems, "; "))
	}

	next := make(chan int)
	errs := make(chan error, len(specs))
	var wg sync.WaitGroup
	for range ingestWorkers {
		wg.Go(func() {
			for i := range next {
				if err := merge.Ingest(ctx, tdb.Store, specs[i].patch(), source); err != nil {
					errs <- fmt.Errorf("merge.Ingest(%s): %w", specs[i].ID, err)
				}
			}
		})
	}
	for i := range specs {
		next <- i
	}
	close(next)
	wg.Wait()
	close(errs)

	failed := false
	for err := range errs {
		t.Errorf("IngestCVEs: %v", err)
		failed = true
	}
	if failed {
		t.FailNow()
	}
}

// patch is the spec as one source's canonical patch. Each pointer is to a copy
// owned by this patch.
func (s CVESpec) patch() feed.CanonicalPatch {
	p := feed.CanonicalPatch{CVEID: s.ID, SourceID: s.ID, Status: s.Status}
	if s.Description != "" {
		desc := s.Description
		p.DescriptionPrimary = &desc
	}
	if s.Severity != "" {
		sev := s.Severity
		p.Severity = &sev
	}
	if s.CVSSv3 != nil {
		score := *s.CVSSv3
		p.CVSSv3Score = &score
	}
	if s.Published != nil {
		published := *s.Published
		p.DatePublished = &published
	}
	return p
}

// cveIDProblems lists each ID that valid rejects, and each ID that repeats.
func cveIDProblems(ids []string, valid func(string) bool) []string {
	var problems []string
	seen := make(map[string]bool, len(ids))
	for _, id := range ids {
		switch {
		case !valid(id):
			problems = append(problems, fmt.Sprintf("%q is not a canonical CVE ID", id))
		case seen[id]:
			problems = append(problems, fmt.Sprintf("%s repeated", id))
		}
		seen[id] = true
	}
	return problems
}

// epssMaxIDLength is the longest CVE ID the EPSS adapter accepts.
const epssMaxIDLength = 64

// epssURL is the base the EPSS adapter downloads from.
const epssURL = "https://epss.empiricalsecurity.com"

// ApplyEPSSScores scores existing CVEs through the EPSS adapter's Apply, the
// production EPSS write path. It serves a scores file dated scoreDate and
// runs one Apply, which sets epss_score and date_epss_updated on each CVE
// whose score changed. It fails t before applying if an ID is one the adapter
// would skip (not a canonical CVE ID, or longer than 64 bytes) or a score is
// NaN or outside [0, 1]. Afterwards it fails t if any CVE's epss_score is not
// exactly its score. The adapter stages, rather than sets, a score whose CVE
// does not exist, and that also fails.
func (tdb *TestDB) ApplyEPSSScores(t testing.TB, ctx context.Context, scoreDate time.Time, scores map[string]float64) {
	t.Helper()
	ids := slices.Sorted(maps.Keys(scores))
	problems := cveIDProblems(ids, func(id string) bool { return feed.IsCVEID(id) && len(id) <= epssMaxIDLength })
	for _, id := range ids {
		if s := scores[id]; math.IsNaN(s) || s < 0 || s > 1 {
			problems = append(problems, fmt.Sprintf("%s: score %v is not in [0, 1]", id, s))
		}
	}
	if len(problems) > 0 {
		t.Fatalf("ApplyEPSSScores: invalid input, nothing applied: %s", strings.Join(problems, "; "))
	}

	var csv strings.Builder
	fmt.Fprintf(&csv, "#model_version:v2025.03.14,score_date:%s\ncve,epss,percentile\n", scoreDate.UTC().Format(time.RFC3339))
	for _, id := range ids {
		fmt.Fprintf(&csv, "%s,%s,0.5\n", id, strconv.FormatFloat(scores[id], 'g', -1, 64))
	}
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	if _, err := zw.Write([]byte(csv.String())); err != nil {
		t.Fatalf("ApplyEPSSScores: gzip scores: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("ApplyEPSSScores: gzip scores: %v", err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/gzip")
		_, _ = w.Write(gz.Bytes())
	}))
	t.Cleanup(srv.Close)
	if _, err := epss.New(NewFixtureClient(epssURL, srv)).Apply(ctx, tdb.DB(), nil); err != nil {
		t.Fatalf("ApplyEPSSScores: EPSS Apply: %v", err)
	}

	stored := make(map[string]*float64, len(ids))
	rows, err := tdb.DB().QueryContext(ctx, "SELECT cve_id, epss_score FROM cves WHERE cve_id = ANY($1)", pq.Array(ids))
	if err != nil {
		t.Fatalf("ApplyEPSSScores: read scores: %v", err)
	}
	for rows.Next() {
		var id string
		var score *float64
		if err := rows.Scan(&id, &score); err != nil {
			_ = rows.Close()
			t.Fatalf("ApplyEPSSScores: read scores: %v", err)
		}
		stored[id] = score
	}
	if err := rows.Close(); err != nil {
		t.Fatalf("ApplyEPSSScores: read scores: %v", err)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("ApplyEPSSScores: read scores: %v", err)
	}
	var missing []string
	for _, id := range ids {
		score, ok := stored[id]
		switch {
		case !ok:
			missing = append(missing, id+": no CVE row; the adapter stages a score whose CVE does not exist instead of setting it")
		case score == nil:
			missing = append(missing, id+": epss_score is NULL")
		case *score != scores[id]:
			missing = append(missing, fmt.Sprintf("%s: epss_score %v, want %v", id, *score, scores[id]))
		}
	}
	if len(missing) > 0 {
		t.Fatalf("ApplyEPSSScores: scores not stored: %s", strings.Join(missing, "; "))
	}
}

// SetModifiedCanonical sets cves.date_modified_canonical to at for each listed
// CVE, and no other column. It writes the column directly, bypassing the
// merge on purpose: a test that positions rows against a cursor, such as
// the digest's, needs one chosen time on many rows, which no ingest produces.
// It runs in one transaction, and fails t, changing nothing, if a listed CVE
// does not exist or an ID repeats.
func (tdb *TestDB) SetModifiedCanonical(t testing.TB, ctx context.Context, ids []string, at time.Time) {
	t.Helper()
	if len(ids) == 0 {
		t.Fatalf("SetModifiedCanonical: invalid input, nothing changed: no IDs")
	}
	if problems := cveIDProblems(ids, func(string) bool { return true }); len(problems) > 0 {
		t.Fatalf("SetModifiedCanonical: invalid input, nothing changed: %s", strings.Join(problems, "; "))
	}

	tx, err := tdb.DB().BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("SetModifiedCanonical: begin: %v", err)
	}
	// After a commit this is a no-op; on any failure it discards the update.
	defer func() { _ = tx.Rollback() }()

	res, err := tx.ExecContext(ctx, "UPDATE cves SET date_modified_canonical = $2 WHERE cve_id = ANY($1)", pq.Array(ids), at)
	if err != nil {
		t.Fatalf("SetModifiedCanonical: update: %v", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		t.Fatalf("SetModifiedCanonical: rows affected: %v", err)
	}
	if int(n) != len(ids) {
		t.Fatalf("SetModifiedCanonical: nothing changed, no CVE row for: %s", strings.Join(missingCVEs(t, ctx, tx, ids), ", "))
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("SetModifiedCanonical: commit: %v", err)
	}
}

// missingCVEs returns the listed IDs that have no cves row, read in tx. Its
// rows are closed before it returns, so the caller can fail and roll back.
func missingCVEs(t testing.TB, ctx context.Context, tx *sql.Tx, ids []string) []string {
	t.Helper()
	rows, err := tx.QueryContext(ctx, "SELECT cve_id FROM cves WHERE cve_id = ANY($1)", pq.Array(ids))
	if err != nil {
		t.Fatalf("SetModifiedCanonical: read existing CVEs: %v", err)
	}
	found := make(map[string]bool, len(ids))
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			_ = rows.Close()
			t.Fatalf("SetModifiedCanonical: read existing CVEs: %v", err)
		}
		found[id] = true
	}
	if err := rows.Close(); err != nil {
		t.Fatalf("SetModifiedCanonical: read existing CVEs: %v", err)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("SetModifiedCanonical: read existing CVEs: %v", err)
	}
	var missing []string
	for _, id := range ids {
		if !found[id] {
			missing = append(missing, id)
		}
	}
	return missing
}
