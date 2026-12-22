// ABOUTME: Integration tests for the digest statement: watchlist scope, tenant isolation, order, totals and its timeout.
// ABOUTME: They run as the application role in the transactions the digest runner uses.
package store_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/scarson/cvert-ops/internal/feed"
	"github.com/scarson/cvert-ops/internal/store"
	generated "github.com/scarson/cvert-ops/internal/store/generated"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// digestTestTimeoutMS is a statement timeout that no digest of these tests reaches.
const digestTestTimeoutMS = 60000

func packageItem(eco, name string) store.CreateWatchlistItemParams {
	return store.CreateWatchlistItemParams{ItemType: generated.WatchlistItemTypePackage, Ecosystem: &eco, PackageName: &name}
}

func cpeItem(cpe string) store.CreateWatchlistItemParams {
	return store.CreateWatchlistItemParams{ItemType: generated.WatchlistItemTypeCpe, CpeNormalized: &cpe}
}

// watchlistOf creates a watchlist holding items and returns its ID.
func watchlistOf(t *testing.T, ctx context.Context, s *testutil.TestDB, orgID uuid.UUID, items ...store.CreateWatchlistItemParams) uuid.UUID {
	t.Helper()
	wl := mustCreateWatchlist(t, s, ctx, orgID, uuid.NewString())
	if _, err := s.ReplaceWatchlistItems(ctx, orgID, wl.ID, items); err != nil {
		t.Fatalf("ReplaceWatchlistItems: %v", err)
	}
	return wl.ID
}

// digestIDs returns the CVE IDs of rows in order.
func digestIDs(rows []store.DigestCVEsRow) []string {
	ids := make([]string, len(rows))
	for i, row := range rows {
		ids[i] = row.CveID
	}
	return ids
}

func TestDigestCVEs_Watchlists(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	org := s.MustCreateOrg(t, ctx, "DigestScopeOrg")
	otherOrg := s.MustCreateOrg(t, ctx, "DigestScopeOtherOrg")

	const (
		cvePackage   = "CVE-2026-41001"
		cveCPE       = "CVE-2026-41002"
		cveListed    = "CVE-2026-41003"
		cveUnrelated = "CVE-2026-41004"
		cveLow       = "CVE-2026-41005"
		cveOld       = "CVE-2026-41006"
		cveRejected  = "CVE-2026-41007"
		cveSent      = "CVE-2026-41008"
	)
	widget := []feed.AffectedPackage{{Ecosystem: "npm", PackageName: "widget", Introduced: "0"}}
	for _, patch := range []feed.CanonicalPatch{
		{CVEID: cvePackage, Severity: new("CRITICAL"), AffectedPackages: widget},
		{CVEID: cveCPE, Severity: new("HIGH"), AffectedCPEs: []feed.AffectedCPE{{
			CPE: "cpe:2.3:a:acme:gadget:1.0:*:*:*:*:*:*:*", CPENormalized: "cpe:2.3:a:acme:gadget:1.0:*:*:*:*:*:*:*"}}},
		{CVEID: cveListed, Severity: new("HIGH")},
		{CVEID: cveUnrelated, Severity: new("CRITICAL"), AffectedPackages: []feed.AffectedPackage{{Ecosystem: "npm", PackageName: "sprocket", Introduced: "0"}}},
		{CVEID: cveLow, Severity: new("LOW"), AffectedPackages: widget},
		{CVEID: cveOld, Severity: new("CRITICAL"), AffectedPackages: widget},
		{CVEID: cveRejected, Severity: new("CRITICAL"), Status: "Rejected", AffectedPackages: widget},
		{CVEID: cveSent, Severity: new("CRITICAL"), AffectedPackages: widget},
	} {
		if patch.Status == "" {
			patch.Status = "Analyzed"
		}
		s.MustIngest(t, ctx, patch, "nvd")
	}
	stamp := time.Now().Add(-10 * time.Minute).Truncate(time.Microsecond)
	s.SetModifiedCanonical(t, ctx, []string{cvePackage, cveCPE, cveListed, cveUnrelated, cveLow, cveRejected, cveSent}, stamp)
	s.SetModifiedCanonical(t, ctx, []string{cveOld}, stamp.Add(-24*time.Hour))

	packages := watchlistOf(t, ctx, s, org.ID, packageItem("npm", "widget"))
	cpes := watchlistOf(t, ctx, s, org.ID, cpeItem("cpe:2.3:a:acme:gadget:"))
	cves := watchlistOf(t, ctx, s, org.ID, cveItem(cveListed), cveItem(cvePackage), cveItem(cveOld), cveItem(cveRejected))
	empty := watchlistOf(t, ctx, s, org.ID)
	foreign := watchlistOf(t, ctx, s, otherOrg.ID, packageItem("npm", "widget"), cpeItem("cpe:2.3:a:acme:gadget:"), cveItem(cveListed))
	deleted := watchlistOf(t, ctx, s, org.ID, packageItem("npm", "widget"))
	if err := s.DeleteWatchlist(ctx, org.ID, deleted); err != nil {
		t.Fatalf("DeleteWatchlist: %v", err)
	}

	highUp := []string{"critical", "high"}
	tests := []struct {
		name       string
		watchlists []uuid.UUID
		severities []string
		want       []string
	}{
		{"no watchlist", nil, highUp, []string{cvePackage, cveUnrelated, cveCPE, cveListed}},
		{"package item", []uuid.UUID{packages}, nil, []string{cvePackage, cveLow}},
		{"package item and severity", []uuid.UUID{packages}, highUp, []string{cvePackage}},
		{"CPE item", []uuid.UUID{cpes}, nil, []string{cveCPE}},
		{"CVE items", []uuid.UUID{cves}, nil, []string{cvePackage, cveListed}},
		{"three lists, one CVE in two of them", []uuid.UUID{packages, cpes, cves}, nil, []string{cvePackage, cveCPE, cveListed, cveLow}},
		{"empty list", []uuid.UUID{empty}, nil, nil},
		{"deleted list", []uuid.UUID{deleted}, nil, nil},
		{"another org's list", []uuid.UUID{foreign}, nil, nil},
		{"another org's list beside the org's own", []uuid.UUID{foreign, cpes}, nil, []string{cveCPE}},
		{"unknown list", []uuid.UUID{uuid.New()}, nil, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rows, err := s.AppStore.DigestCVEs(ctx, store.DigestQuery{
				Since:        stamp.Add(-time.Hour),
				Severities:   tc.severities,
				Sent:         []store.DigestSentCVE{{CVEID: cveSent, DateModifiedCanonical: stamp}},
				OrgID:        org.ID,
				WatchlistIDs: tc.watchlists,
			})
			if err != nil {
				t.Fatalf("DigestCVEs: %v", err)
			}
			if got := digestIDs(rows); !slices.Equal(got, tc.want) {
				t.Errorf("CVEs = %v, want %v", got, tc.want)
			}
			for _, row := range rows {
				if row.TotalCount != int64(len(tc.want)) {
					t.Errorf("%s: total_count = %d, want %d", row.CveID, row.TotalCount, len(tc.want))
				}
			}
		})
	}
}

// TestDigestCVEs_Limit checks which CVEs a digest lists when more than its limit of 500
// match and nothing but the ID tells them apart, with and without watchlists, and that
// each row still carries the number that matched.
func TestDigestCVEs_Limit(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	org := s.MustCreateOrg(t, ctx, "DigestLimitOrg")

	const matching = 510
	specs := make([]testutil.CVESpec, matching+1)
	items := make([]store.CreateWatchlistItemParams, matching)
	want := make([]string, 500)
	for i := range specs {
		specs[i] = testutil.CVESpec{ID: fmt.Sprintf("CVE-2026-%d", 42000+i), Status: "Analyzed", Severity: "HIGH"}
		if i < matching {
			items[i] = cveItem(specs[i].ID)
		}
		if i < len(want) {
			want[i] = specs[i].ID
		}
	}
	s.IngestCVEs(t, ctx, "nvd", specs)
	list := watchlistOf(t, ctx, s, org.ID, items...)

	for _, tc := range []struct {
		name       string
		watchlists []uuid.UUID
		total      int64
	}{
		{"every CVE", nil, matching + 1},
		{"watchlist", []uuid.UUID{list}, matching},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rows, err := s.AppStore.DigestCVEs(ctx, store.DigestQuery{
				Since: time.Now().Add(-time.Hour), OrgID: org.ID, WatchlistIDs: tc.watchlists,
			})
			if err != nil {
				t.Fatalf("DigestCVEs: %v", err)
			}
			if got := digestIDs(rows); !slices.Equal(got, want) {
				t.Errorf("listed %d CVEs from %s to %s, want the 500 lowest IDs in order", len(got), got[0], got[len(got)-1])
			}
			if rows[0].TotalCount != tc.total {
				t.Errorf("total_count = %d, want %d", rows[0].TotalCount, tc.total)
			}
		})
	}
}

// TestDigestRun_OtherOrgsWatchlist runs the digest of a report that names another org's
// watchlist, which the API refuses to store. The run's transaction bypasses RLS, so only
// the statements' own org conditions keep the list out.
func TestDigestRun_OtherOrgsWatchlist(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	org := s.MustCreateOrg(t, ctx, "DigestRunOrg")
	otherOrg := s.MustCreateOrg(t, ctx, "DigestRunOtherOrg")

	const cveID = "CVE-2026-43001"
	s.MustIngest(t, ctx, feed.CanonicalPatch{CVEID: cveID, Status: "Analyzed", Severity: new("HIGH")}, "nvd")
	own := watchlistOf(t, ctx, s, org.ID, cveItem(cveID))
	foreign := watchlistOf(t, ctx, s, otherOrg.ID, cveItem(cveID))
	report := mustCreateDueScheduledReport(t, s, ctx, org.ID, "OtherOrgsList")

	for _, tc := range []struct {
		name      string
		list      uuid.UUID
		wantItems bool
		want      []string
	}{
		{"another org's list", foreign, false, nil},
		{"the org's own list", own, true, []string{cveID}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := s.UpdateScheduledReport(ctx, org.ID, report.ID, func(r *store.ScheduledReportRow) error {
				r.WatchlistIds = []uuid.UUID{tc.list}
				return nil
			}); err != nil {
				t.Fatalf("UpdateScheduledReport: %v", err)
			}
			claimed, err := s.AppStore.RunDueDigest(ctx, nil, func(run *store.DigestRun) error {
				has, err := run.HasWatchlistItems(ctx)
				if err != nil {
					return err
				}
				if has != tc.wantItems {
					t.Errorf("HasWatchlistItems = %v, want %v", has, tc.wantItems)
				}
				// The run takes the org and the lists from its report, whatever the caller sends.
				rows, err := run.CVEs(ctx, store.DigestQuery{
					Since: time.Now().Add(-time.Hour), OrgID: otherOrg.ID, WatchlistIDs: nil,
				}, digestTestTimeoutMS)
				if err != nil {
					return err
				}
				if got := digestIDs(rows); !slices.Equal(got, tc.want) {
					t.Errorf("CVEs = %v, want %v", got, tc.want)
				}
				return nil
			})
			if err != nil || claimed == nil {
				t.Fatalf("RunDueDigest = %v, %v, want the report claimed", claimed, err)
			}
		})
	}
}

// refusedPairs returns the row pairs that the joins of a plan, given as the JSON of EXPLAIN
// ANALYZE, compared and refused.
func refusedPairs(t *testing.T, plan []byte) float64 {
	t.Helper()
	type node struct {
		Loops        float64 `json:"Actual Loops"`
		JoinFiltered float64 `json:"Rows Removed by Join Filter"`
		Plans        []node  `json:"Plans"`
	}
	var plans []struct{ Plan node }
	if err := json.Unmarshal(plan, &plans); err != nil || len(plans) != 1 {
		t.Fatalf("parse plan: %v\n%s", err, plan)
	}
	var sum func(n node) float64
	sum = func(n node) float64 {
		total := n.JoinFiltered * n.Loops
		for _, child := range n.Plans {
			total += sum(child)
		}
		return total
	}
	return sum(plans[0].Plan)
}

// TestDigestStatement_PeriodPastStatistics plans a digest whose CVEs all changed after the
// last ANALYZE, as those of a daily digest usually have. The planner then expects about one
// changed CVE and one matching ID, whatever their number. Each changed CVE must still be
// looked up in the matching set, not compared with every ID in it
// (implementation-pitfalls.md DB-30).
func TestDigestStatement_PeriodPastStatistics(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	org := s.MustCreateOrg(t, ctx, "DigestPlanOrg")

	const changed, items = 40, 1000
	ids := make([]string, changed)
	for i := range ids {
		ids[i] = fmt.Sprintf("CVE-2026-%d", 43000+i)
		s.MustIngest(t, ctx, feed.CanonicalPatch{CVEID: ids[i], Status: "Analyzed", Severity: new("HIGH")}, "nvd")
	}
	listed := make([]store.CreateWatchlistItemParams, items)
	for i := range listed {
		listed[i] = cveItem(fmt.Sprintf("CVE-2025-%d", 50000+i))
	}
	listed[items-1] = cveItem(ids[0])
	list := watchlistOf(t, ctx, s, org.ID, listed...)

	since := time.Now().Add(-time.Hour)
	s.SetModifiedCanonical(t, ctx, ids, since.Add(-24*time.Hour))
	for _, stmt := range []string{
		`ALTER TABLE cves SET (autovacuum_enabled = false)`,
		`ANALYZE cves, watchlist_items`,
	} {
		if _, err := s.DB().ExecContext(ctx, stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}
	s.SetModifiedCanonical(t, ctx, ids, since.Add(30*time.Minute))

	query := store.DigestQuery{Since: since, Severities: []string{"high"}, OrgID: org.ID, WatchlistIDs: []uuid.UUID{list}}
	rows, err := s.AppStore.DigestCVEs(ctx, query)
	if err != nil {
		t.Fatalf("DigestCVEs: %v", err)
	}
	if got := digestIDs(rows); !slices.Equal(got, ids[:1]) {
		t.Fatalf("digest = %v, want %v", got, ids[:1])
	}

	stmt, args, err := store.DigestStatement(query)
	if err != nil {
		t.Fatalf("DigestStatement: %v", err)
	}
	tx, err := s.AppStore.DB().BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, "SET LOCAL app.bypass_rls = 'on'"); err != nil {
		t.Fatalf("set bypass_rls: %v", err)
	}
	var plan []byte
	if err := tx.QueryRowContext(ctx, "EXPLAIN (ANALYZE, FORMAT JSON) "+stmt, args...).Scan(&plan); err != nil {
		t.Fatalf("explain: %v", err)
	}
	if got := refusedPairs(t, plan); got > changed {
		t.Errorf("joins refused %v row pairs of %d changed CVEs and %d items, want at most one for each CVE\n%s", got, changed, items, plan)
	}
}

// TestDigestRun_StatementTimeout has another transaction lock a table the statement reads,
// so the statement waits whatever its speed and its timeout ends it. The run must leave
// nothing behind: no delivery, and the report still due.
func TestDigestRun_StatementTimeout(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	org := s.MustCreateOrg(t, ctx, "DigestTimeoutOrg")
	report := mustCreateDueScheduledReport(t, s, ctx, org.ID, "Timeout")
	list := watchlistOf(t, ctx, s, org.ID, packageItem("npm", "widget"))
	if _, _, err := s.UpdateScheduledReport(ctx, org.ID, report.ID, func(r *store.ScheduledReportRow) error {
		r.WatchlistIds = []uuid.UUID{list}
		return nil
	}); err != nil {
		t.Fatalf("UpdateScheduledReport: %v", err)
	}
	channel, err := s.CreateNotificationChannel(ctx, org.ID, uuid.New(), "TimeoutChan", "email", json.RawMessage(`{"recipients":["a@example.com"]}`), nil)
	if err != nil {
		t.Fatalf("CreateNotificationChannel: %v", err)
	}

	holder, err := s.DB().BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer func() { _ = holder.Rollback() }()
	if _, err := holder.ExecContext(ctx, `LOCK TABLE cve_affected_packages IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatalf("lock table: %v", err)
	}

	claimed, err := s.AppStore.RunDueDigest(ctx, nil, func(run *store.DigestRun) error {
		if err := run.Claim(ctx); err != nil {
			return err
		}
		if err := run.InsertDelivery(ctx, channel.ID, json.RawMessage(`{}`)); err != nil {
			return fmt.Errorf("insert delivery: %w", err)
		}
		_, err := run.CVEs(ctx, store.DigestQuery{Since: time.Now().Add(-time.Hour)}, 200)
		return err
	})
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != store.SQLStateQueryCanceled {
		t.Fatalf("RunDueDigest error = %v, want SQLSTATE %s", err, store.SQLStateQueryCanceled)
	}
	if claimed == nil || claimed.ID != report.ID {
		t.Fatalf("RunDueDigest claimed %v, want report %v", claimed, report.ID)
	}

	var deliveries int
	var nextRunAt time.Time
	var lastRunAt sql.NullTime
	if err := s.DB().QueryRowContext(ctx, `
		SELECT (SELECT count(*) FROM notification_deliveries WHERE report_id = r.id), next_run_at, last_run_at
		FROM scheduled_reports r WHERE id = $1`, report.ID).Scan(&deliveries, &nextRunAt, &lastRunAt); err != nil {
		t.Fatalf("read report: %v", err)
	}
	if deliveries != 0 || lastRunAt.Valid || !nextRunAt.Equal(report.NextRunAt) {
		t.Errorf("after the failed run: %d deliveries, last_run_at %v, next_run_at %v; want none, null and %v",
			deliveries, lastRunAt, nextRunAt, report.NextRunAt)
	}
}
