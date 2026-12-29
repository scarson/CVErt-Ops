// ABOUTME: Integration tests for digests limited to a report's watchlists, and for the digest run beside the worker's loop.
// ABOUTME: They cover scoped and empty scopes end to end, claims during a long digest, and shutdown during one.
package notify_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"strings"
	"reflect"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/scarson/cvert-ops/internal/feed"
	"github.com/scarson/cvert-ops/internal/notify"
	"github.com/scarson/cvert-ops/internal/store"
	generated "github.com/scarson/cvert-ops/internal/store/generated"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// packageWatchlist creates a watchlist of npm packages and returns its ID.
func packageWatchlist(t *testing.T, ctx context.Context, s *testutil.TestDB, orgID uuid.UUID, packages ...string) uuid.UUID {
	t.Helper()
	wl, err := s.CreateWatchlist(ctx, orgID, uuid.NullUUID{}, uuid.NewString(), sql.NullString{})
	if err != nil {
		t.Fatalf("CreateWatchlist: %v", err)
	}
	items := make([]store.CreateWatchlistItemParams, len(packages))
	for i := range packages {
		items[i] = store.CreateWatchlistItemParams{ItemType: generated.WatchlistItemTypePackage, Ecosystem: new("npm"), PackageName: &packages[i]}
	}
	if _, err := s.ReplaceWatchlistItems(ctx, orgID, wl.ID, items); err != nil {
		t.Fatalf("ReplaceWatchlistItems: %v", err)
	}
	return wl.ID
}

// ingestPackageCVE ingests a CVE that affects one npm package.
func ingestPackageCVE(t *testing.T, ctx context.Context, s *testutil.TestDB, cveID, name string) {
	t.Helper()
	s.MustIngest(t, ctx, feed.CanonicalPatch{
		CVEID: cveID, Status: "Analyzed", Severity: new("HIGH"),
		AffectedPackages: []feed.AffectedPackage{{Ecosystem: "npm", PackageName: name, Introduced: "0"}},
	}, "nvd")
}

// digestScopes returns the scope member of each of the report's digest payloads.
func digestScopes(t *testing.T, ctx context.Context, s *testutil.TestDB, reportID uuid.UUID) string {
	t.Helper()
	var scopes string
	if err := s.DB().QueryRowContext(ctx,
		`SELECT COALESCE(string_agg(COALESCE(payload->>'scope', 'none'), ' '), '') FROM notification_deliveries WHERE report_id = $1`,
		reportID).Scan(&scopes); err != nil {
		t.Fatalf("read digest scopes: %v", err)
	}
	return scopes
}

// dueReportParams returns the parameters of a daily report that has been due for an hour.
func dueReportParams(name string, sendOnEmpty bool, watchlistIDs ...uuid.UUID) store.CreateScheduledReportParams {
	return store.CreateScheduledReportParams{
		Name: name, ScheduledTime: "10:00:00", Timezone: "UTC", NextRunAt: time.Now().Add(-time.Hour),
		SendOnEmpty: sendOnEmpty, WatchlistIds: watchlistIDs,
	}
}

// TestWorker_Digest_WatchlistScope runs two reports over the same two changed CVEs: one
// limited to a watchlist that one of them matches, and one without watchlists.
func TestWorker_Digest_WatchlistScope(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	org := s.MustCreateOrg(t, ctx, "DigestWatchlistOrg")
	list := packageWatchlist(t, ctx, s, org.ID, "widget")
	idle := packageWatchlist(t, ctx, s, org.ID, "absent")

	scoped := newBoundReport(t, ctx, s, org.ID, dueReportParams("Scoped", true, list))
	all := newBoundReport(t, ctx, s, org.ID, dueReportParams("All", true))
	unmatched := newBoundReport(t, ctx, s, org.ID, dueReportParams("Unmatched", true, idle))
	ingestPackageCVE(t, ctx, s, "CVE-2026-51001", "widget")
	ingestPackageCVE(t, ctx, s, "CVE-2026-51002", "sprocket")

	newTestWorker(s, receiverClient(t), digestWorkerConfig).RunDigestOnce(ctx)

	for _, tc := range []struct {
		report *store.ScheduledReportRow
		scope  string
		want   map[string]int
	}{
		{scoped, "watchlists", map[string]int{"CVE-2026-51001": 1}},
		{all, "all", map[string]int{"CVE-2026-51001": 1, "CVE-2026-51002": 1}},
		{unmatched, "watchlists", map[string]int{}},
	} {
		if got := digestCVECounts(t, ctx, s.DB(), tc.report.ID); !maps.Equal(got, tc.want) {
			t.Errorf("%s: digests per CVE = %v, want %v", tc.report.Name, got, tc.want)
		}
		if got := digestScopes(t, ctx, s, tc.report.ID); got != tc.scope {
			t.Errorf("%s: scopes of its digests = %q, want one %q", tc.report.Name, got, tc.scope)
		}
		for _, p := range digestPayloads(t, ctx, s.DB(), tc.report.ID) {
			if p.TotalCount != len(tc.want) {
				t.Errorf("%s: total_count = %d, want %d", tc.report.Name, p.TotalCount, len(tc.want))
			}
		}
	}
}

// TestWorker_Digest_NamesMatchedPackages: the digest that a report sends names the packages with
// a version that match each CVE.
func TestWorker_Digest_NamesMatchedPackages(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	org := s.MustCreateOrg(t, ctx, "DigestPackagesOrg")
	list := packageWatchlist(t, ctx, s, org.ID, "gadget")
	if _, err := s.ReplaceWatchlistItems(ctx, org.ID, list, []store.CreateWatchlistItemParams{
		{ItemType: generated.WatchlistItemTypePackage, Ecosystem: new("npm"), PackageName: new("widget"), Version: new("1.2.0")},
	}); err != nil {
		t.Fatalf("ReplaceWatchlistItems: %v", err)
	}
	report := newBoundReport(t, ctx, s, org.ID, dueReportParams("Packages", true, list))
	ingestPackageCVE(t, ctx, s, "CVE-2026-51003", "widget")

	newTestWorker(s, receiverClient(t), digestWorkerConfig).RunDigestOnce(ctx)

	var cves string
	if err := s.DB().QueryRowContext(ctx, `SELECT payload->>'cves' FROM notification_deliveries WHERE report_id = $1`, report.ID).Scan(&cves); err != nil {
		t.Fatalf("read digest: %v", err)
	}
	var got []store.CVESnapshot
	if err := json.Unmarshal([]byte(cves), &got); err != nil || len(got) != 1 {
		t.Fatalf("digest of %s (%v), want one CVE", cves, err)
	}
	want := store.MatchedPackages{Total: 1, Packages: []store.MatchedPackage{
		{Ecosystem: "npm", PackageName: "widget", Version: "1.2.0", Verdict: "affected"},
	}}
	if !reflect.DeepEqual(got[0].MatchedPackages, want) {
		t.Errorf("matched packages = %+v, want %+v", got[0].MatchedPackages, want)
	}
}

// TestWorker_Digest_EmptyScope runs reports whose watchlists hold no live item, while a
// CVE that their items would match has changed. The scope must not widen to every CVE: the
// report says that nothing can match, or sends nothing when it is set not to.
func TestWorker_Digest_EmptyScope(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	org := s.MustCreateOrg(t, ctx, "DigestEmptyScopeOrg")
	otherOrg := s.MustCreateOrg(t, ctx, "DigestEmptyScopeOtherOrg")

	empty := packageWatchlist(t, ctx, s, org.ID)
	deleted := packageWatchlist(t, ctx, s, org.ID, "widget")
	if err := s.DeleteWatchlist(ctx, org.ID, deleted); err != nil {
		t.Fatalf("DeleteWatchlist: %v", err)
	}
	foreign := packageWatchlist(t, ctx, s, otherOrg.ID, "widget")

	type run struct {
		report      *store.ScheduledReportRow
		sendOnEmpty bool
	}
	var runs []run
	for name, lists := range map[string][]uuid.UUID{
		"list without items": {empty}, "deleted list": {deleted}, "another org's list": {foreign}, "all three": {empty, deleted, foreign},
	} {
		for suffix, sendOnEmpty := range map[string]bool{", heartbeat": true, ", silent": false} {
			runs = append(runs, run{newBoundReport(t, ctx, s, org.ID, dueReportParams(name+suffix, sendOnEmpty, lists...)), sendOnEmpty})
		}
	}
	ingestPackageCVE(t, ctx, s, "CVE-2026-52001", "widget")

	w := newTestWorker(s, receiverClient(t), digestWorkerConfig)
	log := notify.CaptureLog(w)
	w.RunDigestOnce(ctx)

	for _, r := range runs {
		wantScopes := ""
		if r.sendOnEmpty {
			wantScopes = "watchlists_empty"
		}
		if got := digestScopes(t, ctx, s, r.report.ID); got != wantScopes {
			t.Errorf("%s: scopes of its digests = %q, want %q", r.report.Name, got, wantScopes)
		}
		if got := digestCVECounts(t, ctx, s.DB(), r.report.ID); len(got) != 0 {
			t.Errorf("%s: digest lists %v, want no CVE", r.report.Name, got)
		}
		got, err := s.GetScheduledReport(ctx, org.ID, r.report.ID)
		if err != nil || got == nil {
			t.Fatalf("GetScheduledReport = %v, %v", got, err)
		}
		if !got.LastRunAt.Valid || !got.NextRunAt.After(time.Now()) {
			t.Errorf("%s: last_run_at %v, next_run_at %v, want the report advanced", r.report.Name, got.LastRunAt, got.NextRunAt)
		}
		if !log.Logged(slog.LevelWarn, "digest report's watchlists have no items, so no CVE can match", "report_id="+r.report.ID.String()) {
			t.Errorf("%s: no warning logged about its watchlists", r.report.Name)
		}
	}
}

// holdOrg locks the org's row as an update of the org does, so that a digest run of the
// org waits when it reads the org's suspension. Writers of rows that refer to the org do
// not wait. release ends the hold.
func holdOrg(t *testing.T, ctx context.Context, s *testutil.TestDB, orgID uuid.UUID) (release func()) {
	t.Helper()
	tx, err := s.DB().BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	release = func() { _ = tx.Rollback() }
	t.Cleanup(release)
	if _, err := tx.ExecContext(ctx, `SELECT 1 FROM organizations WHERE id = $1 FOR NO KEY UPDATE`, orgID); err != nil {
		t.Fatalf("lock org: %v", err)
	}
	return release
}

// waitUntil polls cond until it holds, and fails the test when it does not within 30 seconds.
func waitUntil(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("not within 30 seconds: %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// startWorker runs w until stop is called, which waits for Start to return.
func startWorker(t *testing.T, w *notify.Worker) (stop func(), stopped <-chan struct{}) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		w.Start(ctx)
	}()
	stop = func() {
		cancel()
		select {
		case <-done:
		case <-time.After(30 * time.Second):
			t.Error("Start did not return within 30 seconds of its context's end")
		}
	}
	t.Cleanup(stop)
	return stop, done
}

// TestWorker_Start_DigestDoesNotBlockClaims holds a digest inside its transaction and
// checks that the worker still claims deliveries meanwhile, starts no second digest run,
// and finishes the digest once the hold ends.
func TestWorker_Start_DigestDoesNotBlockClaims(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	org := s.MustCreateOrg(t, ctx, "DigestHeldOrg")
	report := newBoundReport(t, ctx, s, org.ID, dueReportParams("Held", true))
	if _, err := s.DB().ExecContext(ctx, `UPDATE notification_channels SET deleted_at = now() WHERE org_id = $1`, org.ID); err != nil {
		t.Fatalf("delete the report's channel: %v", err)
	}
	recv := newWebhookReceiver(t, nil)
	channel, _, err := notify.CreateChannel(s, ctx, org.ID, "Hook", "webhook", json.RawMessage(`{"url":"`+recv.URL+`"}`))
	if err != nil {
		t.Fatalf("CreateChannel: %v", err)
	}
	// The deliveries belong to a report that is not due: the run locks the row of the
	// report it claims, and an insert that refers to that row would wait for it.
	other := dueReportParams("Other", true)
	other.Status = "active"
	other.NextRunAt = time.Now().Add(24 * time.Hour)
	otherReport, err := s.CreateScheduledReport(ctx, org.ID, other)
	if err != nil {
		t.Fatalf("CreateScheduledReport: %v", err)
	}
	deliver := func() {
		t.Helper()
		var id uuid.UUID
		if err := s.DB().QueryRowContext(ctx, `
			INSERT INTO notification_deliveries (org_id, channel_id, report_id, kind, status, send_after, payload)
			VALUES ($1, $2, $3, 'digest', 'pending', now(), '{"total_count": 0, "cves": []}') RETURNING id`, org.ID, channel.ID, otherReport.ID).Scan(&id); err != nil {
			t.Fatalf("insert delivery: %v", err)
		}
		waitUntil(t, "a pending delivery is sent", func() bool {
			var status string
			if err := s.DB().QueryRowContext(ctx, `SELECT status FROM notification_deliveries WHERE id = $1`, id).Scan(&status); err != nil {
				t.Fatalf("read delivery: %v", err)
			}
			return status == "succeeded"
		})
	}

	release := holdOrg(t, ctx, s, org.ID)
	w := newTestWorker(s, receiverClient(t, recv.URL), digestWorkerConfig)
	log := notify.CaptureLog(w)
	notify.SetTickIntervals(w, 20*time.Millisecond, 20*time.Millisecond)
	_, stopped := startWorker(t, w)
	s.WaitForLockWait(t, ctx, "GetOrgSuspendedForShare", stopped)

	deliver()
	deliver() // claimed by a later tick than the first
	if !w.Healthy() {
		t.Error("the worker is not healthy while a digest runs")
	}
	waitUntil(t, "a digest tick finds the run in progress", func() bool {
		return log.Logged(slog.LevelDebug, "digest run in progress; tick skipped")
	})
	got, err := s.GetScheduledReport(ctx, org.ID, report.ID)
	if err != nil || got == nil {
		t.Fatalf("GetScheduledReport = %v, %v", got, err)
	}
	if got.LastRunAt.Valid {
		t.Fatal("the digest finished while its org was locked, so the test held nothing")
	}

	release()
	waitUntil(t, "the digest finishes", func() bool {
		got, err := s.GetScheduledReport(ctx, org.ID, report.ID)
		if err != nil || got == nil {
			t.Fatalf("GetScheduledReport = %v, %v", got, err)
		}
		return got.LastRunAt.Valid
	})
}

// TestWorker_Start_ShutdownCancelsDigest stops the worker while a digest waits inside its
// transaction. Start must return, and the report must stay due with nothing sent and no
// error logged.
func TestWorker_Start_ShutdownCancelsDigest(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	org := s.MustCreateOrg(t, ctx, "DigestShutdownOrg")
	report := newBoundReport(t, ctx, s, org.ID, dueReportParams("Shutdown", true))

	holdOrg(t, ctx, s, org.ID)
	w := newTestWorker(s, receiverClient(t), digestWorkerConfig)
	log := notify.CaptureLog(w)
	notify.SetTickIntervals(w, time.Hour, 20*time.Millisecond)
	stop, stopped := startWorker(t, w)
	s.WaitForLockWait(t, ctx, "GetOrgSuspendedForShare", stopped)
	stop()

	got, err := s.GetScheduledReport(ctx, org.ID, report.ID)
	if err != nil || got == nil {
		t.Fatalf("GetScheduledReport = %v, %v", got, err)
	}
	if got.LastRunAt.Valid || !got.NextRunAt.Equal(report.NextRunAt) {
		t.Errorf("last_run_at %v, next_run_at %v, want null and %v: the report must stay due", got.LastRunAt, got.NextRunAt, report.NextRunAt)
	}
	if n := len(digestPayloads(t, ctx, s.DB(), report.ID)); n != 0 {
		t.Errorf("digest deliveries = %d, want none", n)
	}
	if text := log.String(); strings.Contains(text, "level=ERROR") {
		t.Errorf("the cancelled run logged an error:\n%s", text)
	}
}

// TestWorker_Digest_ScopeChangedDuringRun replaces a report's watchlist while the query of
// its digest runs. The change does not wait for the query, and no digest with
// the earlier scope is sent. The next run uses the scope the report has then.
func TestWorker_Digest_ScopeChangedDuringRun(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	org := s.MustCreateOrg(t, ctx, "DigestScopeChangeOrg")
	widgets := packageWatchlist(t, ctx, s, org.ID, "widget")
	sprockets := packageWatchlist(t, ctx, s, org.ID, "sprocket")
	report := newBoundReport(t, ctx, s, org.ID, dueReportParams("Changed", true, widgets))
	ingestPackageCVE(t, ctx, s, "CVE-2026-53001", "widget")
	ingestPackageCVE(t, ctx, s, "CVE-2026-53002", "sprocket")

	// The digest's query waits for the packages table.
	holder, err := s.DB().BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer func() { _ = holder.Rollback() }()
	if _, err := holder.ExecContext(ctx, `LOCK TABLE cve_affected_packages IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatalf("lock table: %v", err)
	}
	w := newTestWorker(s, receiverClient(t), digestWorkerConfig)
	log := notify.CaptureLog(w)
	done := make(chan struct{})
	go func() {
		defer close(done)
		w.RunDigestOnce(ctx)
	}()
	s.WaitForLockWait(t, ctx, "WITH changed", done)

	waitCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if _, _, err := s.UpdateScheduledReport(waitCtx, org.ID, report.ID, func(r *store.ScheduledReportRow) error {
		r.WatchlistIds = []uuid.UUID{sprockets}
		return nil
	}); err != nil {
		t.Fatalf("change the scope during the query: %v", err)
	}
	if err := holder.Rollback(); err != nil {
		t.Fatalf("release table: %v", err)
	}
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("the digest run did not end")
	}
	if n := len(digestPayloads(t, ctx, s.DB(), report.ID)); n != 0 {
		t.Fatalf("%d digests with the earlier scope were written, want none", n)
	}
	if text := log.String(); strings.Contains(text, "level=ERROR") {
		t.Errorf("the dropped run logged an error:\n%s", text)
	}

	w.RunDigestOnce(ctx)
	if got, want := digestCVECounts(t, ctx, s.DB(), report.ID), map[string]int{"CVE-2026-53002": 1}; !maps.Equal(got, want) {
		t.Errorf("digests per CVE = %v, want %v", got, want)
	}
}

// TestWorker_Digest_StatementTimeout runs a digest whose query waits for a locked table. The
// worker's DigestStatementTimeoutMS must end it, which fails the run and leaves the report
// due and without a delivery.
func TestWorker_Digest_StatementTimeout(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	org := s.MustCreateOrg(t, ctx, "DigestTimeoutOrg")
	widgets := packageWatchlist(t, ctx, s, org.ID, "widget")
	report := newBoundReport(t, ctx, s, org.ID, dueReportParams("Slow", true, widgets))

	holder, err := s.DB().BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer func() { _ = holder.Rollback() }()
	if _, err := holder.ExecContext(ctx, `LOCK TABLE cve_affected_packages IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatalf("lock table: %v", err)
	}

	cfg := digestWorkerConfig
	cfg.DigestStatementTimeoutMS = 200
	w := newTestWorker(s, receiverClient(t), cfg)
	log := notify.CaptureLog(w)
	runCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	w.RunDigestOnce(runCtx)

	if text := log.String(); !log.Logged(slog.LevelError, "execute digest report", "report_id="+report.ID.String()) || !strings.Contains(text, store.SQLStateQueryCanceled) {
		t.Errorf("the run did not fail at its statement timeout; log:\n%s", text)
	}
	got, err := s.GetScheduledReport(ctx, org.ID, report.ID)
	if err != nil {
		t.Fatalf("GetScheduledReport: %v", err)
	}
	if got.LastRunAt.Valid || !got.NextRunAt.Equal(report.NextRunAt) {
		t.Errorf("last_run_at = %v, next_run_at = %v, want none and %v", got.LastRunAt, got.NextRunAt, report.NextRunAt)
	}
	if n := len(digestPayloads(t, ctx, s.DB(), report.ID)); n != 0 {
		t.Errorf("digests = %d, want none", n)
	}
}

// TestWorker_Digest_FailingReportsDoNotHoldUpOthers has as many failing reports as a tick
// runs, all due before a good one. The first tick can only reach them. The next one must
// leave them out and run the good report, and they must run again once their wait is over.
func TestWorker_Digest_FailingReportsDoNotHoldUpOthers(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	failingOrg := s.MustCreateOrg(t, ctx, "DigestFailingOrg")
	org := s.MustCreateOrg(t, ctx, "DigestWaitingOrg")
	var failing []*store.ScheduledReportRow
	for i := range notify.DigestReportsPerTick {
		p := dueReportParams(fmt.Sprintf("Failing %d", i), true)
		p.NextRunAt = time.Now().Add(-2 * time.Hour)
		p.Timezone = "No/Such_Zone" // the next run cannot be computed
		failing = append(failing, newBoundReport(t, ctx, s, failingOrg.ID, p))
	}
	good := newBoundReport(t, ctx, s, org.ID, dueReportParams("Good", true))

	w := newTestWorker(s, receiverClient(t), digestWorkerConfig)
	log := notify.CaptureLog(w)
	w.RunDigestOnce(ctx)
	if n := strings.Count(log.String(), "execute digest report"); n != len(failing) {
		t.Fatalf("the first tick logged %d failed runs, want %d:\n%s", n, len(failing), log.String())
	}
	if n := len(digestPayloads(t, ctx, s.DB(), good.ID)); n != 0 {
		t.Fatalf("the first tick sent the good report's digest, so the failing ones did not fill it")
	}
	w.RunDigestOnce(ctx)
	if n := len(digestPayloads(t, ctx, s.DB(), good.ID)); n != 1 {
		t.Errorf("the good report's digests after the second tick = %d, want 1", n)
	}
	if n := strings.Count(log.String(), "execute digest report"); n != len(failing) {
		t.Errorf("failed runs after two ticks = %d, want still %d", n, len(failing))
	}

	if _, err := s.DB().ExecContext(ctx, `UPDATE scheduled_reports SET timezone = 'UTC' WHERE org_id = $1`, failingOrg.ID); err != nil {
		t.Fatalf("repair reports: %v", err)
	}
	notify.EndDigestRetryWaits(w)
	w.RunDigestOnce(ctx)
	for _, r := range failing {
		if n := len(digestPayloads(t, ctx, s.DB(), r.ID)); n != 1 {
			t.Errorf("%s: digests after its wait = %d, want 1", r.Name, n)
		}
	}
}

// deleteAtDigestQuery runs run before the first query for a digest's CVEs is sent.
type deleteAtDigestQuery struct {
	done bool
	run  func()
}

func (h *deleteAtDigestQuery) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if !h.done && strings.Contains(data.SQL, "count(*) OVER () AS total_count") {
		h.done = true
		h.run()
	}
	return ctx
}

func (h *deleteAtDigestQuery) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

// TestDigestScope_WatchlistDeletedDuringRun: what a digest says of its watchlists and the CVEs
// it lists are from one state, here the one before the deletion.
func TestDigestScope_WatchlistDeletedDuringRun(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	org := s.MustCreateOrg(t, ctx, "DigestDeletedDuringRun")
	list := packageWatchlist(t, ctx, s, org.ID, "widget")
	report := newBoundReport(t, ctx, s, org.ID, dueReportParams("deleted during run", true, list))
	ingestPackageCVE(t, ctx, s, "CVE-2026-54001", "widget")

	hook := &deleteAtDigestQuery{run: func() {
		if err := s.DeleteWatchlist(ctx, org.ID, list); err != nil {
			t.Errorf("DeleteWatchlist: %v", err)
		}
	}}
	cfg := s.AppStore.Pool().Config().Copy()
	cfg.ConnConfig.Tracer = hook
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatalf("open pool: %v", err)
	}
	t.Cleanup(pool.Close)
	notify.NewWorker(store.New(pool), nil, digestWorkerConfig, notify.FixedSMTP(notify.SmtpConfig{}), "", notify.SecretKeys).RunDigestOnce(ctx)
	if !hook.done {
		t.Fatal("the watchlist was not deleted during the run")
	}
	var scope string
	var deleted, total int
	if err := s.DB().QueryRowContext(ctx, `SELECT payload->>'scope', COALESCE((payload->>'deleted_watchlists')::int, 0), (payload->>'total_count')::int
		FROM notification_deliveries WHERE report_id = $1`, report.ID).Scan(&scope, &deleted, &total); err != nil {
		t.Fatalf("read delivery: %v", err)
	}
	if scope != "watchlists" || deleted != 0 || total != 1 {
		t.Errorf("scope %s, %d deleted watchlists, %d CVEs; want watchlists, 0, 1", scope, deleted, total)
	}
}
