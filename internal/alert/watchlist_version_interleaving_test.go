// ABOUTME: Integration tests of a watchlist that is replaced between two statements of one decision about it.
// ABOUTME: The CVE matches the list before and after the change, so no evaluation or digest may miss it.
package alert_test

import (
	"context"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/scarson/cvert-ops/internal/alert"
	"github.com/scarson/cvert-ops/internal/store"
)

// statementHook calls run once, before the nth statement that contains text is sent.
type statementHook struct {
	text string
	nth  int
	run  func()
}

func (h *statementHook) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if strings.Contains(data.SQL, h.text) {
		h.nth--
		if h.nth == 0 {
			h.run()
		}
	}
	return ctx
}

func (h *statementHook) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

// hookedStore returns a store like the fixture's app store, whose statements pass through hook.
func (f *cveListFixture) hookedStore(t *testing.T, ctx context.Context, hook *statementHook) *store.Store {
	t.Helper()
	cfg := f.tdb.AppStore.Pool().Config().Copy()
	cfg.ConnConfig.Tracer = hook
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatalf("open pool: %v", err)
	}
	t.Cleanup(pool.Close)
	return store.New(pool)
}

func hookedEvaluator(st *store.Store) *alert.Evaluator {
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	return alert.New(st.DB(), st, alert.NewRuleCache(), log, 0)
}

// The start of the statement that reads the package rows of versioned items: the statement
// that looks for a match without a version has run before it.
const versionedRowsStatement = "SELECT cap.cve_id, cap.ecosystem, cap.package_name"

func TestWatchlistVersionInterleaving_Activation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newVersionListFixture(t, ctx)
	f.replace(t, ctx, verWidget("1.0.0"))
	rule, err := f.tdb.CreateAlertRule(ctx, f.orgID, store.CreateAlertRuleParams{
		Name: "activating", Logic: "and", Conditions: []byte(everyCVECondition),
		WatchlistIds: []uuid.UUID{f.watchlist}, Status: "activating",
	})
	if err != nil {
		t.Fatalf("create rule: %v", err)
	}
	hook := &statementHook{text: versionedRowsStatement, nth: 1, run: func() { f.replace(t, ctx, packageItem("npm", "ver-widget")) }}
	if err := hookedEvaluator(f.hookedStore(t, ctx, hook)).EvaluateActivation(ctx, rule.ID, f.orgID); err != nil {
		t.Fatalf("EvaluateActivation: %v", err)
	}
	if hook.nth > 0 {
		t.Fatal("the list was not changed during the scan")
	}
	if n := countAlertEvents(t, f.db, rule.ID, cveVerBelow2); n != 1 {
		t.Errorf("%d events for a CVE that matched throughout, want 1", n)
	}
}

// The write of an event judges the match again. A change of the list waits for that write, so
// the change is evaluated after the event is there.
func TestWatchlistVersionInterleaving_WriteOfEvent(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	f := newVersionListFixture(t, ctx)
	f.replace(t, ctx, verWidget("1.0.0"))
	f.evaluateBatch(t, ctx)
	if _, err := f.db.ExecContext(ctx, `DELETE FROM alert_events WHERE rule_id = $1 AND cve_id = $2`, f.rule.ID, cveVerBelow2); err != nil {
		t.Fatalf("delete event: %v", err)
	}

	changed := make(chan struct{})
	var changeErr error
	// The first statement belongs to the evaluation, the second to the write.
	hook := &statementHook{text: versionedRowsStatement, nth: 2, run: func() {
		go func() {
			defer close(changed)
			_, changeErr = f.tdb.AppStore.ReplaceWatchlistItems(ctx, f.orgID, f.watchlist, []store.CreateWatchlistItemParams{packageItem("npm", "ver-widget")})
		}()
		// A failure must not end the test here, inside a statement of the store.
		for waiting := false; !waiting && ctx.Err() == nil; time.Sleep(10 * time.Millisecond) {
			select {
			case <-changed:
				return
			default:
			}
			if err := f.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM pg_stat_activity
				WHERE datname = current_database() AND wait_event_type = 'Lock' AND query LIKE '%LockWatchlist%')`).Scan(&waiting); err != nil {
				t.Errorf("read lock waits: %v", err)
				return
			}
		}
	}}
	if err := hookedEvaluator(f.hookedStore(t, ctx, hook)).EvaluateRealtime(ctx, cveVerBelow2); err != nil {
		t.Fatalf("EvaluateRealtime: %v", err)
	}
	if hook.nth > 0 {
		t.Fatal("the match was not judged again")
	}
	<-changed
	if changeErr != nil {
		t.Fatalf("ReplaceWatchlistItems: %v", changeErr)
	}
	if n := countAlertEvents(t, f.db, f.rule.ID, cveVerBelow2); n != 1 {
		t.Errorf("%d events for a CVE that matched throughout, want 1", n)
	}
}

func TestWatchlistVersionInterleaving_Digest(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newVersionListFixture(t, ctx)
	f.replace(t, ctx, packageItem("npm", "ver-widget"), versionItem("npm", "other", "1.0.0"))
	hook := &statementHook{text: "count(*) OVER () AS total_count", nth: 1, run: func() { f.replace(t, ctx, verWidget("1.0.0")) }}
	rows, err := f.hookedStore(t, ctx, hook).DigestCVEs(ctx, store.DigestQuery{OrgID: f.orgID, WatchlistIDs: []uuid.UUID{f.watchlist}})
	if err != nil {
		t.Fatalf("DigestCVEs: %v", err)
	}
	if hook.nth > 0 {
		t.Fatal("the list was not changed during the digest")
	}
	for _, r := range rows {
		if r.CveID == cveVerBelow2 {
			return
		}
	}
	t.Errorf("the digest lacks a CVE that matched throughout: %d rows", len(rows))
}
