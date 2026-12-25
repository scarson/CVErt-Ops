// ABOUTME: Tests which alert events retention deletes: resolved ones by the age of the resolution, open ones only if nothing can resolve them.
// ABOUTME: Covers rules that are deleted or not evaluated, CVEs that left the corpus, and open events that a newer one supersedes.
package store_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/store"
	generated "github.com/scarson/cvert-ops/internal/store/generated"
	"github.com/scarson/cvert-ops/internal/testutil"
)

const agedCVE = "CVE-2024-89001"

// agedEventFixture is an org with an active rule and one CVE.
type agedEventFixture struct {
	*testutil.TestDB
	orgID, ruleID uuid.UUID
	hash          string // the CVE's current material_hash
}

func newAgedEventFixture(t *testing.T, ctx context.Context) *agedEventFixture {
	t.Helper()
	s := testutil.NewTestDB(t)
	f := &agedEventFixture{TestDB: s, orgID: s.MustCreateOrg(t, ctx, "AgedEventOrg").ID}
	rule, err := s.CreateAlertRule(ctx, f.orgID, store.CreateAlertRuleParams{
		Name: "aged", Logic: "and", Conditions: json.RawMessage(`[{"field":"severity","operator":"eq","value":"critical"}]`), Status: "active",
	})
	if err != nil {
		t.Fatalf("create rule: %v", err)
	}
	f.ruleID = rule.ID
	ingestCVEs(t, s, agedCVE)
	if err := s.DB().QueryRowContext(ctx, `SELECT material_hash FROM cves WHERE cve_id = $1`, agedCVE).Scan(&f.hash); err != nil {
		t.Fatalf("read material_hash: %v", err)
	}
	f.age(t, ctx, `UPDATE alert_rules SET created_at = $1, updated_at = $1 WHERE id = $2`, f.ruleID)
	return f
}

// age runs a statement that moves dates to retentionFiredAt, passed as $1, with id as $2.
func (f *agedEventFixture) age(t *testing.T, ctx context.Context, query string, id uuid.UUID) {
	t.Helper()
	if _, err := f.DB().ExecContext(ctx, query, retentionFiredAt, id); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
}

// openEvent records an event of the rule that fired before retentionCutoff and whose
// fan-out is done.
func (f *agedEventFixture) openEvent(t *testing.T, ctx context.Context, cveID, hash string, suppressed bool) uuid.UUID {
	t.Helper()
	id := mustRecordMatch(t, ctx, f.TestDB, f.orgID, f.ruleID, cveID, hash, suppressed)
	f.claimed(t, ctx, id)
	return id
}

// supersededEvent records an old open event at a former material_hash of the CVE, and then one
// at its current hash, and returns the first.
func (f *agedEventFixture) supersededEvent(t *testing.T, ctx context.Context, suppressed, currentSuppressed bool) uuid.UUID {
	t.Helper()
	id := f.openEvent(t, ctx, agedCVE, "former-hash", suppressed)
	mustRecordMatch(t, ctx, f.TestDB, f.orgID, f.ruleID, agedCVE, f.hash, currentSuppressed)
	return id
}

func (f *agedEventFixture) claimed(t *testing.T, ctx context.Context, id uuid.UUID) {
	t.Helper()
	f.age(t, ctx, `UPDATE alert_events SET first_fired_at = $1, last_fired_at = $1, fanout_payload = NULL WHERE id = $2`, id)
}

// TestCleanupAlertEvents_KeepsOpenEvents keeps an event whose CVE still matches, however long
// ago it fired: without it the rule would fire again at the CVE's next change, and send no
// resolution when the CVE stops matching.
func TestCleanupAlertEvents_KeepsOpenEvents(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newAgedEventFixture(t, ctx)
	id := f.openEvent(t, ctx, agedCVE, f.hash, false)

	if n := mustCleanupAlertEvents(t, ctx, f.TestDB, f.orgID, retentionCutoff); n != 0 {
		t.Errorf("deleted = %d, want 0", n)
	}
	if fire, err := recordMatch(ctx, f.TestDB, f.orgID, f.ruleID, agedCVE, f.hash); err != nil || fire.ID != uuid.Nil {
		t.Errorf("record after retention = %+v, %v; want no fire: the event is open", fire, err)
	}
	if notify, err := f.ResolveAlertEvent(ctx, f.ruleID, f.orgID, agedCVE, nil, nil); err != nil || !notify {
		t.Errorf("resolve after retention = %v, %v; want a resolution to send", notify, err)
	}

	// The resolution is new, so the event stays, and goes once the resolution is old.
	if n := mustCleanupAlertEvents(t, ctx, f.TestDB, f.orgID, retentionCutoff); n != 0 || !alertEventExists(t, f.TestDB, id) {
		t.Errorf("deleted = %d just after the resolve, want 0", n)
	}
	if n := mustCleanupAlertEvents(t, ctx, f.TestDB, f.orgID, time.Now().Add(time.Hour)); n != 1 || alertEventExists(t, f.TestDB, id) {
		t.Errorf("deleted = %d once the resolution is past the cutoff, want 1", n)
	}
}

// TestCleanupAlertEvents_OpenEventsNothingResolves deletes an old open event only when no
// evaluation can resolve it and it has nothing left to do.
func TestCleanupAlertEvents_OpenEventsNothingResolves(t *testing.T) {
	t.Parallel()
	const (
		otherHash  = "another-hash"
		missingCVE = "CVE-2024-89002"
	)
	cases := map[string]struct {
		setup func(t *testing.T, ctx context.Context, f *agedEventFixture) uuid.UUID
		keep  bool
	}{
		"rule disabled long ago": {setup: func(t *testing.T, ctx context.Context, f *agedEventFixture) uuid.UUID {
			f.age(t, ctx, `UPDATE alert_rules SET status = 'disabled', updated_at = $1 WHERE id = $2`, f.ruleID)
			return f.openEvent(t, ctx, agedCVE, f.hash, false)
		}},
		"rule in error long ago": {setup: func(t *testing.T, ctx context.Context, f *agedEventFixture) uuid.UUID {
			f.age(t, ctx, `UPDATE alert_rules SET status = 'error', updated_at = $1 WHERE id = $2`, f.ruleID)
			return f.openEvent(t, ctx, agedCVE, f.hash, false)
		}},
		"rule deleted long ago": {setup: func(t *testing.T, ctx context.Context, f *agedEventFixture) uuid.UUID {
			f.age(t, ctx, `UPDATE alert_rules SET deleted_at = $1 WHERE id = $2`, f.ruleID)
			return f.openEvent(t, ctx, agedCVE, f.hash, false)
		}},
		"rule disabled lately": {keep: true, setup: func(t *testing.T, ctx context.Context, f *agedEventFixture) uuid.UUID {
			f.age(t, ctx, `UPDATE alert_rules SET status = 'disabled', updated_at = $1::timestamptz + interval '3 years' WHERE id = $2`, f.ruleID)
			return f.openEvent(t, ctx, agedCVE, f.hash, false)
		}},
		"rule deleted lately": {keep: true, setup: func(t *testing.T, ctx context.Context, f *agedEventFixture) uuid.UUID {
			f.age(t, ctx, `UPDATE alert_rules SET deleted_at = $1::timestamptz + interval '3 years' WHERE id = $2`, f.ruleID)
			return f.openEvent(t, ctx, agedCVE, f.hash, false)
		}},
		"rule scanning the corpus": {keep: true, setup: func(t *testing.T, ctx context.Context, f *agedEventFixture) uuid.UUID {
			f.age(t, ctx, `UPDATE alert_rules SET status = 'activating', updated_at = $1 WHERE id = $2`, f.ruleID)
			return f.openEvent(t, ctx, agedCVE, f.hash, false)
		}},
		"rule disabled long ago, event of late": {keep: true, setup: func(t *testing.T, ctx context.Context, f *agedEventFixture) uuid.UUID {
			f.age(t, ctx, `UPDATE alert_rules SET status = 'disabled', updated_at = $1 WHERE id = $2`, f.ruleID)
			return mustRecordMatch(t, ctx, f.TestDB, f.orgID, f.ruleID, agedCVE, f.hash, true)
		}},
		"rule disabled long ago, alert still owed": {keep: true, setup: func(t *testing.T, ctx context.Context, f *agedEventFixture) uuid.UUID {
			f.age(t, ctx, `UPDATE alert_rules SET status = 'disabled', updated_at = $1 WHERE id = $2`, f.ruleID)
			id := mustRecordMatch(t, ctx, f.TestDB, f.orgID, f.ruleID, agedCVE, f.hash, false)
			f.age(t, ctx, `UPDATE alert_events SET first_fired_at = $1, last_fired_at = $1 WHERE id = $2`, id)
			return id
		}},
		"CVE not in the corpus": {setup: func(t *testing.T, ctx context.Context, f *agedEventFixture) uuid.UUID {
			return f.openEvent(t, ctx, missingCVE, f.hash, false)
		}},
		"another open event at the CVE's current hash": {setup: func(t *testing.T, ctx context.Context, f *agedEventFixture) uuid.UUID {
			return f.supersededEvent(t, ctx, false, false)
		}},
		"suppressed, another open event at the CVE's current hash": {setup: func(t *testing.T, ctx context.Context, f *agedEventFixture) uuid.UUID {
			return f.supersededEvent(t, ctx, true, true)
		}},
		// The channels heard of the alert only from the event that was delivered, and a resolve
		// that closes suppressed events alone sends nothing.
		"delivered, the open event at the CVE's current hash suppressed": {keep: true, setup: func(t *testing.T, ctx context.Context, f *agedEventFixture) uuid.UUID {
			return f.supersededEvent(t, ctx, false, true)
		}},
		"another open event at a hash that is not current": {keep: true, setup: func(t *testing.T, ctx context.Context, f *agedEventFixture) uuid.UUID {
			id := f.openEvent(t, ctx, agedCVE, f.hash, false)
			mustRecordMatch(t, ctx, f.TestDB, f.orgID, f.ruleID, agedCVE, otherHash, false)
			return id
		}},
		"two open events, neither at the current hash": {keep: true, setup: func(t *testing.T, ctx context.Context, f *agedEventFixture) uuid.UUID {
			id := f.openEvent(t, ctx, agedCVE, otherHash, false)
			mustRecordMatch(t, ctx, f.TestDB, f.orgID, f.ruleID, agedCVE, "third-hash", false)
			return id
		}},
		"resolved event at the CVE's current hash": {keep: true, setup: func(t *testing.T, ctx context.Context, f *agedEventFixture) uuid.UUID {
			mustRecordMatch(t, ctx, f.TestDB, f.orgID, f.ruleID, agedCVE, f.hash, false)
			if _, err := f.ResolveAlertEvent(ctx, f.ruleID, f.orgID, agedCVE, nil, nil); err != nil {
				t.Fatalf("resolve: %v", err)
			}
			return f.openEvent(t, ctx, agedCVE, otherHash, false)
		}},
		"another rule's open event at the current hash": {keep: true, setup: func(t *testing.T, ctx context.Context, f *agedEventFixture) uuid.UUID {
			mustRecordMatch(t, ctx, f.TestDB, f.orgID, f.MustCreateAlertRule(t, ctx, f.orgID, "other").ID, agedCVE, f.hash, false)
			return f.openEvent(t, ctx, agedCVE, otherHash, false)
		}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			f := newAgedEventFixture(t, ctx)
			id := tc.setup(t, ctx, f)
			mustCleanupAlertEvents(t, ctx, f.TestDB, f.orgID, retentionCutoff)
			if got := alertEventExists(t, f.TestDB, id); got != tc.keep {
				t.Errorf("event kept = %v, want %v", got, tc.keep)
			}
			other := f.MustCreateOrg(t, ctx, "BystanderOrg")
			if n := mustCleanupAlertEvents(t, ctx, f.TestDB, other.ID, retentionCutoff); n != 0 {
				t.Errorf("cleanup of another org deleted %d events, want 0", n)
			}
		})
	}
}

// TestCleanupAlertEvents_SkipsRuleThatIsBeingActivated holds an uncommitted activation of a rule
// that was disabled long ago. Cleanup must not wait for it, and must leave the rule's events: the
// activation scan may already have found them open and recorded nothing.
func TestCleanupAlertEvents_SkipsRuleThatIsBeingActivated(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newAgedEventFixture(t, ctx)
	f.age(t, ctx, `UPDATE alert_rules SET status = 'disabled', updated_at = $1 WHERE id = $2`, f.ruleID)
	id := f.openEvent(t, ctx, agedCVE, f.hash, false)

	activation := mustBegin(t, f.DB())
	mustExec(t, activation, `UPDATE alert_rules SET status = 'activating', updated_at = now() WHERE id = $1`, f.ruleID)
	cleanupCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if n := mustCleanupAlertEvents(t, cleanupCtx, f.TestDB, f.orgID, retentionCutoff); n != 0 {
		t.Errorf("deleted = %d while the rule is being activated, want 0", n)
	}
	mustCommit(t, activation)
	if n := mustCleanupAlertEvents(t, ctx, f.TestDB, f.orgID, retentionCutoff); n != 0 || !alertEventExists(t, f.TestDB, id) {
		t.Errorf("deleted = %d after the activation, want 0", n)
	}
}

// TestCleanupAlertEvents_BatchCoversBothKinds counts resolved and unresolvable events against one
// batch size, so a caller that repeats until nothing is deleted reaches all of them.
func TestCleanupAlertEvents_BatchCoversBothKinds(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newAgedEventFixture(t, ctx)
	for _, cveID := range []string{"CVE-2024-89011", "CVE-2024-89012", "CVE-2024-89013"} {
		f.openEvent(t, ctx, cveID, "h", false)
	}
	resolved := mustRecordMatch(t, ctx, f.TestDB, f.orgID, f.ruleID, agedCVE, f.hash, true)
	if _, err := f.ResolveAlertEvent(ctx, f.ruleID, f.orgID, agedCVE, nil, nil); err != nil {
		t.Fatalf("resolve: %v", err)
	}
	setAlertEventsFiredAt(t, f.TestDB, retentionFiredAt, resolved)

	for i, want := range []int64{2, 2, 0} {
		n, err := f.AppStore.CleanupAlertEvents(ctx, []uuid.UUID{f.orgID}, retentionCutoff, 2)
		if err != nil || n != want {
			t.Errorf("batch %d deleted %d events, %v; want %d", i+1, n, err, want)
		}
	}
}

// TestCleanupAlertEvents_ReadsOnlyTheResolvedEventsItDeletes explains the cleanup of resolved
// events as the app role over many resolved and open ones. It must find them through the index
// on resolved_at and read no more than a batch, however many have expired.
func TestCleanupAlertEvents_ReadsOnlyTheResolvedEventsItDeletes(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newAgedEventFixture(t, ctx)
	// One statement: as many calls of the store methods would take most of the test's time.
	const perState = 10000
	if _, err := f.DB().ExecContext(ctx, `
		INSERT INTO alert_events (org_id, rule_id, cve_id, material_hash, first_fired_at, last_fired_at, last_match_state, resolved_at, feed_seq)
		SELECT $1, $2, 'CVE-2020-' || (10000 + n), 'h', $3, $3, n % 2 = 0,
		       CASE WHEN n % 2 = 1 THEN $3::timestamptz + n * interval '1 minute' END, nextval('alert_event_feed_seq')
		FROM generate_series(1, 2 * $4::int) n ORDER BY md5(n::text)`, f.orgID, f.ruleID, retentionFiredAt, perState); err != nil {
		t.Fatalf("seed alert events: %v", err)
	}
	if _, err := f.DB().ExecContext(ctx, "ANALYZE alert_events"); err != nil {
		t.Fatalf("analyze: %v", err)
	}
	tx, err := f.AppStore.DB().BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer func() { _ = tx.Rollback() }()
	mustExec(t, tx, "SET LOCAL app.bypass_rls = 'on'")
	explained := &explainedExec{Tx: tx}
	if _, err := generated.New(explained).CleanupResolvedAlertEvents(ctx, generated.CleanupResolvedAlertEventsParams{
		OrgIds: []uuid.UUID{f.orgID}, Cutoff: retentionCutoff, BatchSize: 100,
	}); err != nil {
		t.Fatalf("explain: %v", err)
	}
	if found := rowsFoundInIndex(t, explained.plan, "alert_events", "alert_events_resolved_at_idx", "resolved_at <"); found != 100 {
		t.Errorf("the index on resolved_at gave %v events, want the 100 to delete", found)
	}
	if t.Failed() {
		t.Logf("plan: %s", explained.plan)
	}
}
