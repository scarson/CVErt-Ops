// ABOUTME: Integration tests for an advisory that moves between CVEs or loses its CVE alias.
// ABOUTME: Only the advisory's own row may move unless it is the old CVE's only source.
package merge_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"

	"github.com/scarson/cvert-ops/internal/feed"
	"github.com/scarson/cvert-ops/internal/merge"
	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
)

func withPackage(cveID, sourceID, name string) feed.CanonicalPatch {
	return feed.CanonicalPatch{CVEID: cveID, SourceID: sourceID, AffectedPackages: []feed.AffectedPackage{
		{Ecosystem: "npm", PackageName: name, Introduced: "0", Fixed: "1.0.0"},
	}}
}

func sourceCount(t *testing.T, s *testutil.TestDB, cveID, sourceName, sourceID string) int {
	t.Helper()
	var n int
	if err := s.DB().QueryRowContext(context.Background(),
		"SELECT count(*) FROM cve_sources WHERE cve_id = $1 AND source_name = $2 AND source_id = $3",
		cveID, sourceName, sourceID).Scan(&n); err != nil {
		t.Fatalf("count source rows: %v", err)
	}
	return n
}

func TestIngest_AdvisoryMovesBetweenCVEs_KeepsOtherSources(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	const cveA, cveB = "CVE-2026-30001", "CVE-2026-30002"
	mustIngest(t, s, feed.CanonicalPatch{CVEID: cveA, SourceID: cveA, Status: "Analyzed"}, "nvd")
	mustIngest(t, s, withPackage(cveA, "GHSA-x", "moved"), "osv")
	mustIngest(t, s, withPackage(cveB, "GHSA-x", "moved"), "osv")

	if sourceCount(t, s, cveA, "nvd", cveA) != 1 {
		t.Error("CVE-A lost its NVD row")
	}
	if n := countRows(t, s, "cve_affected_packages", cveA); n != 0 {
		t.Errorf("CVE-A has %d package rows, want 0", n)
	}
	if n := countRows(t, s, "cve_affected_packages", cveB); n != 1 {
		t.Errorf("CVE-B has %d package rows, want 1", n)
	}
	if sourceCount(t, s, cveA, "osv", "GHSA-x") != 0 || sourceCount(t, s, cveB, "osv", "GHSA-x") != 1 {
		t.Error("the advisory row is not under CVE-B alone")
	}
}

func TestIngest_AdvisoryLosesAlias_MovesToNativeID(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	const cveA, native = "CVE-2026-30003", "GHSA-y"
	mustIngest(t, s, feed.CanonicalPatch{CVEID: cveA, SourceID: cveA, Status: "Analyzed"}, "nvd")
	mustIngest(t, s, withPackage(cveA, native, "unaliased"), "osv")
	mustIngest(t, s, withPackage(native, native, "unaliased"), "osv")

	if sourceCount(t, s, cveA, "nvd", cveA) != 1 {
		t.Error("CVE-A lost its NVD row")
	}
	if n := countRows(t, s, "cve_affected_packages", cveA); n != 0 {
		t.Errorf("CVE-A has %d package rows, want 0", n)
	}
	if sourceCount(t, s, native, "osv", native) != 1 {
		t.Error("the advisory row is not under its native ID")
	}
}

func TestIngest_SoleAdvisoryMove_RenamesRecord(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	const cveA, cveB = "CVE-2026-30004", "CVE-2026-30005"
	mustIngest(t, s, withPackage(cveA, "GHSA-z", "renamed"), "osv")
	before, err := s.GetCVE(ctx, cveA)
	if err != nil || before == nil {
		t.Fatalf("GetCVE(A) = %v, %v", before, err)
	}
	mustIngest(t, s, withPackage(cveB, "GHSA-z", "renamed"), "osv")

	gone, err := s.GetCVE(ctx, cveA)
	if err != nil {
		t.Fatalf("GetCVE(A): %v", err)
	}
	if gone != nil {
		t.Error("CVE-A still exists")
	}
	after, err := s.GetCVE(ctx, cveB)
	if err != nil || after == nil {
		t.Fatalf("GetCVE(B) = %v, %v", after, err)
	}
	if !after.DateFirstSeen.Equal(before.DateFirstSeen) {
		t.Errorf("date_first_seen = %v, want %v", after.DateFirstSeen, before.DateFirstSeen)
	}
}

func TestIngest_NativeRecordSplit_DoesNotDependOnOrder(t *testing.T) {
	t.Parallel()
	const native, cve = "GHSA-split", "CVE-2026-30006"
	seed := func(s *testutil.TestDB) {
		mustIngest(t, s, withPackage(native, native, "split"), "ghsa")
		mustIngest(t, s, withPackage(native, native, "split"), "osv")
	}
	osvUpdate := withPackage(native, native, "split-updated")
	ghsaGainsCVE := withPackage(cve, native, "split")
	check := func(s *testutil.TestDB, label string) {
		if sourceCount(t, s, cve, "ghsa", native) != 1 {
			t.Errorf("%s: the ghsa row is not under the CVE", label)
		}
		if sourceCount(t, s, native, "osv", native) != 1 {
			t.Errorf("%s: the osv row is not under the native ID", label)
		}
	}

	a := testutil.NewTestDB(t)
	seed(a)
	mustIngest(t, a, osvUpdate, "osv")
	mustIngest(t, a, ghsaGainsCVE, "ghsa")
	check(a, "osv first")

	b := testutil.NewTestDB(t)
	seed(b)
	mustIngest(t, b, ghsaGainsCVE, "ghsa")
	mustIngest(t, b, osvUpdate, "osv")
	check(b, "ghsa first")
}

func TestIngest_MigrateCVEPK_TargetExists_KeepsDistinctAdvisoriesOfOneSource(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	const native, cve = "GHSA-distinct", "CVE-2026-30007"
	mustIngest(t, s, withPackage(cve, "PYSEC-y", "existing"), "osv")
	mustIngest(t, s, withPackage(native, native, "promoted"), "osv")
	mustIngest(t, s, withPackage(cve, native, "promoted"), "osv")

	if sourceCount(t, s, cve, "osv", "PYSEC-y") != 1 || sourceCount(t, s, cve, "osv", native) != 1 {
		t.Error("the target CVE should hold both OSV advisories")
	}
}

func TestIngest_AdvisoryMove_TargetAlreadyHasRow(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	const cveA, cveB = "CVE-2026-30008", "CVE-2026-30009"
	mustIngest(t, s, feed.CanonicalPatch{CVEID: cveA, SourceID: cveA, Status: "Analyzed"}, "nvd")
	mustIngest(t, s, withPackage(cveA, "GHSA-dup", "first"), "osv")
	// A row for the same advisory under the target, which the key allows.
	if _, err := s.DB().ExecContext(ctx,
		`INSERT INTO cve_sources (cve_id, source_name, source_id, normalized_json) VALUES ($1, 'osv', 'GHSA-dup', '{}')`, cveB); err != nil {
		t.Fatalf("insert row: %v", err)
	}
	mustIngest(t, s, withPackage(cveB, "GHSA-dup", "first"), "osv")

	if sourceCount(t, s, cveA, "osv", "GHSA-dup") != 0 {
		t.Error("the old row is still present")
	}
	if n := countRows(t, s, "cve_affected_packages", cveB); n != 1 {
		t.Errorf("CVE-B has %d package rows, want 1 from the upserted row", n)
	}
}

func TestIngest_FeedWithCVESourceIDDoesNotMove(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	const cve = "CVE-2026-30010"
	for range 2 {
		mustIngest(t, s, feed.CanonicalPatch{CVEID: cve, SourceID: cve, Status: "Analyzed"}, "nvd")
	}
	if sourceCount(t, s, cve, "nvd", cve) != 1 {
		t.Error("want exactly one row")
	}
}

// TestIngest_TakesSourceLockBeforeCVELock holds the advisory's lock and confirms a
// merge waits on it before taking any CVE lock.
func TestIngest_TakesSourceLockBeforeCVELock(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	const cve, advisory = "CVE-2026-30011", "GHSA-locked"
	sourceKey := merge.SourceAdvisoryKey("osv", advisory)
	cveKey := merge.CVEAdvisoryKey(cve)

	conn, err := s.DB().Conn(ctx)
	if err != nil {
		t.Fatalf("conn: %v", err)
	}
	defer conn.Close() //nolint:errcheck // test connection
	if _, err := conn.ExecContext(ctx, "SELECT pg_advisory_lock($1)", sourceKey); err != nil {
		t.Fatalf("hold source lock: %v", err)
	}

	done := make(chan error, 1)
	go func() { done <- merge.Ingest(ctx, s.Store, withPackage(cve, advisory, "locked"), "osv") }()

	lockRows := func(key int64, granted bool) int {
		t.Helper()
		var n int
		if err := s.DB().QueryRowContext(ctx, `SELECT count(*) FROM pg_locks
			WHERE locktype = 'advisory' AND objsubid = 1 AND granted = $1
			  AND classid::bigint = $2 AND objid::bigint = $3
			  AND database = (SELECT oid FROM pg_database WHERE datname = current_database())`,
			granted, int64(uint64(key)>>32), int64(uint64(key)&0xffffffff)).Scan(&n); err != nil { //nolint:gosec // G115: lock key bits
			t.Fatalf("read pg_locks: %v", err)
		}
		return n
	}

	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	for lockRows(sourceKey, false) == 0 {
		select {
		case <-ctx.Done():
			t.Fatal("the merge never waited on the source lock")
		case <-ticker.C:
		}
	}
	if n := lockRows(cveKey, true); n != 0 {
		t.Errorf("%d CVE locks granted while waiting on the source lock", n)
	}

	if _, err := conn.ExecContext(ctx, "SELECT pg_advisory_unlock($1)", sourceKey); err != nil {
		t.Fatalf("release source lock: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatalf("Ingest: %v", err)
	}
	if sourceCount(t, s, cve, "osv", advisory) != 1 {
		t.Error("the row was not written after the lock was released")
	}
}

// feedLockOrder returns two organizations in the order a rename takes their alert event
// feed locks: by the lock key, a hash of the organization's ID.
func feedLockOrder(t *testing.T, ctx context.Context, s *testutil.TestDB, a, b uuid.UUID) (first, second uuid.UUID) {
	t.Helper()
	var inOrder bool
	if err := s.DB().QueryRowContext(ctx,
		`SELECT (hashtext($1::uuid::text), $1::uuid) < (hashtext($2::uuid::text), $2::uuid)`, a, b).Scan(&inOrder); err != nil {
		t.Fatalf("compare feed lock keys: %v", err)
	}
	if inOrder {
		return a, b
	}
	return b, a
}

// alertEventCVEs returns the CVE IDs of the rule's alert events, sorted.
func alertEventCVEs(t *testing.T, ctx context.Context, s *testutil.TestDB, ruleID uuid.UUID) []string {
	t.Helper()
	var ids []string
	if err := s.DB().QueryRowContext(ctx,
		`SELECT array_agg(cve_id ORDER BY cve_id) FROM alert_events WHERE rule_id = $1`, ruleID).Scan(pq.Array(&ids)); err != nil {
		t.Fatalf("read alert events: %v", err)
	}
	return ids
}

// TestIngest_RenamesWithLateOrgDoNotDeadlock runs two renames at once. The first has
// moved the events of the organization whose feed lock comes second when an event of the
// organization whose lock comes first is recorded under its old ID. The second rename
// then holds the first lock and waits for the second. The first rename still needs the
// first lock: it must not wait for it while it holds the second. Both renames commit, and
// every event is under its new ID.
func TestIngest_RenamesWithLateOrgDoNotDeadlock(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	const native1, cve1 = "GHSA-late-org-1", "CVE-2026-30031"
	const native2, cve2 = "GHSA-late-org-2", "CVE-2026-30032"
	for _, native := range []string{native1, native2} {
		mustIngest(t, s, withPackage(native, native, "late-org"), "osv")
	}
	orgA, orgB := s.MustCreateOrg(t, ctx, "LateOrgA"), s.MustCreateOrg(t, ctx, "LateOrgB")
	first, second := feedLockOrder(t, ctx, s, orgA.ID, orgB.ID)
	firstRule := s.MustCreateAlertRule(t, ctx, first, "LateOrgFirst").ID
	secondRule := s.MustCreateAlertRule(t, ctx, second, "LateOrgSecond").ID
	record := func(orgID, ruleID uuid.UUID, cveID string) {
		t.Helper()
		if _, _, err := s.RecordAlertEvent(ctx, orgID, ruleID, cveID, "h", testutil.FirePayload(cveID), nil); err != nil {
			t.Fatalf("RecordAlertEvent %s: %v", cveID, err)
		}
	}
	record(second, secondRule, native1)
	record(first, firstRule, native2)
	record(second, secondRule, native2)

	// The gate stops a statement that moves an event to another CVE, with the feed locks
	// it holds, until the test releases it.
	const gateKey = 7340061
	for _, ddl := range []string{
		fmt.Sprintf(`CREATE FUNCTION test_rename_gate() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			PERFORM pg_advisory_xact_lock_shared(%d);
			RETURN NULL;
		END
		$$`, gateKey),
		`CREATE TRIGGER test_rename_gate AFTER UPDATE ON alert_events FOR EACH ROW
		WHEN (OLD.cve_id IS DISTINCT FROM NEW.cve_id) EXECUTE FUNCTION test_rename_gate()`,
	} {
		if _, err := s.DB().ExecContext(ctx, ddl); err != nil {
			t.Fatalf("create gate: %v", err)
		}
	}
	gate, err := s.DB().BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin gate: %v", err)
	}
	defer func() { _ = gate.Rollback() }()
	if _, err := gate.ExecContext(ctx, "SELECT pg_advisory_xact_lock($1)", gateKey); err != nil {
		t.Fatalf("hold gate: %v", err)
	}

	rename := func(native, cveID string) (<-chan error, <-chan struct{}) {
		res, done := make(chan error, 1), make(chan struct{})
		go func() {
			defer close(done)
			res <- merge.Ingest(ctx, s.Store, withPackage(cveID, native, "late-org"), "osv")
		}()
		return res, done
	}
	res1, done1 := rename(native1, cve1)
	s.WaitForLockWait(t, ctx, "UPDATE alert_events a SET cve_id", done1)
	record(first, firstRule, native1)
	res2, done2 := rename(native2, cve2)
	s.WaitForLockWait(t, ctx, "LockAlertEventFeed", done2)
	if err := gate.Commit(); err != nil {
		t.Fatalf("release gate: %v", err)
	}

	if err := <-res1; err != nil {
		t.Errorf("rename of %s: %v", native1, err)
	}
	if err := <-res2; err != nil {
		t.Errorf("rename of %s: %v", native2, err)
	}
	for _, rule := range []uuid.UUID{firstRule, secondRule} {
		if got, want := alertEventCVEs(t, ctx, s, rule), []string{cve1, cve2}; !slices.Equal(got, want) {
			t.Errorf("rule %s has events for %v, want %v", rule, got, want)
		}
	}
}

// TestIngest_RenameWaitsForResolve renames a CVE while a resolve of its alert event has
// written the resolution delivery and not committed. The rename waits for the
// organization's feed lock, which both take before any event row, so they do not deadlock.
// The event is resolved and moves to the new ID, and its channel has one resolution, for
// the ID the CVE had at the resolve.
func TestIngest_RenameWaitsForResolve(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	const native, cveID = "GHSA-rename-resolve", "CVE-2026-30041"
	mustIngest(t, s, withPackage(native, native, "rename-resolve"), "osv")
	org := s.MustCreateOrg(t, ctx, "RenameResolveOrg").ID
	rule := s.MustCreateAlertRule(t, ctx, org, "RenameResolveRule").ID
	if err := s.SetAlertRuleStatus(ctx, org, rule, "active"); err != nil {
		t.Fatalf("activate rule: %v", err)
	}
	channel, err := s.CreateNotificationChannel(ctx, org, uuid.New(), "RenameResolveChan", "webhook",
		json.RawMessage(`{"url":"https://example.com/hook"}`), []byte("unused: nothing is sent"))
	if err != nil {
		t.Fatalf("create channel: %v", err)
	}
	if _, err := s.BindChannelToRule(ctx, rule, channel.ID, org); err != nil {
		t.Fatalf("bind channel: %v", err)
	}
	if _, _, err := s.RecordAlertEvent(ctx, org, rule, native, "h", testutil.FirePayload(native), nil); err != nil {
		t.Fatalf("RecordAlertEvent: %v", err)
	}

	const gateKey = 7340062
	for _, ddl := range []string{
		fmt.Sprintf(`CREATE FUNCTION test_resolution_gate() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			PERFORM pg_advisory_xact_lock_shared(%d);
			RETURN NULL;
		END
		$$`, gateKey),
		`CREATE TRIGGER test_resolution_gate AFTER INSERT ON notification_deliveries
		FOR EACH ROW EXECUTE FUNCTION test_resolution_gate()`,
	} {
		if _, err := s.DB().ExecContext(ctx, ddl); err != nil {
			t.Fatalf("create gate: %v", err)
		}
	}
	gate, err := s.DB().BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin gate: %v", err)
	}
	defer func() { _ = gate.Rollback() }()
	if _, err := gate.ExecContext(ctx, "SELECT pg_advisory_xact_lock($1)", gateKey); err != nil {
		t.Fatalf("hold gate: %v", err)
	}

	start := func(call func() error) (<-chan error, <-chan struct{}) {
		res, done := make(chan error, 1), make(chan struct{})
		go func() {
			defer close(done)
			res <- call()
		}()
		return res, done
	}
	resolved, resolveDone := start(func() error {
		_, err := s.ResolveAlertEvent(ctx, rule, org, native,
			&store.ResolutionDelivery{Payload: testutil.FirePayload(native), DebounceSeconds: 300}, nil)
		return err
	})
	s.WaitForLockWait(t, ctx, "INSERT INTO notification_deliveries", resolveDone)
	renamed, renameDone := start(func() error {
		return merge.Ingest(ctx, s.Store, withPackage(cveID, native, "rename-resolve"), "osv")
	})
	s.WaitForLockWait(t, ctx, "LockAlertEventFeed", renameDone)
	if err := gate.Commit(); err != nil {
		t.Fatalf("release gate: %v", err)
	}

	if err := <-resolved; err != nil {
		t.Errorf("ResolveAlertEvent: %v", err)
	}
	if err := <-renamed; err != nil {
		t.Errorf("rename: %v", err)
	}
	if got, want := alertEventCVEs(t, ctx, s, rule), []string{cveID}; !slices.Equal(got, want) {
		t.Errorf("events after the rename are for %v, want %v", got, want)
	}
	if open, err := s.GetOpenAlertEvents(ctx, rule, org, []string{cveID}); err != nil || len(open) != 0 {
		t.Errorf("open events after the rename: %v, err %v; want none", open, err)
	}
	var sent string
	if err := s.DB().QueryRowContext(ctx, `
		SELECT string_agg(e->>'cve_id', ',') FROM notification_deliveries, jsonb_array_elements(payload) e
		WHERE rule_id = $1 AND channel_id = $2 AND kind = 'resolution'`, rule, channel.ID).Scan(&sent); err != nil {
		t.Fatalf("read resolution entries: %v", err)
	}
	if sent != native {
		t.Errorf("resolution entries for %q, want one for %s", sent, native)
	}
}

// TestIngest_RenameTakesAnEventBeingRecorded renames a CVE while an alert event under its old
// ID is recorded and not committed, by an organization that has no other event for the CVE.
// The record holds the CVE's row. The rename waits for it and then moves the event too: left
// under an ID that is not in cves, the event could never resolve.
func TestIngest_RenameTakesAnEventBeingRecorded(t *testing.T) {
	t.Parallel()
	for _, otherOrgHasEvent := range []bool{false, true} {
		t.Run(fmt.Sprintf("otherOrgHasEvent=%v", otherOrgHasEvent), func(t *testing.T) {
			t.Parallel()
			s := testutil.NewTestDB(t)
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			const native, cveID = "GHSA-rename-record", "CVE-2026-30051"
			mustIngest(t, s, withPackage(native, native, "rename-record"), "osv")
			if otherOrgHasEvent {
				org := s.MustCreateOrg(t, ctx, "RenameRecordOther").ID
				rule := s.MustCreateAlertRule(t, ctx, org, "RenameRecordOther").ID
				if _, _, err := s.RecordAlertEvent(ctx, org, rule, native, "h", testutil.FirePayload(native), nil); err != nil {
					t.Fatalf("RecordAlertEvent: %v", err)
				}
			}
			org := s.MustCreateOrg(t, ctx, "RenameRecordOrg").ID
			rule := s.MustCreateAlertRule(t, ctx, org, "RenameRecordRule")

			renamed, renameDone := make(chan error, 1), make(chan struct{})
			recheck := &store.AlertRecheck{Rule: rule, Match: func(context.Context, *sql.Tx, []string, bool) ([]store.AlertEventMatch, error) {
				go func() {
					defer close(renameDone)
					renamed <- merge.Ingest(ctx, s.Store, withPackage(cveID, native, "rename-record"), "osv")
				}()
				s.WaitForLockWait(t, ctx, "cves", renameDone)
				return []store.AlertEventMatch{{CVEID: native, MaterialHash: "h", Payload: testutil.FirePayload(native)}}, nil
			}}
			if id, _, err := s.RecordAlertEvent(ctx, org, rule.ID, native, "h", nil, recheck); err != nil || id == uuid.Nil {
				t.Fatalf("RecordAlertEvent = %v, %v; want an event", id, err)
			}
			if err := <-renamed; err != nil {
				t.Fatalf("rename: %v", err)
			}
			if got, want := alertEventCVEs(t, ctx, s, rule.ID), []string{cveID}; !slices.Equal(got, want) {
				t.Errorf("events after the rename are for %v, want %v", got, want)
			}
		})
	}
}

// TestIngest_Rename_EPSSBelongsToTheID: EPSS scores CVE IDs, so a renamed record does not
// keep the score of its former ID. It takes the score staged for its own ID, or none.
func TestIngest_Rename_EPSSBelongsToTheID(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	stage := func(cveID string, score float64) {
		t.Helper()
		if _, err := s.DB().ExecContext(ctx, "INSERT INTO epss_staging (cve_id, epss_score, as_of_date) VALUES ($1, $2, CURRENT_DATE)", cveID, score); err != nil {
			t.Fatalf("stage EPSS for %s: %v", cveID, err)
		}
	}
	for i, tt := range []struct {
		name        string
		stagedOldID bool // the former ID has a staged score too
		stagedNewID bool
	}{
		{"no score for the CVE ID", false, false},
		{"score staged for the CVE ID", false, true},
		{"scores staged for both IDs", true, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			oldID, newID, advisory := fmt.Sprintf("CVE-2026-3010%d", i), fmt.Sprintf("CVE-2026-3020%d", i), fmt.Sprintf("GHSA-epss-%d", i)
			stage(oldID, 0.9)
			mustIngest(t, s, withPackage(oldID, advisory, "scored"), "osv")
			if before := s.MustGetCVE(t, ctx, oldID); before.EpssScore.Float64 != 0.9 || !before.DateEpssUpdated.Valid {
				t.Fatalf("score before the rename = %v at %v, want 0.9", before.EpssScore, before.DateEpssUpdated)
			}
			if tt.stagedOldID {
				stage(oldID, 0.8)
			}
			if tt.stagedNewID {
				stage(newID, 0.2)
			}
			mustIngest(t, s, withPackage(newID, advisory, "scored"), "osv")

			after := s.MustGetCVE(t, ctx, newID)
			if after.EpssScore.Valid != tt.stagedNewID || after.DateEpssUpdated.Valid != tt.stagedNewID {
				t.Errorf("score after the rename = %v at %v, want set = %v", after.EpssScore, after.DateEpssUpdated, tt.stagedNewID)
			}
			if tt.stagedNewID && after.EpssScore.Float64 != 0.2 {
				t.Errorf("score after the rename = %v, want the CVE ID's own 0.2", after.EpssScore.Float64)
			}
		})
	}
}
