// ABOUTME: Integration tests for store/alert_rule.go -- alert rule, run, and event CRUD.
// ABOUTME: Uses testutil.NewTestDB; each test runs in its own container (t.Parallel).
package store_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/scarson/cvert-ops/internal/feed"
	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
	"github.com/stretchr/testify/assert"
)

// tests

func TestCreateAndGetAlertRule(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "AROrg1")

	r, err := s.CreateAlertRule(ctx, org.ID, store.CreateAlertRuleParams{
		Name:             "Critical CVEs",
		Logic:            "and",
		Conditions:       json.RawMessage(`[{"field":"severity","operator":"eq","value":"critical"}]`),
		HasEpssCondition: false,
		IsEpssOnly:       false,
		Status:           "draft",
	})
	if err != nil {
		t.Fatalf("CreateAlertRule: %v", err)
	}
	if r.Name != "Critical CVEs" {
		t.Errorf("Name = %q, want Critical CVEs", r.Name)
	}
	if r.Status != "draft" {
		t.Errorf("Status = %q, want draft", r.Status)
	}

	got, err := s.GetAlertRule(ctx, org.ID, r.ID)
	if err != nil {
		t.Fatalf("GetAlertRule: %v", err)
	}
	if got == nil {
		t.Fatal("GetAlertRule returned nil for existing rule")
	}
	if got.ID != r.ID {
		t.Errorf("ID mismatch: got %v, want %v", got.ID, r.ID)
	}
}

func TestGetAlertRule_WrongOrgReturnsNil(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org1 := s.MustCreateOrg(t, ctx, "AROrg2a")
	org2 := s.MustCreateOrg(t, ctx, "AROrg2b")
	r := s.MustCreateAlertRule(t, ctx, org1.ID, "Rule A")

	got, err := s.GetAlertRule(ctx, org2.ID, r.ID)
	if err != nil {
		t.Fatalf("GetAlertRule(wrong org): %v", err)
	}
	if got != nil {
		t.Error("GetAlertRule with wrong org should return nil")
	}
}

func TestUpdateAlertRule(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "AROrg3")
	r := s.MustCreateAlertRule(t, ctx, org.ID, "Original")

	_, updated, err := s.UpdateAlertRule(ctx, org.ID, r.ID, func(rule *store.AlertRuleRow) error {
		rule.Name = "Updated"
		rule.Logic = "or"
		rule.Conditions = json.RawMessage(`[{"field":"in_cisa_kev","operator":"eq","value":true}]`)
		rule.Status = "activating"
		return nil
	})
	if err != nil {
		t.Fatalf("UpdateAlertRule: %v", err)
	}
	if updated == nil {
		t.Fatal("UpdateAlertRule returned nil")
	}
	if updated.Name != "Updated" {
		t.Errorf("Name = %q, want Updated", updated.Name)
	}
	if updated.Logic != "or" {
		t.Errorf("Logic = %q, want or", updated.Logic)
	}
}

func TestSoftDeleteAlertRule(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "AROrg4")
	r := s.MustCreateAlertRule(t, ctx, org.ID, "DeleteMe")

	if err := s.SoftDeleteAlertRule(ctx, org.ID, r.ID); err != nil {
		t.Fatalf("SoftDeleteAlertRule: %v", err)
	}

	got, err := s.GetAlertRule(ctx, org.ID, r.ID)
	if err != nil {
		t.Fatalf("GetAlertRule(deleted): %v", err)
	}
	if got != nil {
		t.Error("GetAlertRule should return nil for soft-deleted rule")
	}
}

func TestSetAlertRuleStatus(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "AROrg5")
	r := s.MustCreateAlertRule(t, ctx, org.ID, "StatusRule")

	if err := s.SetAlertRuleStatus(ctx, org.ID, r.ID, "active"); err != nil {
		t.Fatalf("SetAlertRuleStatus: %v", err)
	}

	got, err := s.GetAlertRule(ctx, org.ID, r.ID)
	if err != nil {
		t.Fatalf("GetAlertRule(after status change): %v", err)
	}
	if got == nil {
		t.Fatal("GetAlertRule returned nil after status change")
	}
	if got.Status != "active" {
		t.Errorf("Status = %q, want active", got.Status)
	}
}

func TestRecordAlertEvent_DeduplicatesOnConflict(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "AROrg6")
	r := s.MustCreateAlertRule(t, ctx, org.ID, "DedupeRule")

	// First record returns a new ID.
	id1, _, err := s.RecordAlertEvent(ctx, org.ID, r.ID, "CVE-2024-0001", "hash1", testutil.FirePayload("CVE-2024-0001"), nil)
	if err != nil {
		t.Fatalf("RecordAlertEvent (first): %v", err)
	}
	if id1 == uuid.Nil {
		t.Error("first record should return a non-nil UUID")
	}

	// Second record with same (org, rule, cve, hash) finds the event open and returns zero UUID.
	id2, _, err := s.RecordAlertEvent(ctx, org.ID, r.ID, "CVE-2024-0001", "hash1", testutil.FirePayload("CVE-2024-0001"), nil)
	if err != nil {
		t.Fatalf("RecordAlertEvent (duplicate): %v", err)
	}
	if id2 != uuid.Nil {
		t.Errorf("duplicate record should return uuid.Nil, got %v", id2)
	}
}

func TestRecordAlertEvent_Reopen(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "ARReopen")
	r := s.MustCreateAlertRule(t, ctx, org.ID, "ReopenRule")
	const cveID, hash = "CVE-2024-0200", "reopen-hash"

	// A fire while the org is suspended, so the event is recorded with delivery suppressed.
	eventID := mustRecordMatch(t, ctx, s, org.ID, r.ID, cveID, hash, true)

	getEvent := func() alertEventState {
		t.Helper()
		return readAlertEventState(t, s, eventID)
	}
	if id := mustRecordMatch(t, ctx, s, org.ID, r.ID, cveID, hash, false); id != uuid.Nil {
		t.Errorf("record of an open event returned %v, want uuid.Nil", id)
	}
	if e := getEvent(); e.TimesFired != 1 || !e.SuppressDelivery {
		t.Errorf("open event changed: times_fired=%d suppress_delivery=%v", e.TimesFired, e.SuppressDelivery)
	}

	if _, err := s.ResolveAlertEvent(ctx, r.ID, org.ID, cveID, nil, nil); err != nil {
		t.Fatalf("ResolveAlertEvent: %v", err)
	}
	// Moves the fire times back, so the reopen's last_fired_at is compared with a time
	// no clock reading of this test can equal.
	backdateAlertEvent(t, s, eventID, time.Hour)

	resolved := getEvent()
	if id := mustRecordMatch(t, ctx, s, org.ID, r.ID, cveID, "other-hash", false); id == uuid.Nil || id == eventID {
		t.Errorf("record at another material_hash returned %v, want a new event ID other than %v", id, eventID)
	}
	if e := getEvent(); !e.equal(resolved) {
		t.Errorf("record at another material_hash changed the event: before %+v, after %+v", resolved, e)
	}

	if id := mustRecordMatch(t, ctx, s, org.ID, r.ID, cveID, hash, false); id != eventID {
		t.Errorf("reopen returned %v, want %v", id, eventID)
	}
	e := getEvent()
	if !e.LastMatchState {
		t.Error("last_match_state = false after reopen, want true")
	}
	if e.SuppressDelivery {
		t.Error("suppress_delivery = true after a delivered reopen, want false")
	}
	if e.TimesFired != 2 {
		t.Errorf("times_fired = %d, want 2", e.TimesFired)
	}
	if !e.LastFiredAt.After(e.FirstFiredAt) {
		t.Errorf("last_fired_at = %v, want after first_fired_at %v", e.LastFiredAt, e.FirstFiredAt)
	}

	if id := mustRecordMatch(t, ctx, s, org.ID, r.ID, cveID, hash, false); id != uuid.Nil {
		t.Errorf("second reopen returned %v, want uuid.Nil", id)
	}
	if e := getEvent(); e.TimesFired != 2 {
		t.Errorf("times_fired after second reopen = %d, want 2", e.TimesFired)
	}
}

// recordedFire is what recording one match reported.
type recordedFire struct {
	// ID is the event ID when the call inserted or reopened the event, and uuid.Nil
	// otherwise.
	ID uuid.UUID
	// Suppressed reports that the org was suspended when the fire was recorded.
	Suppressed bool
}

// recordMatch records that ruleID matched cveID at hash, as the evaluator's per-event
// path does. The caller is eligible to fan out when the result has an ID and is not
// suppressed.
func recordMatch(ctx context.Context, s *testutil.TestDB, orgID, ruleID uuid.UUID, cveID, hash string) (recordedFire, error) {
	id, suppressed, err := s.RecordAlertEvent(ctx, orgID, ruleID, cveID, hash, testutil.FirePayload(cveID), nil)
	return recordedFire{ID: id, Suppressed: suppressed}, err
}

// mustRecordMatch is recordMatch for the test goroutine, returning the event ID: it fails
// the test on an error. With suspendForWrite set, the org is suspended for the write and
// unsuspended after it, so the fire is recorded with delivery suppressed, and the test
// fails unless the call reports it suppressed.
func mustRecordMatch(t *testing.T, ctx context.Context, s *testutil.TestDB, orgID, ruleID uuid.UUID, cveID, hash string, suspendForWrite bool) uuid.UUID {
	t.Helper()
	if suspendForWrite {
		s.SetOrgSuspended(t, ctx, orgID, true)
		defer s.SetOrgSuspended(t, ctx, orgID, false)
	}
	fire, err := recordMatch(ctx, s, orgID, ruleID, cveID, hash)
	if err != nil {
		t.Fatalf("record match %s/%s: %v", cveID, hash, err)
	}
	if suspendForWrite && !fire.Suppressed {
		t.Fatalf("record match %s/%s while the org is suspended reported delivery enabled", cveID, hash)
	}
	return fire.ID
}

// callResult is what one call started by startHeldCall returned.
type callResult[T any] struct {
	val T
	err error
}

// startHeldCall runs call in a goroutine with a 30-second deadline, for a test that holds
// a lock the call will wait on. It returns a channel that receives the result and one
// that is closed when the call returns. Its cleanup calls release, which must free the
// held lock, and then waits for the call, so a failing test leaves no statement running;
// registered after mustBegin, it runs before mustBegin's rollback.
func startHeldCall[T any](t *testing.T, ctx context.Context, release func(), call func(context.Context) (T, error)) (<-chan callResult[T], <-chan struct{}) {
	t.Helper()
	callCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	res := make(chan callResult[T], 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer cancel()
		val, err := call(callCtx)
		res <- callResult[T]{val, err}
	}()
	t.Cleanup(func() {
		release()
		<-done
	})
	return res, done
}

// startRecordMatch runs recordMatch with startHeldCall. The result's val is what
// recordMatch returned.
func startRecordMatch(t *testing.T, ctx context.Context, s *testutil.TestDB, release func(), orgID, ruleID uuid.UUID, cveID, hash string) (<-chan callResult[recordedFire], <-chan struct{}) {
	t.Helper()
	return startHeldCall(t, ctx, release, func(ctx context.Context) (recordedFire, error) {
		return recordMatch(ctx, s, orgID, ruleID, cveID, hash)
	})
}

// mustSeedResolvedEvent records a match for a new key, with the org suspended for the
// write when suspendForWrite is set, and resolves it while the org is active, returning
// the event's ID.
func mustSeedResolvedEvent(t *testing.T, ctx context.Context, s *testutil.TestDB, orgID, ruleID uuid.UUID, cveID, hash string, suspendForWrite bool) uuid.UUID {
	t.Helper()
	id := mustRecordMatch(t, ctx, s, orgID, ruleID, cveID, hash, suspendForWrite)
	if id == uuid.Nil {
		t.Fatalf("seed %s/%s: record returned uuid.Nil for a new key", cveID, hash)
	}
	if _, err := s.ResolveAlertEvent(ctx, ruleID, orgID, cveID, nil, nil); err != nil {
		t.Fatalf("seed %s/%s: ResolveAlertEvent: %v", cveID, hash, err)
	}
	return id
}

// alertEventState is the part of an alert event that recording a match decides.
type alertEventState struct {
	LastMatchState   bool
	SuppressDelivery bool
	TimesFired       int32
	FirstFiredAt     time.Time
	LastFiredAt      time.Time
	FeedSeq          int64
}

func (a alertEventState) equal(b alertEventState) bool {
	return a.LastMatchState == b.LastMatchState && a.SuppressDelivery == b.SuppressDelivery &&
		a.TimesFired == b.TimesFired && a.FirstFiredAt.Equal(b.FirstFiredAt) &&
		a.LastFiredAt.Equal(b.LastFiredAt) && a.FeedSeq == b.FeedSeq
}

// readAlertEventState reads the event with the given ID, failing the test if it is gone.
func readAlertEventState(t *testing.T, s *testutil.TestDB, id uuid.UUID) alertEventState {
	t.Helper()
	var e alertEventState
	if err := s.DB().QueryRowContext(context.Background(), `
		SELECT last_match_state, suppress_delivery, times_fired, first_fired_at, last_fired_at, feed_seq
		FROM alert_events WHERE id = $1`, id).Scan(
		&e.LastMatchState, &e.SuppressDelivery, &e.TimesFired, &e.FirstFiredAt, &e.LastFiredAt, &e.FeedSeq,
	); err != nil {
		t.Fatalf("read alert event %s: %v", id, err)
	}
	return e
}

// backdateAlertEvent moves an event's fire times back by age, so a later fire is compared
// with a time no clock reading of this test can equal.
func backdateAlertEvent(t *testing.T, s *testutil.TestDB, id uuid.UUID, age time.Duration) {
	t.Helper()
	if _, err := s.DB().ExecContext(context.Background(), `
		UPDATE alert_events
		SET first_fired_at = first_fired_at - make_interval(secs => $2),
		    last_fired_at  = last_fired_at - make_interval(secs => $2)
		WHERE id = $1`, id, age.Seconds()); err != nil {
		t.Fatalf("backdate alert event %s: %v", id, err)
	}
}

// TestRecordAlertEvent_NewKeyInsertsEvent records a match for a key with no event, with
// delivery suppressed and not.
func TestRecordAlertEvent_NewKeyInsertsEvent(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	org := s.MustCreateOrg(t, ctx, "RecordNewOrg")
	r := s.MustCreateAlertRule(t, ctx, org.ID, "RecordNewRule")

	for i, suppress := range []bool{false, true} {
		cveID := fmt.Sprintf("CVE-2024-%04d", 8100+i)
		id := mustRecordMatch(t, ctx, s, org.ID, r.ID, cveID, "h", suppress)
		if id == uuid.Nil {
			t.Fatalf("record of a new key (suppress %v) returned uuid.Nil", suppress)
		}
		e := readAlertEventState(t, s, id)
		if !e.LastMatchState || e.TimesFired != 1 || e.SuppressDelivery != suppress || !e.FirstFiredAt.Equal(e.LastFiredAt) {
			t.Errorf("new event (suppress %v) = %+v, want open, fired once, suppress_delivery %v, first_fired_at = last_fired_at",
				suppress, e, suppress)
		}
	}
}

// TestRecordAlertEvent_OpenEventUnchanged records a match for a key whose event is
// already open: nothing changes and no caller is told to fan out.
func TestRecordAlertEvent_OpenEventUnchanged(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	org := s.MustCreateOrg(t, ctx, "RecordOpenOrg")
	r := s.MustCreateAlertRule(t, ctx, org.ID, "RecordOpenRule")
	const cveID = "CVE-2024-8110"

	id := mustRecordMatch(t, ctx, s, org.ID, r.ID, cveID, "h", true)
	before := readAlertEventState(t, s, id)

	if got := mustRecordMatch(t, ctx, s, org.ID, r.ID, cveID, "h", false); got != uuid.Nil {
		t.Errorf("record of an open event returned %v, want uuid.Nil", got)
	}
	if after := readAlertEventState(t, s, id); !after.equal(before) {
		t.Errorf("open event changed: before %+v, after %+v", before, after)
	}
}

// TestRecordAlertEvent_ResolvedEventReopens records a match for a key whose event is
// resolved, once with delivery and once suppressed, so the stored flag is replaced by
// each value in turn.
func TestRecordAlertEvent_ResolvedEventReopens(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	org := s.MustCreateOrg(t, ctx, "RecordReopenOrg")
	r := s.MustCreateAlertRule(t, ctx, org.ID, "RecordReopenRule")
	const cveID = "CVE-2024-8120"

	id := mustRecordMatch(t, ctx, s, org.ID, r.ID, cveID, "h", true)
	for _, suppress := range []bool{false, true} {
		if _, err := s.ResolveAlertEvent(ctx, r.ID, org.ID, cveID, nil, nil); err != nil {
			t.Fatalf("ResolveAlertEvent: %v", err)
		}
		backdateAlertEvent(t, s, id, time.Hour)
		before := readAlertEventState(t, s, id)

		if got := mustRecordMatch(t, ctx, s, org.ID, r.ID, cveID, "h", suppress); got != id {
			t.Fatalf("record of a resolved event (suppress %v) returned %v, want %v", suppress, got, id)
		}
		after := readAlertEventState(t, s, id)
		if !after.LastMatchState {
			t.Errorf("suppress %v: last_match_state = false after reopen, want true", suppress)
		}
		if after.TimesFired != before.TimesFired+1 {
			t.Errorf("suppress %v: times_fired = %d, want %d", suppress, after.TimesFired, before.TimesFired+1)
		}
		if !after.LastFiredAt.After(before.LastFiredAt) {
			t.Errorf("suppress %v: last_fired_at = %v, want after the backdated %v", suppress, after.LastFiredAt, before.LastFiredAt)
		}
		if !after.FirstFiredAt.Equal(before.FirstFiredAt) {
			t.Errorf("suppress %v: first_fired_at = %v, want it kept at %v", suppress, after.FirstFiredAt, before.FirstFiredAt)
		}
		if after.FeedSeq <= before.FeedSeq {
			t.Errorf("suppress %v: feed_seq = %d, want greater than %d", suppress, after.FeedSeq, before.FeedSeq)
		}
		if after.SuppressDelivery != suppress {
			t.Errorf("suppress_delivery = %v after a reopen with %v, want it replaced", after.SuppressDelivery, suppress)
		}
	}
}

// TestRecordAlertEvent_OtherHashInsertsSecondEvent records a match at a new material_hash
// for a CVE whose event is open: a second event is inserted and the first is untouched.
func TestRecordAlertEvent_OtherHashInsertsSecondEvent(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	org := s.MustCreateOrg(t, ctx, "RecordOtherHashOrg")
	r := s.MustCreateAlertRule(t, ctx, org.ID, "RecordOtherHashRule")
	const cveID = "CVE-2024-8130"

	first := mustRecordMatch(t, ctx, s, org.ID, r.ID, cveID, "hashA", false)
	before := readAlertEventState(t, s, first)

	second := mustRecordMatch(t, ctx, s, org.ID, r.ID, cveID, "hashB", false)
	if second == uuid.Nil || second == first {
		t.Fatalf("record at another hash returned %v, want a new event ID other than %v", second, first)
	}
	if after := readAlertEventState(t, s, first); !after.equal(before) {
		t.Errorf("original event changed: before %+v, after %+v", before, after)
	}
}

// TestRecordAlertEvent_OneConcurrentCallerGetsID holds the org's feed lock, starts eight
// callers recording the same resolved key, and releases the lock once at least two of
// them wait on it. Exactly one reopens the event and gets its ID.
func TestRecordAlertEvent_OneConcurrentCallerGetsID(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	org := s.MustCreateOrg(t, ctx, "RecordRaceOrg")
	r := s.MustCreateAlertRule(t, ctx, org.ID, "RecordRaceRule")
	const cveID = "CVE-2024-8140"

	id := mustSeedResolvedEvent(t, ctx, s, org.ID, r.ID, cveID, "h", false)
	before := readAlertEventState(t, s, id)

	holder := mustBegin(t, s.DB())
	mustExec(t, holder, lockFeedSQL, org.ID)

	const callers = 8
	release := func() { _ = holder.Rollback() }
	results := make([]<-chan callResult[recordedFire], callers)
	for i := range callers {
		results[i], _ = startRecordMatch(t, ctx, s, release, org.ID, r.ID, cveID, "h")
	}

	waitForFeedLockWaiters(t, s, org.ID, 2)
	mustCommit(t, holder)

	var winners, losers int
	for _, ch := range results {
		res := <-ch
		switch {
		case res.err != nil:
			t.Errorf("recordMatch: %v", res.err)
		case res.val.ID == id:
			winners++
		case res.val.ID == uuid.Nil:
			losers++
		default:
			t.Errorf("recordMatch returned %v, want %v or uuid.Nil", res.val.ID, id)
		}
	}
	if winners != 1 || losers != callers-1 {
		t.Errorf("callers given the ID = %d, given uuid.Nil = %d; want 1 and %d", winners, losers, callers-1)
	}
	if after := readAlertEventState(t, s, id); after.TimesFired != before.TimesFired+1 || !after.LastMatchState {
		t.Errorf("event after the race = %+v, want open with times_fired %d", after, before.TimesFired+1)
	}
}

// TestRecordAlertEvent_RecordResolveRecord records a new key, resolves it and records it
// again: both records report the same event.
func TestRecordAlertEvent_RecordResolveRecord(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	org := s.MustCreateOrg(t, ctx, "RecordCycleOrg")
	r := s.MustCreateAlertRule(t, ctx, org.ID, "RecordCycleRule")
	const cveID = "CVE-2024-8150"

	first := mustRecordMatch(t, ctx, s, org.ID, r.ID, cveID, "h", false)
	if _, err := s.ResolveAlertEvent(ctx, r.ID, org.ID, cveID, nil, nil); err != nil {
		t.Fatalf("ResolveAlertEvent: %v", err)
	}
	second := mustRecordMatch(t, ctx, s, org.ID, r.ID, cveID, "h", false)
	if first == uuid.Nil || second != first {
		t.Fatalf("records returned %v then %v, want the same event ID twice", first, second)
	}
	if e := readAlertEventState(t, s, first); e.TimesFired != 2 || !e.LastMatchState {
		t.Errorf("event = %+v, want open with times_fired 2", e)
	}
}

// TestRecordAlertEvent_WriterBeatsRetention reopens an expired, resolved event before
// retention runs: the reopen moves its last fire past the cutoff, so retention keeps it.
func TestRecordAlertEvent_WriterBeatsRetention(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	org := s.MustCreateOrg(t, ctx, "RecordBeforeRetentionOrg")
	r := s.MustCreateAlertRule(t, ctx, org.ID, "RecordBeforeRetentionRule")
	const cveID = "CVE-2024-8160"

	id := mustSeedResolvedEvent(t, ctx, s, org.ID, r.ID, cveID, "h", false)
	backdateAlertEvent(t, s, id, 400*24*time.Hour)

	if got := mustRecordMatch(t, ctx, s, org.ID, r.ID, cveID, "h", false); got != id {
		t.Fatalf("record of the expired event returned %v, want %v", got, id)
	}
	cutoff := time.Now().Add(-365 * 24 * time.Hour)
	n, err := s.CleanupAlertEvents(ctx, []uuid.UUID{org.ID}, cutoff, 100)
	if err != nil {
		t.Fatalf("CleanupAlertEvents: %v", err)
	}
	if n != 0 {
		t.Errorf("deleted = %d, want 0 (the event fired again after the cutoff)", n)
	}
	if e := readAlertEventState(t, s, id); !e.LastMatchState || e.TimesFired != 2 {
		t.Errorf("event after cleanup = %+v, want open with times_fired 2", e)
	}
}

// TestRecordAlertEvent_RetentionDeletesEventDuringRecord has retention delete an expired,
// resolved event while a match for it is being recorded. The retention transaction holds
// the event's row lock while the recording waits on it, then deletes the row and commits.
// The fire must not be lost: it is recorded as a new event.
func TestRecordAlertEvent_RetentionDeletesEventDuringRecord(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	org := s.MustCreateOrg(t, ctx, "RecordRetentionRaceOrg")
	r := s.MustCreateAlertRule(t, ctx, org.ID, "RecordRetentionRaceRule")
	const cveID = "CVE-2024-8170"
	ingestPatch(t, s, "nvd", feed.CanonicalPatch{CVEID: cveID})

	oldID := mustSeedResolvedEvent(t, ctx, s, org.ID, r.ID, cveID, "h", false)
	backdateAlertEvent(t, s, oldID, 400*24*time.Hour)

	retention := mustBegin(t, s.DB())
	mustExec(t, retention, "SET LOCAL app.bypass_rls = 'on'")
	mustExec(t, retention, `SELECT id FROM alert_events WHERE id = $1 FOR UPDATE`, oldID)

	res, done := startRecordMatch(t, ctx, s, func() { _ = retention.Rollback() }, org.ID, r.ID, cveID, "h")

	s.WaitForLockWait(t, ctx, "alert_events", done)
	mustExec(t, retention, `DELETE FROM alert_events WHERE id = $1`, oldID)
	mustCommit(t, retention)

	got := <-res
	if got.err != nil {
		t.Fatalf("recordMatch: %v", got.err)
	}
	if got.val.ID == uuid.Nil {
		t.Fatal("recordMatch returned uuid.Nil: the fire was lost when retention deleted the event")
	}
	if got.val.ID == oldID {
		t.Fatalf("recordMatch returned the deleted event's ID %v, want a new event", oldID)
	}
	if e := readAlertEventState(t, s, got.val.ID); e.TimesFired != 1 || !e.LastMatchState {
		t.Errorf("recorded event = %+v, want open with times_fired 1", e)
	}
}

// TestRecordAlertEvent_ReopenTimeIsRecordingStatementStart has a test trigger compare a
// reopen's last_fired_at with statement_timestamp() inside the recording statement. The
// recording transaction first waits for the org's feed lock, held by the test, so the
// transaction's start and the recording statement's start differ.
func TestRecordAlertEvent_ReopenTimeIsRecordingStatementStart(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	org := s.MustCreateOrg(t, ctx, "RecordReopenTimeOrg")
	r := s.MustCreateAlertRule(t, ctx, org.ID, "RecordReopenTimeRule")
	const cveID = "CVE-2024-8180"

	id := mustSeedResolvedEvent(t, ctx, s, org.ID, r.ID, cveID, "h", false)
	readReopenTimes := installReopenTimeProbe(t, ctx, s)

	holder := mustBegin(t, s.DB())
	mustExec(t, holder, lockFeedSQL, org.ID)

	res, done := startRecordMatch(t, ctx, s, func() { _ = holder.Rollback() }, org.ID, r.ID, cveID, "h")

	s.WaitForLockWait(t, ctx, "LockAlertEventFeed", done)
	mustCommit(t, holder)

	got := <-res
	if got.err != nil || got.val.ID != id {
		t.Fatalf("recordMatch: id %v, err %v; want %v, nil", got.val.ID, got.err, id)
	}
	if recorded := readReopenTimes(); len(recorded) != 1 || !recorded[0] {
		t.Errorf("reopens recorded = %v, want one whose last_fired_at is the recording statement's start", recorded)
	}
}

// installReopenTimeProbe adds a test trigger to alert_events that, for each update from
// resolved to open, records whether the new last_fired_at equals statement_timestamp(),
// the start of the statement making the update. It returns a function that reads the
// recorded comparisons in the order they were made. The test's cleanup drops the trigger.
func installReopenTimeProbe(t *testing.T, ctx context.Context, s *testutil.TestDB) func() []bool {
	t.Helper()
	for _, ddl := range []string{
		`CREATE TABLE test_reopen_times (seq bigserial PRIMARY KEY, at_statement_start boolean NOT NULL)`,
		`CREATE FUNCTION test_record_reopen_time() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			IF OLD.last_match_state = false AND NEW.last_match_state = true THEN
				INSERT INTO test_reopen_times (at_statement_start) VALUES (NEW.last_fired_at = statement_timestamp());
			END IF;
			RETURN NEW;
		END
		$$`,
		`CREATE TRIGGER test_reopen_time BEFORE UPDATE ON alert_events
		FOR EACH ROW EXECUTE FUNCTION test_record_reopen_time()`,
	} {
		if _, err := s.DB().ExecContext(ctx, ddl); err != nil {
			t.Fatalf("create reopen-time probe: %v", err)
		}
	}
	t.Cleanup(func() {
		for _, ddl := range []string{
			`DROP TRIGGER test_reopen_time ON alert_events`,
			`DROP FUNCTION test_record_reopen_time()`,
			`DROP TABLE test_reopen_times`,
		} {
			if _, err := s.DB().ExecContext(context.Background(), ddl); err != nil {
				t.Errorf("drop reopen-time probe: %v", err)
			}
		}
	})
	return func() []bool {
		t.Helper()
		rows, err := s.DB().QueryContext(ctx, `SELECT at_statement_start FROM test_reopen_times ORDER BY seq`)
		if err != nil {
			t.Fatalf("read reopen-time probe: %v", err)
		}
		defer rows.Close() //nolint:errcheck
		var recorded []bool
		for rows.Next() {
			var atStart bool
			if err := rows.Scan(&atStart); err != nil {
				t.Fatalf("scan reopen-time probe: %v", err)
			}
			recorded = append(recorded, atStart)
		}
		if err := rows.Err(); err != nil {
			t.Fatalf("iterate reopen-time probe: %v", err)
		}
		return recorded
	}
}

func TestResolveAlertEvent(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "AROrg7")
	r := s.MustCreateAlertRule(t, ctx, org.ID, "ResolveRule")

	if _, _, err := s.RecordAlertEvent(ctx, org.ID, r.ID, "CVE-2024-0002", "hash2", testutil.FirePayload("CVE-2024-0002"), nil); err != nil {
		t.Fatalf("setup: RecordAlertEvent: %v", err)
	}

	// Before resolving: the event is open, and listed only when its CVE is asked for.
	openBefore, err := s.GetOpenAlertEvents(ctx, r.ID, org.ID, []string{"CVE-2024-0001", "CVE-2024-0002"})
	if err != nil {
		t.Fatalf("GetOpenAlertEvents: %v", err)
	}
	if len(openBefore) != 1 || openBefore[0].CVEID != "CVE-2024-0002" || openBefore[0].MaterialHash != "hash2" {
		t.Errorf("open before = %+v, want CVE-2024-0002 at hash2", openBefore)
	}
	if other, err := s.GetOpenAlertEvents(ctx, r.ID, org.ID, []string{"CVE-2024-0001"}); err != nil || len(other) != 0 {
		t.Errorf("open events of another CVE = %+v, err %v; want none", other, err)
	}

	if _, err := s.ResolveAlertEvent(ctx, r.ID, org.ID, "CVE-2024-0002", nil, nil); err != nil {
		t.Fatalf("ResolveAlertEvent: %v", err)
	}

	openAfter, err := s.GetOpenAlertEvents(ctx, r.ID, org.ID, []string{"CVE-2024-0002"})
	if err != nil {
		t.Fatalf("GetOpenAlertEvents after resolve: %v", err)
	}
	if len(openAfter) != 0 {
		t.Errorf("open after = %+v, want none", openAfter)
	}
}

func TestResolveAlertEvent_ReportsNotifiableTransition(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	org := s.MustCreateOrg(t, ctx, "ResolveNotifyOrg")

	tests := []struct {
		name       string
		suppressed []bool // one alert_events row per entry, each with its own material_hash
		wantNotify bool
	}{
		{name: "delivered event", suppressed: []bool{false}, wantNotify: true},
		{name: "several delivered events for one CVE", suppressed: []bool{false, false}, wantNotify: true},
		{name: "activation baseline only", suppressed: []bool{true}, wantNotify: false},
		{name: "activation baseline then a delivered event", suppressed: []bool{true, false}, wantNotify: true},
	}
	for i, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := s.MustCreateAlertRule(t, ctx, org.ID, "ResolveNotifyRule "+tc.name)
			cveID := fmt.Sprintf("CVE-2024-%04d", 7000+i)
			// The activation page writer skips a CVE with no cves row.
			ingestCVEs(t, s, cveID)
			for j, suppressed := range tc.suppressed {
				hash := fmt.Sprintf("hash%d", j)
				if suppressed {
					// An activation baseline event, recorded while the org is active.
					if n, err := s.RecordActivationAlertEvents(ctx, org.ID, r.ID, []store.AlertEventMatch{{CVEID: cveID, MaterialHash: hash}}); err != nil || n != 1 {
						t.Fatalf("setup: RecordActivationAlertEvents: written %d, err %v; want 1, nil", n, err)
					}
					continue
				}
				if fire, err := recordMatch(ctx, s, org.ID, r.ID, cveID, hash); err != nil || fire.ID == uuid.Nil || fire.Suppressed {
					t.Fatalf("setup: record match: %+v, err %v; want a new event with delivery enabled", fire, err)
				}
			}

			notify, err := s.ResolveAlertEvent(ctx, r.ID, org.ID, cveID, nil, nil)
			if err != nil {
				t.Fatalf("ResolveAlertEvent: %v", err)
			}
			if notify != tc.wantNotify {
				t.Errorf("first resolve notify = %v, want %v", notify, tc.wantNotify)
			}
			open, err := s.GetOpenAlertEvents(ctx, r.ID, org.ID, []string{cveID})
			if err != nil {
				t.Fatalf("GetOpenAlertEvents: %v", err)
			}
			if len(open) != 0 {
				t.Errorf("open after resolve = %+v, want none", open)
			}

			notify, err = s.ResolveAlertEvent(ctx, r.ID, org.ID, cveID, nil, nil)
			if err != nil {
				t.Fatalf("second ResolveAlertEvent: %v", err)
			}
			if notify {
				t.Error("second resolve notify = true, want false: the transition already happened")
			}
		})
	}
}

// TestResolveAlertEvent_ConcurrentResolversNotifyOnce covers the realtime and batch paths
// resolving the same event at the same moment.
func TestResolveAlertEvent_ConcurrentResolversNotifyOnce(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	org := s.MustCreateOrg(t, ctx, "ResolveRaceOrg")
	r := s.MustCreateAlertRule(t, ctx, org.ID, "ResolveRaceRule")

	const cveID = "CVE-2024-7100"
	if _, _, err := s.RecordAlertEvent(ctx, org.ID, r.ID, cveID, "hash", testutil.FirePayload(cveID), nil); err != nil {
		t.Fatalf("setup: RecordAlertEvent: %v", err)
	}

	const resolvers = 8
	results := make(chan bool, resolvers)
	var wg sync.WaitGroup
	for range resolvers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			notify, err := s.ResolveAlertEvent(ctx, r.ID, org.ID, cveID, nil, nil)
			if err != nil {
				t.Errorf("ResolveAlertEvent: %v", err)
			}
			results <- notify
		}()
	}
	wg.Wait()
	close(results)

	var notified int
	for notify := range results {
		if notify {
			notified++
		}
	}
	if notified != 1 {
		t.Errorf("resolvers told to notify = %d, want 1", notified)
	}
}

func TestInsertAndUpdateAlertRuleRun(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "AROrg8")
	r := s.MustCreateAlertRule(t, ctx, org.ID, "RunRule")

	run, err := s.InsertAlertRuleRun(ctx, r.ID, org.ID, "batch")
	if err != nil {
		t.Fatalf("InsertAlertRuleRun: %v", err)
	}
	if run.Status != "running" {
		t.Errorf("initial status = %q, want running", run.Status)
	}

	if err := s.UpdateAlertRuleRun(ctx, run.ID, "complete", 100, 5, nil); err != nil {
		t.Fatalf("UpdateAlertRuleRun: %v", err)
	}
	assertFinishedRun(t, ctx, s, run.ID, finishedRun{Status: "complete", Candidates: 100, Matches: 5})
}

// finishedRun is what UpdateAlertRuleRun stores of a run, apart from the time it finished.
type finishedRun struct {
	Status              string
	Candidates, Matches int32
	ErrorMessage        sql.NullString
}

// assertFinishedRun fails unless the run is stored as want, with a finish time.
func assertFinishedRun(t *testing.T, ctx context.Context, s *testutil.TestDB, runID uuid.UUID, want finishedRun) {
	t.Helper()
	var got finishedRun
	var finished bool
	if err := s.DB().QueryRowContext(ctx,
		`SELECT status, candidates_evaluated, matches_found, error_message, finished_at IS NOT NULL FROM alert_rule_runs WHERE id = $1`,
		runID).Scan(&got.Status, &got.Candidates, &got.Matches, &got.ErrorMessage, &finished); err != nil {
		t.Fatalf("read run %s: %v", runID, err)
	}
	if got != want || !finished {
		t.Errorf("stored run = %+v, finished %v; want %+v, finished", got, finished, want)
	}
}

func TestListActiveRulesForEvaluation(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "AROrg9")
	r := s.MustCreateAlertRule(t, ctx, org.ID, "ActiveRule")
	if err := s.SetAlertRuleStatus(ctx, org.ID, r.ID, "active"); err != nil {
		t.Fatalf("SetAlertRuleStatus: %v", err)
	}

	// Also create a draft rule — should not appear.
	_ = s.MustCreateAlertRule(t, ctx, org.ID, "DraftRule")

	rules, err := s.ListActiveRulesForEvaluation(ctx)
	if err != nil {
		t.Fatalf("ListActiveRulesForEvaluation: %v", err)
	}

	found := false
	for _, rule := range rules {
		if rule.ID == r.ID {
			found = true
		}
	}
	if !found {
		t.Errorf("active rule %v not found in ListActiveRulesForEvaluation", r.ID)
	}

	for _, rule := range rules {
		if rule.Status != "active" {
			t.Errorf("non-active rule %v (status=%q) found in active list", rule.ID, rule.Status)
		}
		if rule.IsEpssOnly {
			t.Errorf("EPSS-only rule %v should not be in evaluation list", rule.ID)
		}
	}
}

func TestListAlertRules_StatusFilter(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "AROrg10")
	r1 := s.MustCreateAlertRule(t, ctx, org.ID, "Draft1")
	r2 := s.MustCreateAlertRule(t, ctx, org.ID, "Active1")
	if err := s.SetAlertRuleStatus(ctx, org.ID, r2.ID, "active"); err != nil {
		t.Fatalf("SetAlertRuleStatus(r2): %v", err)
	}

	// No filter: both rules returned.
	all, err := s.ListAlertRules(ctx, org.ID, nil, nil, nil, 10)
	if err != nil {
		t.Fatalf("ListAlertRules(all): %v", err)
	}
	if len(all) < 2 {
		t.Errorf("all rules: got %d, want >= 2", len(all))
	}

	// Filter by status=active.
	activeStr := "active"
	active, err := s.ListAlertRules(ctx, org.ID, &activeStr, nil, nil, 10)
	if err != nil {
		t.Fatalf("ListAlertRules(active): %v", err)
	}
	if len(active) != 1 || active[0].ID != r2.ID {
		t.Fatalf("active rules = %+v, want only %v", active, r2.ID)
	}
	for _, rule := range active {
		if rule.Status != "active" {
			t.Errorf("rule %v has status %q, want active", rule.ID, rule.Status)
		}
	}
	_ = r1
}

func TestListAlertRules_RLSIsolation(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org1 := s.MustCreateOrg(t, ctx, "ARRLSOrg1")
	org2 := s.MustCreateOrg(t, ctx, "ARRLSOrg2")
	s.MustCreateAlertRule(t, ctx, org1.ID, "Org1-Rule")
	s.MustCreateAlertRule(t, ctx, org2.ID, "Org2-Rule")

	got, err := s.AppStore.ListAlertRules(ctx, org1.ID, nil, nil, nil, 10)
	if err != nil {
		t.Fatalf("AppStore.ListAlertRules(org1): %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("expected 1 rule for org1, got %d", len(got))
	}
	if got[0].Name != "Org1-Rule" {
		t.Errorf("Name = %q, want Org1-Rule", got[0].Name)
	}

	got2, err := s.AppStore.ListAlertRules(ctx, org2.ID, nil, nil, nil, 10)
	if err != nil {
		t.Fatalf("AppStore.ListAlertRules(org2): %v", err)
	}
	if len(got2) != 1 {
		t.Fatalf("expected 1 rule for org2, got %d", len(got2))
	}
}

func TestListAlertEvents_RLSIsolation(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org1 := s.MustCreateOrg(t, ctx, "AERLSOrg1")
	org2 := s.MustCreateOrg(t, ctx, "AERLSOrg2")
	r1 := s.MustCreateAlertRule(t, ctx, org1.ID, "RLSEventRule1")
	r2 := s.MustCreateAlertRule(t, ctx, org2.ID, "RLSEventRule2")

	if _, _, err := s.RecordAlertEvent(ctx, org1.ID, r1.ID, "CVE-2024-0100", "rls1", testutil.FirePayload("CVE-2024-0100"), nil); err != nil {
		t.Fatalf("setup: RecordAlertEvent: %v", err)
	}
	if _, _, err := s.RecordAlertEvent(ctx, org2.ID, r2.ID, "CVE-2024-0101", "rls2", testutil.FirePayload("CVE-2024-0101"), nil); err != nil {
		t.Fatalf("setup: RecordAlertEvent: %v", err)
	}

	events, err := s.AppStore.ListAlertEvents(ctx, org1.ID, store.ListAlertEventsParams{Limit: 10})
	if err != nil {
		t.Fatalf("AppStore.ListAlertEvents(org1): %v", err)
	}
	if len(events) != 1 {
		t.Fatalf("expected 1 event for org1, got %d", len(events))
	}
	if events[0].CveID != "CVE-2024-0100" {
		t.Errorf("CveID = %q, want CVE-2024-0100", events[0].CveID)
	}
}

func TestListAlertEvents_Filters(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "AROrg11")
	r1 := s.MustCreateAlertRule(t, ctx, org.ID, "EventRule1")
	r2 := s.MustCreateAlertRule(t, ctx, org.ID, "EventRule2")

	if _, _, err := s.RecordAlertEvent(ctx, org.ID, r1.ID, "CVE-2024-0010", "h10", testutil.FirePayload("CVE-2024-0010"), nil); err != nil {
		t.Fatalf("setup: RecordAlertEvent: %v", err)
	}
	if _, _, err := s.RecordAlertEvent(ctx, org.ID, r1.ID, "CVE-2024-0011", "h11", testutil.FirePayload("CVE-2024-0011"), nil); err != nil {
		t.Fatalf("setup: RecordAlertEvent: %v", err)
	}
	if _, _, err := s.RecordAlertEvent(ctx, org.ID, r2.ID, "CVE-2024-0012", "h12", testutil.FirePayload("CVE-2024-0012"), nil); err != nil {
		t.Fatalf("setup: RecordAlertEvent: %v", err)
	}

	// Filter by rule_id.
	events, err := s.ListAlertEvents(ctx, org.ID, store.ListAlertEventsParams{
		RuleID: &r1.ID,
		Limit:  10,
	})
	if err != nil {
		t.Fatalf("ListAlertEvents(by rule): %v", err)
	}
	if len(events) != 2 {
		t.Errorf("by rule_id: got %d, want 2", len(events))
	}

	// Filter by cve_id.
	cveID := "CVE-2024-0010"
	events2, err := s.ListAlertEvents(ctx, org.ID, store.ListAlertEventsParams{
		CveID: &cveID,
		Limit: 10,
	})
	if err != nil {
		t.Fatalf("ListAlertEvents(by cve_id): %v", err)
	}
	if len(events2) != 1 {
		t.Errorf("by cve_id: got %d, want 1", len(events2))
	}

	// No filter: all 3 events.
	all, err := s.ListAlertEvents(ctx, org.ID, store.ListAlertEventsParams{Limit: 10})
	if err != nil {
		t.Fatalf("ListAlertEvents(all): %v", err)
	}
	if len(all) != 3 {
		t.Errorf("all: got %d, want 3", len(all))
	}
}

func TestListAlertRules_Pagination(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "AROrg12")
	for i := range 5 {
		s.MustCreateAlertRule(t, ctx, org.ID, "PageRule-"+string(rune('a'+i)))
	}

	// Page 1: first 3 rules.
	page1, err := s.ListAlertRules(ctx, org.ID, nil, nil, nil, 3)
	if err != nil {
		t.Fatalf("ListAlertRules(page1): %v", err)
	}
	if len(page1) != 3 {
		t.Fatalf("page1: got %d rules, want 3", len(page1))
	}

	// Page 2: remaining rules using cursor from last item.
	last := page1[len(page1)-1]
	page2, err := s.ListAlertRules(ctx, org.ID, nil, &last.CreatedAt, &last.ID, 3)
	if err != nil {
		t.Fatalf("ListAlertRules(page2): %v", err)
	}
	if len(page2) != 2 {
		t.Fatalf("page2: got %d rules, want 2", len(page2))
	}

	// No overlap.
	seen := map[uuid.UUID]bool{}
	for _, r := range page1 {
		seen[r.ID] = true
	}
	for _, r := range page2 {
		if seen[r.ID] {
			t.Errorf("overlap: rule %v appeared in both pages", r.ID)
		}
	}
}

func TestUpdateAlertRule_NotFound(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "AROrg13")

	_, updated, err := s.UpdateAlertRule(ctx, org.ID, uuid.New(), func(*store.AlertRuleRow) error {
		t.Error("edit was called for a rule that does not exist")
		return nil
	})
	if err != nil {
		t.Fatalf("UpdateAlertRule(not found): %v", err)
	}
	if updated != nil {
		t.Error("UpdateAlertRule should return nil for non-existent rule")
	}
}

func TestListActiveRulesForEPSS(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "AROrg14")

	// Create an EPSS-conditioned active rule.
	epssRule, err := s.CreateAlertRule(ctx, org.ID, store.CreateAlertRuleParams{
		Name:             "EPSS Rule",
		Logic:            "and",
		Conditions:       json.RawMessage(`[{"field":"epss_score","operator":"gte","value":0.5}]`),
		HasEpssCondition: true,
		IsEpssOnly:       true,
		Status:           "draft",
	})
	if err != nil {
		t.Fatalf("CreateAlertRule (EPSS): %v", err)
	}
	if err := s.SetAlertRuleStatus(ctx, org.ID, epssRule.ID, "active"); err != nil {
		t.Fatalf("SetAlertRuleStatus(epssRule): %v", err)
	}

	// Create a non-EPSS active rule — should not appear in EPSS list.
	nonEpss := s.MustCreateAlertRule(t, ctx, org.ID, "NonEPSSRule")
	if err := s.SetAlertRuleStatus(ctx, org.ID, nonEpss.ID, "active"); err != nil {
		t.Fatalf("SetAlertRuleStatus(nonEpss): %v", err)
	}

	rules, err := s.ListActiveRulesForEPSS(ctx)
	if err != nil {
		t.Fatalf("ListActiveRulesForEPSS: %v", err)
	}

	found := false
	for _, rule := range rules {
		if rule.ID == epssRule.ID {
			found = true
		}
		if !rule.HasEpssCondition {
			t.Errorf("non-EPSS rule %v found in EPSS list", rule.ID)
		}
	}
	if !found {
		t.Errorf("EPSS rule %v not found in ListActiveRulesForEPSS", epssRule.ID)
	}
}

func TestRecordAlertEvent_DifferentMaterialHash(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "AROrg15")
	r := s.MustCreateAlertRule(t, ctx, org.ID, "DiffHashRule")

	// Same (org, rule, cve) but different material_hash should create separate events.
	id1, _, err := s.RecordAlertEvent(ctx, org.ID, r.ID, "CVE-2024-0020", "hashA", testutil.FirePayload("CVE-2024-0020"), nil)
	if err != nil {
		t.Fatalf("RecordAlertEvent (hashA): %v", err)
	}
	if id1 == uuid.Nil {
		t.Error("first record should return non-nil UUID")
	}

	id2, _, err := s.RecordAlertEvent(ctx, org.ID, r.ID, "CVE-2024-0020", "hashB", testutil.FirePayload("CVE-2024-0020"), nil)
	if err != nil {
		t.Fatalf("RecordAlertEvent (hashB): %v", err)
	}
	if id2 == uuid.Nil {
		t.Error("second record with different hash should return non-nil UUID")
	}
	if id1 == id2 {
		t.Error("different hashes should produce different event IDs")
	}
}

func TestListAlertEvents_LastMatchStateFilter(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "AROrg16")
	r := s.MustCreateAlertRule(t, ctx, org.ID, "MatchStateRule")

	if _, _, err := s.RecordAlertEvent(ctx, org.ID, r.ID, "CVE-2024-0030", "h30", testutil.FirePayload("CVE-2024-0030"), nil); err != nil {
		t.Fatalf("setup: RecordAlertEvent: %v", err)
	}
	if _, _, err := s.RecordAlertEvent(ctx, org.ID, r.ID, "CVE-2024-0031", "h31", testutil.FirePayload("CVE-2024-0031"), nil); err != nil {
		t.Fatalf("setup: RecordAlertEvent: %v", err)
	}

	// Resolve one event.
	if _, err := s.ResolveAlertEvent(ctx, r.ID, org.ID, "CVE-2024-0030", nil, nil); err != nil {
		t.Fatalf("ResolveAlertEvent: %v", err)
	}

	// Filter for unresolved (last_match_state = true).
	matchTrue := true
	unresolved, err := s.ListAlertEvents(ctx, org.ID, store.ListAlertEventsParams{
		LastMatchState: &matchTrue,
		Limit:          10,
	})
	if err != nil {
		t.Fatalf("ListAlertEvents(unresolved): %v", err)
	}
	if len(unresolved) != 1 {
		t.Errorf("unresolved: got %d, want 1", len(unresolved))
	}
	if len(unresolved) > 0 && unresolved[0].CveID != "CVE-2024-0031" {
		t.Errorf("unresolved cve = %q, want CVE-2024-0031", unresolved[0].CveID)
	}

	// Filter for resolved (last_match_state = false).
	matchFalse := false
	resolved, err := s.ListAlertEvents(ctx, org.ID, store.ListAlertEventsParams{
		LastMatchState: &matchFalse,
		Limit:          10,
	})
	if err != nil {
		t.Fatalf("ListAlertEvents(resolved): %v", err)
	}
	if len(resolved) != 1 {
		t.Errorf("resolved: got %d, want 1", len(resolved))
	}
	if len(resolved) > 0 && resolved[0].CveID != "CVE-2024-0030" {
		t.Errorf("resolved cve = %q, want CVE-2024-0030", resolved[0].CveID)
	}
}

func TestListAlertEvents_SinceFilter(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "AROrg17")
	r := s.MustCreateAlertRule(t, ctx, org.ID, "SinceRule")

	if _, _, err := s.RecordAlertEvent(ctx, org.ID, r.ID, "CVE-2024-0040", "h40", testutil.FirePayload("CVE-2024-0040"), nil); err != nil {
		t.Fatalf("setup: RecordAlertEvent: %v", err)
	}

	// Since = now() means only events from now onward — the just-inserted event should be excluded.
	since := time.Now().Add(1 * time.Second)
	events, err := s.ListAlertEvents(ctx, org.ID, store.ListAlertEventsParams{
		Since: &since,
		Limit: 10,
	})
	if err != nil {
		t.Fatalf("ListAlertEvents(since): %v", err)
	}
	if len(events) != 0 {
		t.Errorf("since filter: got %d events, want 0", len(events))
	}
}

// TestListAlertEvents_SinceCountsMostRecentFire returns an event that first fired before
// since but reopened after it, and leaves out one whose most recent fire is before since.
func TestListAlertEvents_SinceCountsMostRecentFire(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "ARSinceReopenOrg")
	r := s.MustCreateAlertRule(t, ctx, org.ID, "SinceReopenRule")

	now := time.Now().UTC()
	firstFired := now.Add(-48 * time.Hour)
	for _, e := range []struct {
		cveID     string
		lastFired time.Time
	}{
		{"CVE-2024-0041", now},
		{"CVE-2024-0042", firstFired},
	} {
		if _, err := s.Pool().Exec(ctx,
			`INSERT INTO alert_events (org_id, rule_id, cve_id, material_hash, first_fired_at, last_fired_at, feed_seq)
			 VALUES ($1, $2, $3, 'h', $4, $5, nextval('alert_event_feed_seq'))`,
			org.ID, r.ID, e.cveID, firstFired, e.lastFired,
		); err != nil {
			t.Fatalf("seed alert_events: %v", err)
		}
	}

	since := now.Add(-time.Hour)
	events, err := s.ListAlertEvents(ctx, org.ID, store.ListAlertEventsParams{
		Since: &since,
		Limit: 10,
	})
	if err != nil {
		t.Fatalf("ListAlertEvents(since): %v", err)
	}
	if len(events) != 1 {
		t.Fatalf("since filter: got %d events, want 1 (the event reopened after since)", len(events))
	}
	if events[0].CveID != "CVE-2024-0041" {
		t.Errorf("since filter: cve = %s, want CVE-2024-0041", events[0].CveID)
	}
}

func TestListAlertEvents_Pagination(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "AROrg18")
	r := s.MustCreateAlertRule(t, ctx, org.ID, "PageEventRule")

	for i := range 5 {
		cveID := "CVE-2024-005" + string(rune('0'+i))
		hash := "ph" + string(rune('0'+i))
		if _, _, err := s.RecordAlertEvent(ctx, org.ID, r.ID, cveID, hash, testutil.FirePayload(cveID), nil); err != nil {
			t.Fatalf("setup: RecordAlertEvent: %v", err)
		}
	}

	page1, err := s.ListAlertEvents(ctx, org.ID, store.ListAlertEventsParams{Limit: 3})
	if err != nil {
		t.Fatalf("ListAlertEvents(page1): %v", err)
	}
	if len(page1) != 3 {
		t.Fatalf("page1: got %d events, want 3", len(page1))
	}

	last := page1[len(page1)-1]
	page2, err := s.ListAlertEvents(ctx, org.ID, store.ListAlertEventsParams{
		AfterTime: &last.FirstFiredAt,
		AfterID:   &last.ID,
		Limit:     3,
	})
	if err != nil {
		t.Fatalf("ListAlertEvents(page2): %v", err)
	}
	if len(page2) != 2 {
		t.Fatalf("page2: got %d events, want 2", len(page2))
	}

	seen := map[uuid.UUID]bool{}
	for _, e := range page1 {
		seen[e.ID] = true
	}
	for _, e := range page2 {
		if seen[e.ID] {
			t.Errorf("overlap: event %v appeared in both pages", e.ID)
		}
	}
}

func TestSoftDeleteAlertRule_NotVisibleInList(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "AROrg19")
	r1 := s.MustCreateAlertRule(t, ctx, org.ID, "ActiveRule19")
	r2 := s.MustCreateAlertRule(t, ctx, org.ID, "DeletedRule19")

	if err := s.SoftDeleteAlertRule(ctx, org.ID, r2.ID); err != nil {
		t.Fatalf("SoftDeleteAlertRule: %v", err)
	}

	rules, err := s.ListAlertRules(ctx, org.ID, nil, nil, nil, 10)
	if err != nil {
		t.Fatalf("ListAlertRules: %v", err)
	}
	for _, rule := range rules {
		if rule.ID == r2.ID {
			t.Error("soft-deleted rule should not appear in ListAlertRules")
		}
	}
	found := false
	for _, rule := range rules {
		if rule.ID == r1.ID {
			found = true
		}
	}
	if !found {
		t.Error("active rule should appear in ListAlertRules")
	}
}

func TestRecordAlertEvent_SuppressDelivery(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "AROrg20")
	r := s.MustCreateAlertRule(t, ctx, org.ID, "SuppressRule")

	// A fire while the org is suspended is recorded with delivery suppressed.
	id := mustRecordMatch(t, ctx, s, org.ID, r.ID, "CVE-2024-0060", "h60", true)
	if id == uuid.Nil {
		t.Fatal("expected non-nil event ID")
	}

	events, err := s.ListAlertEvents(ctx, org.ID, store.ListAlertEventsParams{Limit: 10})
	if err != nil {
		t.Fatalf("ListAlertEvents: %v", err)
	}
	found := false
	for _, e := range events {
		if e.ID == id {
			found = true
			if !e.SuppressDelivery {
				t.Error("SuppressDelivery should be true")
			}
		}
	}
	if !found {
		t.Error("suppressed event not found in list")
	}
}

func TestUpdateAlertRuleRun_WithError(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "AROrg21")
	r := s.MustCreateAlertRule(t, ctx, org.ID, "ErrorRunRule")

	run, err := s.InsertAlertRuleRun(ctx, r.ID, org.ID, "batch")
	if err != nil {
		t.Fatalf("InsertAlertRuleRun: %v", err)
	}

	errMsg := "evaluation timeout exceeded"
	if err := s.UpdateAlertRuleRun(ctx, run.ID, "error", 50, 0, &errMsg); err != nil {
		t.Fatalf("UpdateAlertRuleRun (error): %v", err)
	}
	assertFinishedRun(t, ctx, s, run.ID, finishedRun{
		Status: "error", Candidates: 50, ErrorMessage: sql.NullString{String: errMsg, Valid: true},
	})
}

func TestCreateAlertRule_WithWatchlistIds(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "AROrg22")

	r, err := s.CreateAlertRule(ctx, org.ID, store.CreateAlertRuleParams{
		Name:         "Watchlist Rule",
		Logic:        "and",
		Conditions:   json.RawMessage(`[{"field":"severity","operator":"eq","value":"high"}]`),
		WatchlistIds: []uuid.UUID{uuid.New(), uuid.New()},
		Status:       "draft",
	})
	if err != nil {
		t.Fatalf("CreateAlertRule: %v", err)
	}
	if len(r.WatchlistIds) != 2 {
		t.Errorf("WatchlistIds = %d, want 2", len(r.WatchlistIds))
	}
}

func TestListAlertEvents_DefaultLimit(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "AROrg23")
	r := s.MustCreateAlertRule(t, ctx, org.ID, "DefaultLimitRule")
	if _, _, err := s.RecordAlertEvent(ctx, org.ID, r.ID, "CVE-2024-0070", "h70", testutil.FirePayload("CVE-2024-0070"), nil); err != nil {
		t.Fatalf("setup: RecordAlertEvent: %v", err)
	}

	// Limit = 0 should default to 100 (per ListAlertEvents implementation).
	events, err := s.ListAlertEvents(ctx, org.ID, store.ListAlertEventsParams{Limit: 0})
	if err != nil {
		t.Fatalf("ListAlertEvents(default limit): %v", err)
	}
	if len(events) != 1 {
		t.Errorf("default limit: got %d events, want 1", len(events))
	}
}

// fanoutPayloadFor returns a delivery payload for cveID. Payloads built with different
// epss values are distinguishable.
func fanoutPayloadFor(t *testing.T, cveID string, epss float64) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(store.NewCVESnapshot(cveID,
		sql.NullString{String: "HIGH", Valid: true},
		sql.NullFloat64{Float64: 8.1, Valid: true}, sql.NullFloat64{},
		sql.NullFloat64{Float64: epss, Valid: true},
		"payload test", false, true))
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	return b
}

// readFanoutPayload returns the event's stored fan-out payload, or nil when it is null.
func readFanoutPayload(t *testing.T, s *testutil.TestDB, id uuid.UUID) json.RawMessage {
	t.Helper()
	var raw []byte
	if err := s.DB().QueryRowContext(context.Background(),
		`SELECT fanout_payload FROM alert_events WHERE id = $1`, id).Scan(&raw); err != nil {
		t.Fatalf("read fanout_payload of %s: %v", id, err)
	}
	return raw
}

// assertFanoutPayload checks that the event's stored payload is want, comparing JSON
// semantically. A nil want means the payload must be null.
func assertFanoutPayload(t *testing.T, s *testutil.TestDB, id uuid.UUID, want json.RawMessage, msg string) {
	t.Helper()
	got := readFanoutPayload(t, s, id)
	if want == nil {
		assert.Nil(t, got, "%s: fanout_payload = %s, want null", msg, got)
		return
	}
	if got == nil {
		t.Errorf("%s: fanout_payload is null, want %s", msg, want)
		return
	}
	assert.JSONEq(t, string(want), string(got), msg)
}

// mustRecordFire records that ruleID matched cveID at hash with payload, failing the test
// on an error.
func mustRecordFire(t *testing.T, ctx context.Context, s *testutil.TestDB, orgID, ruleID uuid.UUID, cveID, hash string, payload json.RawMessage) recordedFire {
	t.Helper()
	id, suppressed, err := s.RecordAlertEvent(ctx, orgID, ruleID, cveID, hash, payload, nil)
	if err != nil {
		t.Fatalf("RecordAlertEvent %s/%s: %v", cveID, hash, err)
	}
	return recordedFire{ID: id, Suppressed: suppressed}
}

// eventIDAt returns the ID of ruleID's event for cveID at hash.
func eventIDAt(t *testing.T, s *testutil.TestDB, ruleID uuid.UUID, cveID, hash string) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	if err := s.DB().QueryRowContext(context.Background(),
		`SELECT id FROM alert_events WHERE rule_id = $1 AND cve_id = $2 AND material_hash = $3`,
		ruleID, cveID, hash).Scan(&id); err != nil {
		t.Fatalf("read event %s/%s: %v", cveID, hash, err)
	}
	return id
}

// TestRecordAlertEvent_StoresPayload checks that an inserted event stores the payload
// passed in, that a record of the open event leaves it, and that a reopen replaces it
// with the reopening fire's payload.
func TestRecordAlertEvent_StoresPayload(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	org := s.MustCreateOrg(t, ctx, "PayloadStoreOrg")
	r := s.MustCreateAlertRule(t, ctx, org.ID, "PayloadStoreRule")
	const cveID, hash = "CVE-2024-71001", "h"
	p1, p2 := fanoutPayloadFor(t, cveID, 0.1), fanoutPayloadFor(t, cveID, 0.2)

	fire := mustRecordFire(t, ctx, s, org.ID, r.ID, cveID, hash, p1)
	if fire.ID == uuid.Nil || fire.Suppressed {
		t.Fatalf("insert = %+v, want an event ID with delivery enabled", fire)
	}
	assertFanoutPayload(t, s, fire.ID, p1, "inserted event")

	if open := mustRecordFire(t, ctx, s, org.ID, r.ID, cveID, hash, p2); open.ID != uuid.Nil {
		t.Fatalf("record of the open event returned %v, want uuid.Nil", open.ID)
	}
	assertFanoutPayload(t, s, fire.ID, p1, "open event recorded again")

	if _, err := s.ResolveAlertEvent(ctx, r.ID, org.ID, cveID, nil, nil); err != nil {
		t.Fatalf("ResolveAlertEvent: %v", err)
	}
	if reopen := mustRecordFire(t, ctx, s, org.ID, r.ID, cveID, hash, p2); reopen.ID != fire.ID || reopen.Suppressed {
		t.Fatalf("reopen = %+v, want ID %v with delivery enabled", reopen, fire.ID)
	}
	assertFanoutPayload(t, s, fire.ID, p2, "reopened event")
}

// TestRecordAlertEvent_RefusesDeliverableFireWithoutPayload checks that a match recorded
// without a payload is an error that leaves the event as it was, unless the org is
// suspended: nothing could deliver such a fire, since fan-out and recovery send the
// stored payload.
func TestRecordAlertEvent_RefusesDeliverableFireWithoutPayload(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	org := s.MustCreateOrg(t, ctx, "PayloadMissingOrg")
	r := s.MustCreateAlertRule(t, ctx, org.ID, "PayloadMissingRule")
	const newCVE, resolvedCVE, hash = "CVE-2024-71002", "CVE-2024-71003", "h"
	resolvedID := mustSeedResolvedEvent(t, ctx, s, org.ID, r.ID, resolvedCVE, hash, false)
	before := feedPositions(t, s, r.ID)

	for name, payload := range map[string]json.RawMessage{"nil": nil, "empty": {}} {
		for _, cveID := range []string{newCVE, resolvedCVE} {
			id, suppressed, err := s.RecordAlertEvent(ctx, org.ID, r.ID, cveID, hash, payload, nil)
			if !errors.Is(err, store.ErrFireWithoutPayload) || id != uuid.Nil || suppressed {
				t.Errorf("%s payload for %s = %v, suppressed %v, %v; want uuid.Nil, false, ErrFireWithoutPayload",
					name, cveID, id, suppressed, err)
			}
		}
	}
	if after := feedPositions(t, s, r.ID); !maps.Equal(after, before) {
		t.Errorf("events after the refused fires = %v, want %v", after, before)
	}
	if e := readAlertEventState(t, s, resolvedID); e.LastMatchState {
		t.Errorf("resolved event after the refused fire = %+v, want it still resolved", e)
	}

	// A suppressed fire stores no payload, so it needs none.
	s.SetOrgSuspended(t, ctx, org.ID, true)
	if fire := mustRecordFire(t, ctx, s, org.ID, r.ID, newCVE, hash, nil); fire.ID == uuid.Nil || !fire.Suppressed {
		t.Errorf("suppressed fire without a payload = %+v, want an event ID with suppressed = true", fire)
	}
}

// TestRecordAlertEvent_SuspendedStoresNoPayload records a fire while the org is
// suspended: it is suppressed and stores no payload, although one was passed. After
// unsuspend, a resolve and a reopen store the reopening fire's payload.
func TestRecordAlertEvent_SuspendedStoresNoPayload(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	org := s.MustCreateOrg(t, ctx, "PayloadSuspendedOrg")
	r := s.MustCreateAlertRule(t, ctx, org.ID, "PayloadSuspendedRule")
	const cveID, hash = "CVE-2024-71011", "h"
	p1, p2 := fanoutPayloadFor(t, cveID, 0.1), fanoutPayloadFor(t, cveID, 0.2)

	s.SetOrgSuspended(t, ctx, org.ID, true)
	fire := mustRecordFire(t, ctx, s, org.ID, r.ID, cveID, hash, p1)
	if fire.ID == uuid.Nil || !fire.Suppressed {
		t.Fatalf("fire while suspended = %+v, want an event ID with suppressed = true", fire)
	}
	assertFanoutPayload(t, s, fire.ID, nil, "suppressed fire")

	s.SetOrgSuspended(t, ctx, org.ID, false)
	if _, err := s.ResolveAlertEvent(ctx, r.ID, org.ID, cveID, nil, nil); err != nil {
		t.Fatalf("ResolveAlertEvent: %v", err)
	}
	reopen := mustRecordFire(t, ctx, s, org.ID, r.ID, cveID, hash, p2)
	if reopen.ID != fire.ID || reopen.Suppressed {
		t.Fatalf("reopen after unsuspend = %+v, want ID %v with delivery enabled", reopen, fire.ID)
	}
	assertFanoutPayload(t, s, fire.ID, p2, "reopen after unsuspend")
}

// TestRecordAlertEvent_ReopenReplacesLeftoverPayload resolves an event whose payload was
// never claimed, so the payload is left over, and reopens it with another payload.
func TestRecordAlertEvent_ReopenReplacesLeftoverPayload(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	org := s.MustCreateOrg(t, ctx, "PayloadLeftoverOrg")
	r := s.MustCreateAlertRule(t, ctx, org.ID, "PayloadLeftoverRule")
	const cveID, hash = "CVE-2024-71021", "h"
	p1, p2 := fanoutPayloadFor(t, cveID, 0.1), fanoutPayloadFor(t, cveID, 0.2)

	fire := mustRecordFire(t, ctx, s, org.ID, r.ID, cveID, hash, p1)
	if _, err := s.ResolveAlertEvent(ctx, r.ID, org.ID, cveID, nil, nil); err != nil {
		t.Fatalf("ResolveAlertEvent: %v", err)
	}
	assertFanoutPayload(t, s, fire.ID, p1, "resolved event's leftover payload")

	if reopen := mustRecordFire(t, ctx, s, org.ID, r.ID, cveID, hash, p2); reopen.ID != fire.ID {
		t.Fatalf("reopen returned %v, want %v", reopen.ID, fire.ID)
	}
	assertFanoutPayload(t, s, fire.ID, p2, "reopened event")
}

// TestResolveAlertEvent_LeavesPayload resolves an event with an owed payload: the payload
// stays, and the resolve still reports a deliverable resolution.
func TestResolveAlertEvent_LeavesPayload(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	org := s.MustCreateOrg(t, ctx, "PayloadResolveOrg")
	r := s.MustCreateAlertRule(t, ctx, org.ID, "PayloadResolveRule")
	const cveID, hash = "CVE-2024-71031", "h"
	p := fanoutPayloadFor(t, cveID, 0.1)

	fire := mustRecordFire(t, ctx, s, org.ID, r.ID, cveID, hash, p)
	notify, err := s.ResolveAlertEvent(ctx, r.ID, org.ID, cveID, nil, nil)
	if err != nil {
		t.Fatalf("ResolveAlertEvent: %v", err)
	}
	if !notify {
		t.Error("ResolveAlertEvent = false for an unsuppressed event of an active org, want true")
	}
	if e := readAlertEventState(t, s, fire.ID); e.LastMatchState {
		t.Errorf("event after resolve = %+v, want resolved", e)
	}
	assertFanoutPayload(t, s, fire.ID, p, "resolved event")
}

// TestRecordActivationAlertEvents_StoresNoPayload checks that an activation page's events
// have null payloads. Characterization: new rows get the column's default.
func TestRecordActivationAlertEvents_StoresNoPayload(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	org := s.MustCreateOrg(t, ctx, "PayloadActivationOrg")
	r := s.MustCreateAlertRule(t, ctx, org.ID, "PayloadActivationRule")
	cves := []string{"CVE-2024-71041", "CVE-2024-71042"}
	ingestCVEs(t, s, cves...)

	page := []store.AlertEventMatch{{CVEID: cves[0], MaterialHash: "h"}, {CVEID: cves[1], MaterialHash: "h"}}
	if n, err := s.RecordActivationAlertEvents(ctx, org.ID, r.ID, page); err != nil || n != 2 {
		t.Fatalf("RecordActivationAlertEvents: written %d, err %v; want 2, nil", n, err)
	}
	for _, cve := range cves {
		assertFanoutPayload(t, s, eventIDAt(t, s, r.ID, cve, "h"), nil, "activation event "+cve)
	}
}

// TestRecordSuspendedOrgAlertEvents_StoresNoPayload checks that a suspended org's page
// events have null payloads. Characterization: new rows get the column's default.
func TestRecordSuspendedOrgAlertEvents_StoresNoPayload(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	org := s.MustCreateOrg(t, ctx, "PayloadSuspendedPageOrg")
	r := s.MustCreateAlertRule(t, ctx, org.ID, "PayloadSuspendedPageRule")
	cves := []string{"CVE-2024-71051", "CVE-2024-71052"}
	ingestCVEs(t, s, cves...)

	s.SetOrgSuspended(t, ctx, org.ID, true)
	page := []store.AlertEventMatch{{CVEID: cves[0], MaterialHash: "h"}, {CVEID: cves[1], MaterialHash: "h"}}
	n, suspended, err := s.RecordSuspendedOrgAlertEvents(ctx, org.ID, r.ID, page, nil)
	if err != nil || n != 2 || !suspended {
		t.Fatalf("RecordSuspendedOrgAlertEvents: written %d, suspended %v, err %v; want 2, true, nil", n, suspended, err)
	}
	for _, cve := range cves {
		assertFanoutPayload(t, s, eventIDAt(t, s, r.ID, cve, "h"), nil, "suspended org's page event "+cve)
	}
}

// TestPageWriters_ReopenClearsLeftoverPayload reopens, through each page writer, a
// resolved event that RecordAlertEvent recorded with a payload that was never claimed. A
// page fire is suppressed, so the reopen replaces the leftover payload with null; the
// CHECK on alert_events refuses a payload on a suppressed event.
func TestPageWriters_ReopenClearsLeftoverPayload(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	org := s.MustCreateOrg(t, ctx, "PayloadPageReopenOrg")

	cases := []struct {
		name  string
		cveID string
		write func(t *testing.T, ruleID uuid.UUID, page []store.AlertEventMatch) (int64, error)
	}{
		{"RecordActivationAlertEvents", "CVE-2024-71061", func(_ *testing.T, ruleID uuid.UUID, page []store.AlertEventMatch) (int64, error) {
			return s.RecordActivationAlertEvents(ctx, org.ID, ruleID, page)
		}},
		{"RecordSuspendedOrgAlertEvents", "CVE-2024-71062", func(t *testing.T, ruleID uuid.UUID, page []store.AlertEventMatch) (int64, error) {
			s.SetOrgSuspended(t, ctx, org.ID, true)
			defer s.SetOrgSuspended(t, ctx, org.ID, false)
			n, suspended, err := s.RecordSuspendedOrgAlertEvents(ctx, org.ID, ruleID, page, nil)
			if err == nil && !suspended {
				t.Errorf("RecordSuspendedOrgAlertEvents reported the org active while it was suspended")
			}
			return n, err
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := s.MustCreateAlertRule(t, ctx, org.ID, "PayloadPageReopen"+tc.name)
			ingestCVEs(t, s, tc.cveID)
			p := fanoutPayloadFor(t, tc.cveID, 0.1)
			fire := mustRecordFire(t, ctx, s, org.ID, r.ID, tc.cveID, "h", p)
			if fire.ID == uuid.Nil || fire.Suppressed {
				t.Fatalf("seed fire = %+v, want an event ID with delivery enabled", fire)
			}
			if _, err := s.ResolveAlertEvent(ctx, r.ID, org.ID, tc.cveID, nil, nil); err != nil {
				t.Fatalf("ResolveAlertEvent: %v", err)
			}
			assertFanoutPayload(t, s, fire.ID, p, "resolved event's leftover payload")
			before := readAlertEventState(t, s, fire.ID)

			n, err := tc.write(t, r.ID, []store.AlertEventMatch{{CVEID: tc.cveID, MaterialHash: "h"}})
			if err != nil {
				t.Fatalf("page write: %v", err)
			}
			if n != 1 {
				t.Errorf("page write counted %d, want 1 (the reopen)", n)
			}
			if id := eventIDAt(t, s, r.ID, tc.cveID, "h"); id != fire.ID {
				t.Errorf("event at the key is %v, want the reopened event %v", id, fire.ID)
			}
			after := readAlertEventState(t, s, fire.ID)
			if !after.LastMatchState || !after.SuppressDelivery || after.TimesFired != before.TimesFired+1 {
				t.Errorf("event after the page = %+v, want open, suppressed, times_fired %d", after, before.TimesFired+1)
			}
			assertFanoutPayload(t, s, fire.ID, nil, "event reopened by a page")
		})
	}
}

// cveVersions ingests versions of one CVE that differ in their CVSS v3 score, a material
// field, and checks that each score gives its own material_hash: a new score must give a
// hash no earlier score gave, and a score ingested again must give the hash it gave
// before.
type cveVersions struct {
	t      *testing.T
	s      *testutil.TestDB
	cveID  string
	hashes map[float64]string
}

func newCVEVersions(t *testing.T, s *testutil.TestDB, cveID string) *cveVersions {
	return &cveVersions{t: t, s: s, cveID: cveID, hashes: map[float64]string{}}
}

// at ingests the version with CVSS v3 score and returns the CVE's material_hash.
func (v *cveVersions) at(score float64) string {
	v.t.Helper()
	ingestPatch(v.t, v.s, "nvd", feed.CanonicalPatch{CVEID: v.cveID, Status: "published", CVSSv3Score: &score})
	got := v.current()
	if want, ok := v.hashes[score]; ok {
		if got != want {
			v.t.Fatalf("%s: re-ingesting CVSS v3 %.1f gave hash %s, want its earlier hash %s", v.cveID, score, got, want)
		}
		return got
	}
	for other, h := range v.hashes {
		if h == got {
			v.t.Fatalf("%s: CVSS v3 %.1f gave hash %s, the hash of CVSS v3 %.1f", v.cveID, score, got, other)
		}
	}
	v.hashes[score] = got
	return got
}

// current returns the CVE's material_hash as stored in cves.
func (v *cveVersions) current() string {
	v.t.Helper()
	var h string
	if err := v.s.DB().QueryRowContext(context.Background(),
		`SELECT material_hash FROM cves WHERE cve_id = $1`, v.cveID).Scan(&h); err != nil {
		v.t.Fatalf("read material_hash of %s: %v", v.cveID, err)
	}
	return h
}

// assertOwed checks that the event is open and stores want as its fan-out payload.
func assertOwed(t *testing.T, s *testutil.TestDB, id uuid.UUID, want json.RawMessage, msg string) {
	t.Helper()
	if e := readAlertEventState(t, s, id); !e.LastMatchState {
		t.Errorf("%s: event %s is resolved, want open", msg, id)
	}
	assertFanoutPayload(t, s, id, want, msg)
}

// mustRecordNewFire records a fire with payload while the org is active and fails the
// test unless it inserted or reopened an event with delivery enabled.
func mustRecordNewFire(t *testing.T, ctx context.Context, s *testutil.TestDB, orgID, ruleID uuid.UUID, cveID, hash string, payload json.RawMessage) uuid.UUID {
	t.Helper()
	fire := mustRecordFire(t, ctx, s, orgID, ruleID, cveID, hash, payload)
	if fire.ID == uuid.Nil || fire.Suppressed {
		t.Fatalf("record %s/%s = %+v, want an event ID with delivery enabled", cveID, hash, fire)
	}
	return fire.ID
}

// suppressionCases are the two ways the fire under test is recorded: with the org active,
// and with the org suspended first, so the fire is suppressed.
var suppressionCases = []struct {
	name     string
	suppress bool
}{{"unsuppressed", false}, {"suppressed", true}}

// TestRecordAlertEvent_CurrentHashFireRetiresOlderPayload records a fire at the CVE's
// current hash B while an event of the same rule at the CVE's older hash A still owes its
// payload. The fire retires that payload, delivered or suppressed, and leaves the owed
// payloads of another rule at A and of another CVE alone.
func TestRecordAlertEvent_CurrentHashFireRetiresOlderPayload(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	for i, tc := range suppressionCases {
		t.Run(tc.name, func(t *testing.T) {
			org := s.MustCreateOrg(t, ctx, "RetireOlderOrg"+tc.name)
			r1 := s.MustCreateAlertRule(t, ctx, org.ID, "RetireOlderRule1")
			r2 := s.MustCreateAlertRule(t, ctx, org.ID, "RetireOlderRule2")
			cveID, otherCVE := fmt.Sprintf("CVE-2024-7210%d", i), fmt.Sprintf("CVE-2024-7211%d", i)
			v := newCVEVersions(t, s, cveID)
			x := newCVEVersions(t, s, otherCVE)
			pA1, pA2 := fanoutPayloadFor(t, cveID, 0.11), fanoutPayloadFor(t, cveID, 0.12)
			pB, pX := fanoutPayloadFor(t, cveID, 0.13), fanoutPayloadFor(t, otherCVE, 0.14)

			hA := v.at(5.0)
			a1 := mustRecordNewFire(t, ctx, s, org.ID, r1.ID, cveID, hA, pA1)
			a2 := mustRecordNewFire(t, ctx, s, org.ID, r2.ID, cveID, hA, pA2)
			xID := mustRecordNewFire(t, ctx, s, org.ID, r1.ID, otherCVE, x.at(4.0), pX)
			hB := v.at(6.0)

			assertOwed(t, s, a1, pA1, "precondition: rule 1's event at A")
			assertOwed(t, s, a2, pA2, "precondition: rule 2's event at A")
			assertOwed(t, s, xID, pX, "precondition: the other CVE's event")

			if tc.suppress {
				s.SetOrgSuspended(t, ctx, org.ID, true)
			}
			fire := mustRecordFire(t, ctx, s, org.ID, r1.ID, cveID, hB, pB)
			if fire.ID == uuid.Nil || fire.Suppressed != tc.suppress {
				t.Fatalf("fire at B = %+v, want an event ID with suppressed %v", fire, tc.suppress)
			}

			assertFanoutPayload(t, s, a1, nil, "rule 1's event at A after the fire at B")
			if tc.suppress {
				assertFanoutPayload(t, s, fire.ID, nil, "suppressed fire at B")
			} else {
				assertFanoutPayload(t, s, fire.ID, pB, "fire at B")
			}
			assertOwed(t, s, a2, pA2, "rule 2's event at A")
			assertOwed(t, s, xID, pX, "the other CVE's event")
		})
	}
}

// TestRecordAlertEvent_ReturnsFiredIDWithOlderEvents records a fire at the CVE's current
// hash N with zero, one and three older events of the rule present. The call returns N's
// event ID, not an older event's, and a second record of the open event returns uuid.Nil
// and leaves its payload. Characterization: the ID it checks is the fired event's with or
// without retirement.
func TestRecordAlertEvent_ReturnsFiredIDWithOlderEvents(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	org := s.MustCreateOrg(t, ctx, "FiredIDOrg")

	for i, older := range []int{0, 1, 3} {
		t.Run(fmt.Sprintf("%d older", older), func(t *testing.T) {
			r := s.MustCreateAlertRule(t, ctx, org.ID, fmt.Sprintf("FiredIDRule%d", older))
			cveID := fmt.Sprintf("CVE-2024-7212%d", i)
			v := newCVEVersions(t, s, cveID)

			var olderIDs []uuid.UUID
			for j := range older {
				h := v.at(float64(4 + j))
				olderIDs = append(olderIDs, mustRecordNewFire(t, ctx, s, org.ID, r.ID, cveID, h, fanoutPayloadFor(t, cveID, 0.1+float64(j)/100)))
			}
			hN := v.at(9.0)
			pN := fanoutPayloadFor(t, cveID, 0.5)

			fire := mustRecordFire(t, ctx, s, org.ID, r.ID, cveID, hN, pN)
			if want := eventIDAt(t, s, r.ID, cveID, hN); fire.ID != want {
				t.Fatalf("fire at N returned %v, want N's event %v", fire.ID, want)
			}
			for _, id := range olderIDs {
				if fire.ID == id {
					t.Errorf("fire at N returned the older event's ID %v", id)
				}
			}
			assertFanoutPayload(t, s, fire.ID, pN, "fire at N")

			if again := mustRecordFire(t, ctx, s, org.ID, r.ID, cveID, hN, fanoutPayloadFor(t, cveID, 0.6)); again.ID != uuid.Nil {
				t.Errorf("record of the open event at N returned %v, want uuid.Nil", again.ID)
			}
			assertFanoutPayload(t, s, fire.ID, pN, "N's event recorded again")
		})
	}
}

// TestRecordAlertEvent_StaleFireRetiresNothing has a delayed evaluator record a fire at
// hash A after the CVE moved to B and B's fire owes its payload. A is not the current
// hash, so the stale fire is recorded and retires nothing. Characterization: the payload
// it checks survives with or without retirement.
func TestRecordAlertEvent_StaleFireRetiresNothing(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	for i, tc := range suppressionCases {
		t.Run(tc.name, func(t *testing.T) {
			org := s.MustCreateOrg(t, ctx, "StaleFireOrg"+tc.name)
			r := s.MustCreateAlertRule(t, ctx, org.ID, "StaleFireRule")
			cveID := fmt.Sprintf("CVE-2024-7213%d", i)
			v := newCVEVersions(t, s, cveID)
			pA, pB := fanoutPayloadFor(t, cveID, 0.21), fanoutPayloadFor(t, cveID, 0.22)

			hA := v.at(5.0)
			hB := v.at(6.0)
			b := mustRecordNewFire(t, ctx, s, org.ID, r.ID, cveID, hB, pB)

			if cur := v.current(); cur != hB {
				t.Fatalf("precondition: CVE at %s, want B %s", cur, hB)
			}
			assertOwed(t, s, b, pB, "precondition: B's event")

			if tc.suppress {
				s.SetOrgSuspended(t, ctx, org.ID, true)
			}
			stale := mustRecordFire(t, ctx, s, org.ID, r.ID, cveID, hA, pA)
			if want := eventIDAt(t, s, r.ID, cveID, hA); stale.ID != want || stale.Suppressed != tc.suppress {
				t.Fatalf("stale fire at A = %+v, want inserted event %v with suppressed %v", stale, want, tc.suppress)
			}
			assertOwed(t, s, b, pB, "B's event after the stale fire at A")
		})
	}
}

// TestRecordAlertEvent_StaleFireWithThirdVersionCurrent is the three-version case: B's
// payload is owed, the CVE is back at C whose event is open (so recording C fires
// nothing), and a delayed evaluator records a stale fire at A. Neither A nor B is the
// current hash, so B's payload survives. Characterization: the payload it checks after
// the stale fire survives with or without retirement.
func TestRecordAlertEvent_StaleFireWithThirdVersionCurrent(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	for i, tc := range suppressionCases {
		t.Run(tc.name, func(t *testing.T) {
			org := s.MustCreateOrg(t, ctx, "ThirdVersionOrg"+tc.name)
			r := s.MustCreateAlertRule(t, ctx, org.ID, "ThirdVersionRule")
			cveID := fmt.Sprintf("CVE-2024-7214%d", i)
			v := newCVEVersions(t, s, cveID)
			pA, pB := fanoutPayloadFor(t, cveID, 0.31), fanoutPayloadFor(t, cveID, 0.32)
			pC1, pC2 := fanoutPayloadFor(t, cveID, 0.33), fanoutPayloadFor(t, cveID, 0.34)

			hA := v.at(5.0)
			hC := v.at(7.0)
			c := mustRecordNewFire(t, ctx, s, org.ID, r.ID, cveID, hC, pC1)
			hB := v.at(6.0)
			b := mustRecordNewFire(t, ctx, s, org.ID, r.ID, cveID, hB, pB)
			assertFanoutPayload(t, s, c, nil, "setup: C after B")
			v.at(7.0)
			if again := mustRecordFire(t, ctx, s, org.ID, r.ID, cveID, hC, pC2); again.ID != uuid.Nil {
				t.Fatalf("setup: record of C's open event returned %v, want uuid.Nil", again.ID)
			}

			if cur := v.current(); cur != hC {
				t.Fatalf("precondition: CVE at %s, want C %s", cur, hC)
			}
			if e := readAlertEventState(t, s, c); !e.LastMatchState {
				t.Fatalf("precondition: C's event is resolved, want open")
			}
			assertOwed(t, s, b, pB, "precondition: B's event")

			if tc.suppress {
				s.SetOrgSuspended(t, ctx, org.ID, true)
			}
			if stale := mustRecordFire(t, ctx, s, org.ID, r.ID, cveID, hA, pA); stale.ID == uuid.Nil {
				t.Fatalf("stale fire at A returned uuid.Nil, want an inserted event")
			}
			assertOwed(t, s, b, pB, "B's event after the stale fire at A")
		})
	}
}

// TestRecordAlertEvent_OpenEventFireRetiresNothing records a match at the CVE's current
// hash B while B's event is open, so nothing fires, and A's payload is owed. A record that
// fires nothing retires nothing. Characterization: the payload it checks survives with
// or without retirement.
func TestRecordAlertEvent_OpenEventFireRetiresNothing(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	org := s.MustCreateOrg(t, ctx, "OpenEventFireOrg")
	r := s.MustCreateAlertRule(t, ctx, org.ID, "OpenEventFireRule")
	const cveID = "CVE-2024-72150"
	v := newCVEVersions(t, s, cveID)
	pA, pB1, pB2 := fanoutPayloadFor(t, cveID, 0.41), fanoutPayloadFor(t, cveID, 0.42), fanoutPayloadFor(t, cveID, 0.43)

	hB := v.at(6.0)
	b := mustRecordNewFire(t, ctx, s, org.ID, r.ID, cveID, hB, pB1)
	hA := v.at(5.0)
	a := mustRecordNewFire(t, ctx, s, org.ID, r.ID, cveID, hA, pA)
	v.at(6.0)

	if cur := v.current(); cur != hB {
		t.Fatalf("precondition: CVE at %s, want B %s", cur, hB)
	}
	if e := readAlertEventState(t, s, b); !e.LastMatchState {
		t.Fatalf("precondition: B's event is resolved, want open")
	}
	assertOwed(t, s, a, pA, "precondition: A's event")

	if fire := mustRecordFire(t, ctx, s, org.ID, r.ID, cveID, hB, pB2); fire.ID != uuid.Nil {
		t.Errorf("record of B's open event returned %v, want uuid.Nil", fire.ID)
	}
	assertOwed(t, s, a, pA, "A's event after the record of B's open event")
}

// TestRecordAlertEvent_EqualFireTimesStillRetire gives both fires one last_fired_at with
// a test-only trigger: supersession compares hashes, not fire times, so the fire at the
// current hash B still retires A's owed payload.
func TestRecordAlertEvent_EqualFireTimesStillRetire(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	org := s.MustCreateOrg(t, ctx, "EqualFireTimesOrg")
	r := s.MustCreateAlertRule(t, ctx, org.ID, "EqualFireTimesRule")
	const cveID = "CVE-2024-72160"
	v := newCVEVersions(t, s, cveID)
	pA, pB := fanoutPayloadFor(t, cveID, 0.51), fanoutPayloadFor(t, cveID, 0.52)

	for _, ddl := range []string{
		`CREATE FUNCTION test_fixed_fire_time() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			NEW.last_fired_at := timestamptz '2026-01-01 00:00:00+00';
			IF TG_OP = 'INSERT' THEN
				NEW.first_fired_at := timestamptz '2026-01-01 00:00:00+00';
			END IF;
			RETURN NEW;
		END
		$$`,
		`CREATE TRIGGER test_fixed_fire_time BEFORE INSERT OR UPDATE ON alert_events
		FOR EACH ROW EXECUTE FUNCTION test_fixed_fire_time()`,
	} {
		if _, err := s.DB().ExecContext(ctx, ddl); err != nil {
			t.Fatalf("create fixed fire time trigger: %v", err)
		}
	}
	t.Cleanup(func() {
		for _, ddl := range []string{
			`DROP TRIGGER test_fixed_fire_time ON alert_events`,
			`DROP FUNCTION test_fixed_fire_time()`,
		} {
			if _, err := s.DB().ExecContext(context.Background(), ddl); err != nil {
				t.Errorf("drop fixed fire time trigger: %v", err)
			}
		}
	})

	a := mustRecordNewFire(t, ctx, s, org.ID, r.ID, cveID, v.at(5.0), pA)
	assertOwed(t, s, a, pA, "precondition: A's event")

	b := mustRecordNewFire(t, ctx, s, org.ID, r.ID, cveID, v.at(6.0), pB)

	if ea, eb := readAlertEventState(t, s, a), readAlertEventState(t, s, b); !ea.LastFiredAt.Equal(eb.LastFiredAt) {
		t.Fatalf("last_fired_at of A %v and B %v differ, want the trigger's one time", ea.LastFiredAt, eb.LastFiredAt)
	}
	assertFanoutPayload(t, s, a, nil, "A's event after the fire at B")
	assertFanoutPayload(t, s, b, pB, "fire at B")
}

// TestSetAlertRuleStatusIfUnchanged checks that a rule changes status only for a caller that
// read its present status and definition, whatever the rule was called then.
func TestSetAlertRuleStatusIfUnchanged(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	orgID := s.MustCreateOrg(t, ctx, "StatusIfUnchanged").ID
	otherOrgID := s.MustCreateOrg(t, ctx, "StatusIfUnchangedOther").ID
	listIDs := []uuid.UUID{uuid.New(), uuid.New()}

	activating := func(t *testing.T, name string) *store.AlertRuleRow {
		t.Helper()
		rule, err := s.CreateAlertRule(ctx, orgID, store.CreateAlertRuleParams{
			Name: name, Logic: "and", WatchlistIds: listIDs, Status: "activating",
			Conditions: json.RawMessage(`[{"field":"cvss_v3_score","operator":"gte","value":7.0}]`),
		})
		if err != nil {
			t.Fatalf("CreateAlertRule: %v", err)
		}
		return rule
	}
	finish := func(t *testing.T, scanned *store.AlertRuleRow, want bool) {
		t.Helper()
		got, err := s.AppStore.SetAlertRuleStatusIfUnchanged(ctx, scanned, "active")
		if err != nil {
			t.Fatalf("SetAlertRuleStatusIfUnchanged: %v", err)
		}
		if got != want {
			t.Errorf("SetAlertRuleStatusIfUnchanged = %v, want %v", got, want)
		}
		wantStatus := "activating"
		if want {
			wantStatus = "active"
		}
		var status string
		if err := s.DB().QueryRowContext(ctx, `SELECT status FROM alert_rules WHERE id = $1`, scanned.ID).Scan(&status); err != nil {
			t.Fatalf("read status: %v", err)
		}
		if status != wantStatus {
			t.Errorf("rule status = %q, want %q", status, wantStatus)
		}
	}

	for _, tt := range []struct {
		name   string
		differ func(scanned *store.AlertRuleRow)
		want   bool
	}{
		{"same definition", func(*store.AlertRuleRow) {}, true},
		{"other name", func(r *store.AlertRuleRow) { r.Name = "another name" }, true},
		{"other logic", func(r *store.AlertRuleRow) { r.Logic = "or" }, false},
		{"other conditions", func(r *store.AlertRuleRow) {
			r.Conditions = json.RawMessage(`[{"field":"cvss_v3_score","operator":"gte","value":7.1}]`)
		}, false},
		{"other watchlists", func(r *store.AlertRuleRow) { r.WatchlistIds = listIDs[:1] }, false},
		{"no watchlists", func(r *store.AlertRuleRow) { r.WatchlistIds = nil }, false},
		{"other status", func(r *store.AlertRuleRow) { r.Status = "active" }, false},
		{"other DSL version", func(r *store.AlertRuleRow) { r.DslVersion++ }, false},
		{"other org", func(r *store.AlertRuleRow) { r.OrgID = otherOrgID }, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			scanned := activating(t, tt.name)
			tt.differ(scanned)
			finish(t, scanned, tt.want)
		})
	}

	t.Run("other org without row-level security", func(t *testing.T) {
		scanned := activating(t, "other org without row-level security")
		scanned.OrgID = otherOrgID
		// s runs as a superuser, so only the org_id comparison keeps the orgs apart.
		if changed, err := s.SetAlertRuleStatusIfUnchanged(ctx, scanned, "active"); err != nil || changed {
			t.Errorf("SetAlertRuleStatusIfUnchanged = %v, %v; want false", changed, err)
		}
	})

	t.Run("null watchlists", func(t *testing.T) {
		rule := activating(t, "null watchlists")
		if _, err := s.DB().ExecContext(ctx, `UPDATE alert_rules SET watchlist_ids = NULL WHERE id = $1`, rule.ID); err != nil {
			t.Fatalf("clear watchlists: %v", err)
		}
		scanned, err := s.AppStore.GetAlertRule(ctx, orgID, rule.ID)
		if err != nil {
			t.Fatalf("GetAlertRule: %v", err)
		}
		finish(t, scanned, true)
	})

	t.Run("deleted rule", func(t *testing.T) {
		rule := activating(t, "deleted rule")
		if err := s.SoftDeleteAlertRule(ctx, orgID, rule.ID); err != nil {
			t.Fatalf("SoftDeleteAlertRule: %v", err)
		}
		finish(t, rule, false)
	})
}

// activationJobs returns the payloads of the pending activation jobs of the rule.
func activationJobs(t *testing.T, ctx context.Context, db *testutil.TestDB, ruleID uuid.UUID) []string {
	t.Helper()
	rows, err := db.DB().QueryContext(ctx,
		`SELECT payload FROM job_queue WHERE queue = $1 AND lock_key = $2 AND status = 'pending'`,
		store.ActivationQueue, store.ActivationLockKey(ruleID))
	if err != nil {
		t.Fatalf("read jobs: %v", err)
	}
	defer rows.Close() //nolint:errcheck
	var payloads []string
	for rows.Next() {
		var payload string
		if err := rows.Scan(&payload); err != nil {
			t.Fatalf("scan job: %v", err)
		}
		payloads = append(payloads, payload)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate jobs: %v", err)
	}
	return payloads
}

// TestAlertRule_SavedAsActivatingWithItsJob checks that a rule saved as activating, by a
// create or an edit, is saved together with its activation job: both are stored, or neither
// is when the job cannot be enqueued. A rule saved in another status gets no job.
func TestAlertRule_SavedAsActivatingWithItsJob(t *testing.T) {
	t.Parallel()
	params := func(status string) store.CreateAlertRuleParams {
		return store.CreateAlertRuleParams{
			Name: "saved with its job", Logic: "and", Status: status,
			Conditions: json.RawMessage(`[{"field":"cvss_v3_score","operator":"gte","value":7.0}]`),
		}
	}
	activate := func(rule *store.AlertRuleRow) error {
		rule.Status = "activating"
		return nil
	}
	assertJob := func(t *testing.T, ctx context.Context, db *testutil.TestDB, rule *store.AlertRuleRow) {
		t.Helper()
		got := activationJobs(t, ctx, db, rule.ID)
		if len(got) != 1 {
			t.Fatalf("activation jobs = %q, want one", got)
		}
		var payload map[string]string
		if err := json.Unmarshal([]byte(got[0]), &payload); err != nil {
			t.Fatalf("payload %q: %v", got[0], err)
		}
		if payload["rule_id"] != rule.ID.String() || payload["org_id"] != rule.OrgID.String() || len(payload) != 2 {
			t.Errorf("payload = %v, want the rule's ID and its org's", payload)
		}
	}

	t.Run("create", func(t *testing.T) {
		t.Parallel()
		ctx := t.Context()
		db := testutil.NewTestDB(t)
		orgID := db.MustCreateOrg(t, ctx, "saved with its job").ID
		rule, err := db.AppStore.CreateAlertRule(ctx, orgID, params("activating"))
		if err != nil {
			t.Fatalf("CreateAlertRule: %v", err)
		}
		assertJob(t, ctx, db, rule)
	})

	t.Run("edit", func(t *testing.T) {
		t.Parallel()
		ctx := t.Context()
		db := testutil.NewTestDB(t)
		orgID := db.MustCreateOrg(t, ctx, "saved with its job").ID
		rule, err := db.AppStore.CreateAlertRule(ctx, orgID, params("draft"))
		if err != nil {
			t.Fatalf("CreateAlertRule: %v", err)
		}
		if jobs := activationJobs(t, ctx, db, rule.ID); len(jobs) != 0 {
			t.Errorf("activation jobs of a draft = %q, want none", jobs)
		}
		if _, _, err := db.AppStore.UpdateAlertRule(ctx, orgID, rule.ID, activate); err != nil {
			t.Fatalf("UpdateAlertRule: %v", err)
		}
		assertJob(t, ctx, db, rule)
	})

	t.Run("job cannot be enqueued", func(t *testing.T) {
		t.Parallel()
		ctx := t.Context()
		db := testutil.NewTestDB(t)
		orgID := db.MustCreateOrg(t, ctx, "saved with its job").ID
		draft, err := db.AppStore.CreateAlertRule(ctx, orgID, params("draft"))
		if err != nil {
			t.Fatalf("CreateAlertRule: %v", err)
		}
		if _, err := db.DB().ExecContext(ctx, `ALTER TABLE job_queue ADD CONSTRAINT refuse_jobs CHECK (false) NOT VALID`); err != nil {
			t.Fatalf("refuse jobs: %v", err)
		}

		refused := params("activating")
		refused.Name = "refused"
		if rule, err := db.AppStore.CreateAlertRule(ctx, orgID, refused); err == nil || !strings.Contains(err.Error(), "refuse_jobs") {
			t.Errorf("CreateAlertRule = %+v, %v; want the job's error", rule, err)
		}
		if _, after, err := db.AppStore.UpdateAlertRule(ctx, orgID, draft.ID, activate); err == nil || !strings.Contains(err.Error(), "refuse_jobs") {
			t.Errorf("UpdateAlertRule = %+v, %v; want the job's error", after, err)
		}
		rules, err := db.AppStore.ListAlertRules(ctx, orgID, nil, nil, nil, 10)
		if err != nil {
			t.Fatalf("ListAlertRules: %v", err)
		}
		if len(rules) != 1 || rules[0].ID != draft.ID || rules[0].Status != "draft" {
			t.Errorf("rules = %+v, want the draft alone, unchanged", rules)
		}
	})

	// The commit itself fails here, after the job was enqueued without an error.
	t.Run("rule cannot be committed", func(t *testing.T) {
		t.Parallel()
		ctx := t.Context()
		db := testutil.NewTestDB(t)
		orgID := db.MustCreateOrg(t, ctx, "saved with its job").ID
		draft, err := db.AppStore.CreateAlertRule(ctx, orgID, params("draft"))
		if err != nil {
			t.Fatalf("CreateAlertRule: %v", err)
		}
		if _, err := db.DB().ExecContext(ctx, `
			CREATE FUNCTION refuse_commit() RETURNS trigger LANGUAGE plpgsql AS
				$$ BEGIN RAISE EXCEPTION 'refuse_commit'; END $$;
			CREATE CONSTRAINT TRIGGER refuse_commit AFTER INSERT OR UPDATE ON alert_rules
				DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION refuse_commit()`); err != nil {
			t.Fatalf("refuse commits: %v", err)
		}

		refused := params("activating")
		refused.Name = "refused"
		if rule, err := db.AppStore.CreateAlertRule(ctx, orgID, refused); err == nil || !strings.Contains(err.Error(), "refuse_commit") {
			t.Errorf("CreateAlertRule = %+v, %v; want the commit's error", rule, err)
		}
		if _, after, err := db.AppStore.UpdateAlertRule(ctx, orgID, draft.ID, activate); err == nil || !strings.Contains(err.Error(), "refuse_commit") {
			t.Errorf("UpdateAlertRule = %+v, %v; want the commit's error", after, err)
		}
		var jobs int
		if err := db.DB().QueryRowContext(ctx, `SELECT count(*) FROM job_queue WHERE queue = $1`, store.ActivationQueue).Scan(&jobs); err != nil {
			t.Fatalf("count jobs: %v", err)
		}
		if jobs != 0 {
			t.Errorf("activation jobs = %d, want none without a saved rule", jobs)
		}
	})
}
