// ABOUTME: Tests RecordActivationAlertEvents and RecordSuspendedOrgAlertEvents, which write a page of suppressed matches in one statement.
// ABOUTME: Compares its rows with the per-event RecordAlertEvent path, and checks the feed lock, the CVE guard, the reopen time and a retention delete.
package store_test

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/feed"
	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// ingestCVEs adds each CVE through the merge pipeline as an NVD record with no other
// fields. The activation writer only checks that a CVE still exists, so no other field
// matters here.
func ingestCVEs(t *testing.T, s *testutil.TestDB, cveIDs ...string) {
	t.Helper()
	specs := make([]testutil.CVESpec, len(cveIDs))
	for i, id := range cveIDs {
		specs[i].ID = id
	}
	s.IngestCVEs(t, context.Background(), "nvd", specs)
}

// activationEventRow is the part of an alert event that the activation writers decide.
// Moved reports whether the event's feed position changed during the write under test.
type activationEventRow struct {
	CVEID            string
	MaterialHash     string
	LastMatchState   bool
	SuppressDelivery bool
	TimesFired       int32
	Moved            bool
}

// readActivationEvents returns ruleID's events sorted by CVE and hash, comparing each
// feed position with the one in before.
func readActivationEvents(t *testing.T, s *testutil.TestDB, ruleID uuid.UUID, before map[string]int64) []activationEventRow {
	t.Helper()
	rows, err := s.DB().QueryContext(context.Background(), `
		SELECT cve_id, material_hash, last_match_state, suppress_delivery, times_fired, feed_seq
		FROM alert_events WHERE rule_id = $1 ORDER BY cve_id, material_hash`, ruleID)
	if err != nil {
		t.Fatalf("read events: %v", err)
	}
	defer rows.Close() //nolint:errcheck
	var out []activationEventRow
	for rows.Next() {
		var r activationEventRow
		var seq int64
		if err := rows.Scan(&r.CVEID, &r.MaterialHash, &r.LastMatchState, &r.SuppressDelivery, &r.TimesFired, &seq); err != nil {
			t.Fatalf("scan event: %v", err)
		}
		prev, ok := before[r.CVEID+"|"+r.MaterialHash]
		r.Moved = !ok || prev != seq
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate events: %v", err)
	}
	return out
}

// feedPositions returns ruleID's feed positions keyed by "cve|hash".
func feedPositions(t *testing.T, s *testutil.TestDB, ruleID uuid.UUID) map[string]int64 {
	t.Helper()
	rows, err := s.DB().QueryContext(context.Background(),
		`SELECT cve_id, material_hash, feed_seq FROM alert_events WHERE rule_id = $1`, ruleID)
	if err != nil {
		t.Fatalf("read feed positions: %v", err)
	}
	defer rows.Close() //nolint:errcheck
	out := map[string]int64{}
	for rows.Next() {
		var cve, hash string
		var seq int64
		if err := rows.Scan(&cve, &hash, &seq); err != nil {
			t.Fatalf("scan feed position: %v", err)
		}
		out[cve+"|"+hash] = seq
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate feed positions: %v", err)
	}
	return out
}

// TestRecordActivationAlertEvents_MatchesPerEventPath gives two rules the same history
// and the same page of matches. One rule's page is written match by match with
// RecordAlertEvent, skipping a CVE that no longer exists. The other's page is written by
// RecordActivationAlertEvents. The resulting events must be the same.
func TestRecordActivationAlertEvents_MatchesPerEventPath(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	org := s.MustCreateOrg(t, ctx, "ActivationPageOrg")

	const (
		newCVE      = "CVE-2024-85001" // no event yet
		openCVE     = "CVE-2024-85002" // open event at the matched hash, delivered
		resolvedCVE = "CVE-2024-85003" // resolved event at the matched hash
		rehashedCVE = "CVE-2024-85004" // resolved event at an earlier hash only
		missingCVE  = "CVE-2024-85005" // renamed away: no cves row
		repeatedCVE = "CVE-2024-85006" // appears twice in the page
	)
	ingestCVEs(t, s, newCVE, openCVE, resolvedCVE, rehashedCVE, repeatedCVE)

	page := []store.AlertEventMatch{
		{CVEID: newCVE, MaterialHash: "h"},
		{CVEID: openCVE, MaterialHash: "h"},
		{CVEID: resolvedCVE, MaterialHash: "h"},
		{CVEID: rehashedCVE, MaterialHash: "h2"},
		{CVEID: missingCVE, MaterialHash: "h"},
		{CVEID: repeatedCVE, MaterialHash: "h"},
		{CVEID: repeatedCVE, MaterialHash: "h"},
	}

	setUp := func(name string) uuid.UUID {
		rule := s.MustCreateAlertRule(t, ctx, org.ID, name)
		for _, e := range []struct{ cve, hash string }{{openCVE, "h"}, {resolvedCVE, "h"}, {rehashedCVE, "h1"}} {
			if _, _, err := s.RecordAlertEvent(ctx, org.ID, rule.ID, e.cve, e.hash, testutil.FirePayload(e.cve), nil); err != nil {
				t.Fatalf("setup RecordAlertEvent %s: %v", e.cve, err)
			}
		}
		for _, cve := range []string{resolvedCVE, rehashedCVE} {
			if _, err := s.ResolveAlertEvent(ctx, rule.ID, org.ID, cve, nil, nil); err != nil {
				t.Fatalf("setup ResolveAlertEvent %s: %v", cve, err)
			}
		}
		return rule.ID
	}

	perEventRule := setUp("ActivationPagePerEvent")
	perEventBefore := feedPositions(t, s, perEventRule)
	// The per-event path records fires with delivery suppressed while the org is suspended.
	s.SetOrgSuspended(t, ctx, org.ID, true)
	for _, m := range page {
		var exists bool
		if err := s.DB().QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM cves WHERE cve_id = $1)`, m.CVEID).Scan(&exists); err != nil {
			t.Fatalf("check CVE %s: %v", m.CVEID, err)
		}
		if !exists {
			continue
		}
		if _, _, err := s.RecordAlertEvent(ctx, org.ID, perEventRule, m.CVEID, m.MaterialHash, testutil.FirePayload(m.CVEID), nil); err != nil {
			t.Fatalf("RecordAlertEvent %s: %v", m.CVEID, err)
		}
	}
	s.SetOrgSuspended(t, ctx, org.ID, false)
	want := readActivationEvents(t, s, perEventRule, perEventBefore)

	pageRule := setUp("ActivationPageBatched")
	pageBefore := feedPositions(t, s, pageRule)
	written, err := s.RecordActivationAlertEvents(ctx, org.ID, pageRule, page)
	if err != nil {
		t.Fatalf("RecordActivationAlertEvents: %v", err)
	}
	got := readActivationEvents(t, s, pageRule, pageBefore)

	if !slices.Equal(got, want) {
		t.Fatalf("events written as a page differ from the per-event path\n got: %+v\nwant: %+v", got, want)
	}
	// new, resolved (reopened), rehashed (new row at h2), repeated (once).
	if written != 4 {
		t.Errorf("written = %d, want 4 (three inserts and one reopen)", written)
	}

	// Spot-check the expectations the comparison relies on, so a shared mistake in
	// both paths cannot pass unnoticed.
	byKey := map[string]activationEventRow{}
	for _, r := range got {
		byKey[r.CVEID+"|"+r.MaterialHash] = r
	}
	if _, ok := byKey[missingCVE+"|h"]; ok {
		t.Error("an event was recorded for a CVE that no longer exists")
	}
	if r := byKey[newCVE+"|h"]; !r.LastMatchState || !r.SuppressDelivery || r.TimesFired != 1 || !r.Moved {
		t.Errorf("new event = %+v, want open, suppressed, fired once, at a new position", r)
	}
	if r := byKey[openCVE+"|h"]; !r.LastMatchState || r.SuppressDelivery || r.TimesFired != 1 || r.Moved {
		t.Errorf("already-open event = %+v, want it unchanged", r)
	}
	if r := byKey[resolvedCVE+"|h"]; !r.LastMatchState || !r.SuppressDelivery || r.TimesFired != 2 || !r.Moved {
		t.Errorf("reopened event = %+v, want open, suppressed, fired twice, at a new position", r)
	}
	if r := byKey[rehashedCVE+"|h1"]; r.LastMatchState || r.Moved {
		t.Errorf("event at the earlier hash = %+v, want it left resolved", r)
	}
	if r := byKey[repeatedCVE+"|h"]; !r.LastMatchState || r.TimesFired != 1 {
		t.Errorf("repeated match = %+v, want one open event fired once", r)
	}

	// Writing the same page again changes nothing.
	again, err := s.RecordActivationAlertEvents(ctx, org.ID, pageRule, page)
	if err != nil {
		t.Fatalf("RecordActivationAlertEvents (again): %v", err)
	}
	if again != 0 {
		t.Errorf("second write of the same page wrote %d events, want 0", again)
	}

	if n, err := s.RecordActivationAlertEvents(ctx, org.ID, pageRule, nil); err != nil || n != 0 {
		t.Errorf("empty page: written %d, err %v; want 0, nil", n, err)
	}
}

// TestRecordSuspendedOrgAlertEvents writes a page for an org that was suspended when its
// rules were loaded. While the org is active the method writes nothing and reports it
// active; while it is suspended it writes the page with delivery suppressed, as an
// activation page is written.
func TestRecordSuspendedOrgAlertEvents(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	org := s.MustCreateOrg(t, ctx, "SuspendedPageOrg")
	rule := s.MustCreateAlertRule(t, ctx, org.ID, "SuspendedPageRule")

	const newCVE, resolvedCVE = "CVE-2024-87401", "CVE-2024-87402"
	ingestCVEs(t, s, newCVE, resolvedCVE)
	resolvedID := mustSeedResolvedEvent(t, ctx, s, org.ID, rule.ID, resolvedCVE, "h", false)
	page := []store.AlertEventMatch{{CVEID: newCVE, MaterialHash: "h"}, {CVEID: resolvedCVE, MaterialHash: "h"}}

	before := feedPositions(t, s, rule.ID)
	written, suspended, err := s.RecordSuspendedOrgAlertEvents(ctx, org.ID, rule.ID, page, nil)
	if err != nil {
		t.Fatalf("RecordSuspendedOrgAlertEvents (active org): %v", err)
	}
	if written != 0 || suspended {
		t.Errorf("active org: written %d, orgSuspended %v; want 0, false", written, suspended)
	}
	if after := feedPositions(t, s, rule.ID); !maps.Equal(after, before) {
		t.Errorf("active org: events changed from %v to %v, want nothing written", before, after)
	}

	s.SetOrgSuspended(t, ctx, org.ID, true)
	written, suspended, err = s.RecordSuspendedOrgAlertEvents(ctx, org.ID, rule.ID, page, nil)
	if err != nil {
		t.Fatalf("RecordSuspendedOrgAlertEvents (suspended org): %v", err)
	}
	if written != 2 || !suspended {
		t.Errorf("suspended org: written %d, orgSuspended %v; want 2, true", written, suspended)
	}
	got := readActivationEvents(t, s, rule.ID, before)
	want := []activationEventRow{
		{CVEID: newCVE, MaterialHash: "h", LastMatchState: true, SuppressDelivery: true, TimesFired: 1, Moved: true},
		{CVEID: resolvedCVE, MaterialHash: "h", LastMatchState: true, SuppressDelivery: true, TimesFired: 2, Moved: true},
	}
	if !slices.Equal(got, want) {
		t.Errorf("suspended org: events\n got: %+v\nwant: %+v", got, want)
	}
	if e := readAlertEventState(t, s, resolvedID); !e.LastMatchState {
		t.Errorf("resolved event after the suspended page = %+v, want it reopened", e)
	}
}

// TestRecordSuspendedOrgAlertEvents_Supersession checks which owed payloads a suspended
// org's page retires. Only a pair the page inserts or reopens at its CVE's current hash
// retires the payloads of the rule's events for that CVE at other hashes. The org is
// suspended before each page call.
func TestRecordSuspendedOrgAlertEvents_Supersession(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	writePage := func(t *testing.T, orgID, ruleID uuid.UUID, page []store.AlertEventMatch) int64 {
		t.Helper()
		s.SetOrgSuspended(t, ctx, orgID, true)
		n, suspended, err := s.RecordSuspendedOrgAlertEvents(ctx, orgID, ruleID, page, nil)
		if err != nil {
			t.Fatalf("RecordSuspendedOrgAlertEvents: %v", err)
		}
		if !suspended {
			t.Fatalf("RecordSuspendedOrgAlertEvents reported the org active while it was suspended")
		}
		return n
	}

	// An already-open pair repeated in the page fires nothing, and a CVE missing from cves
	// is skipped, so neither retires anything. Characterization: the payloads it checks
	// survive with or without retirement.
	t.Run("open pair and missing CVE", func(t *testing.T) {
		org := s.MustCreateOrg(t, ctx, "PageSupersessionOpenOrg")
		r := s.MustCreateAlertRule(t, ctx, org.ID, "PageSupersessionOpenRule")
		const cveX, cveM = "CVE-2024-72170", "CVE-2024-72171"
		x := newCVEVersions(t, s, cveX)
		pA, pB, pM := fanoutPayloadFor(t, cveX, 0.61), fanoutPayloadFor(t, cveX, 0.62), fanoutPayloadFor(t, cveM, 0.63)

		hB := x.at(6.0)
		b := mustRecordNewFire(t, ctx, s, org.ID, r.ID, cveX, hB, pB)
		hA := x.at(5.0)
		a := mustRecordNewFire(t, ctx, s, org.ID, r.ID, cveX, hA, pA)
		x.at(6.0)
		m := mustRecordNewFire(t, ctx, s, org.ID, r.ID, cveM, "m1", pM)

		if cur := x.current(); cur != hB {
			t.Fatalf("precondition: X at %s, want B %s", cur, hB)
		}
		if e := readAlertEventState(t, s, b); !e.LastMatchState {
			t.Fatalf("precondition: B's event is resolved, want open")
		}
		assertOwed(t, s, a, pA, "precondition: X's event at A")
		assertOwed(t, s, m, pM, "precondition: M's event")
		var inCVEs bool
		if err := s.DB().QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM cves WHERE cve_id = $1)`, cveM).Scan(&inCVEs); err != nil {
			t.Fatalf("read cves for %s: %v", cveM, err)
		}
		if inCVEs {
			t.Fatalf("precondition: %s has a cves row, want none", cveM)
		}

		n := writePage(t, org.ID, r.ID, []store.AlertEventMatch{
			{CVEID: cveX, MaterialHash: hB}, {CVEID: cveX, MaterialHash: hB}, {CVEID: cveM, MaterialHash: "m2"},
		})
		if n != 0 {
			t.Errorf("page counted %d, want 0", n)
		}
		assertOwed(t, s, a, pA, "X's event at A after the page")
		assertOwed(t, s, m, pM, "M's event after the page")
		if _, ok := readEventByKey(t, s, r.ID, cveM, "m2"); ok {
			t.Errorf("the page recorded an event for %s, which is not in cves", cveM)
		}
	})

	// A pair the rule has no event for, repeated at the CVE's current hash, fires once and
	// retires the owed payload at the older hash.
	t.Run("unseen pair repeated", func(t *testing.T) {
		org := s.MustCreateOrg(t, ctx, "PageSupersessionUnseenOrg")
		r := s.MustCreateAlertRule(t, ctx, org.ID, "PageSupersessionUnseenRule")
		const cveY = "CVE-2024-72180"
		y := newCVEVersions(t, s, cveY)
		pA := fanoutPayloadFor(t, cveY, 0.71)

		a := mustRecordNewFire(t, ctx, s, org.ID, r.ID, cveY, y.at(5.0), pA)
		hB := y.at(6.0)

		assertOwed(t, s, a, pA, "precondition: Y's event at A")
		if cur := y.current(); cur != hB {
			t.Fatalf("precondition: Y at %s, want B %s", cur, hB)
		}
		if _, ok := readEventByKey(t, s, r.ID, cveY, hB); ok {
			t.Fatalf("precondition: Y has an event at B, want none")
		}

		n := writePage(t, org.ID, r.ID, []store.AlertEventMatch{{CVEID: cveY, MaterialHash: hB}, {CVEID: cveY, MaterialHash: hB}})
		if n != 1 {
			t.Errorf("page counted %d, want 1", n)
		}
		assertFanoutPayload(t, s, a, nil, "Y's event at A after the page")
		b := eventIDAt(t, s, r.ID, cveY, hB)
		if e := readAlertEventState(t, s, b); !e.LastMatchState || !e.SuppressDelivery {
			t.Errorf("Y's event at B = %+v, want open and suppressed", e)
		}
		assertFanoutPayload(t, s, b, nil, "Y's event at B")
	})

	// A page with two hashes of one CVE, one of them current, retires a third hash's owed
	// payload without error.
	t.Run("two hashes and a third owed", func(t *testing.T) {
		org := s.MustCreateOrg(t, ctx, "PageSupersessionTwoHashOrg")
		r := s.MustCreateAlertRule(t, ctx, org.ID, "PageSupersessionTwoHashRule")
		const cveZ = "CVE-2024-72190"
		z := newCVEVersions(t, s, cveZ)
		pT := fanoutPayloadFor(t, cveZ, 0.81)

		tID := mustRecordNewFire(t, ctx, s, org.ID, r.ID, cveZ, z.at(5.0), pT)
		hO := z.at(6.0)
		hC := z.at(7.0)

		assertOwed(t, s, tID, pT, "precondition: Z's event at T")
		if cur := z.current(); cur != hC {
			t.Fatalf("precondition: Z at %s, want C %s", cur, hC)
		}

		n := writePage(t, org.ID, r.ID, []store.AlertEventMatch{{CVEID: cveZ, MaterialHash: hC}, {CVEID: cveZ, MaterialHash: hO}})
		if n != 2 {
			t.Errorf("page counted %d, want 2", n)
		}
		assertFanoutPayload(t, s, tID, nil, "Z's event at T after the page")
	})
}

// TestRecordActivationAlertEvents_FullPage writes a page of 1,000 matches, the size of
// an activation page, and checks each gets its own feed position.
func TestRecordActivationAlertEvents_FullPage(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	org := s.MustCreateOrg(t, ctx, "ActivationFullPageOrg")
	rule := s.MustCreateAlertRule(t, ctx, org.ID, "ActivationFullPageRule")

	page := make([]store.AlertEventMatch, 1000)
	ids := make([]string, len(page))
	for i := range page {
		ids[i] = fmt.Sprintf("CVE-2024-9%05d", i)
		page[i] = store.AlertEventMatch{CVEID: ids[i], MaterialHash: "h"}
	}
	ingestCVEs(t, s, ids...)

	written, err := s.RecordActivationAlertEvents(ctx, org.ID, rule.ID, page)
	if err != nil {
		t.Fatalf("RecordActivationAlertEvents: %v", err)
	}
	if written != int64(len(page)) {
		t.Fatalf("written = %d, want %d", written, len(page))
	}
	var events, positions int
	if err := s.DB().QueryRowContext(ctx,
		`SELECT count(*), count(DISTINCT feed_seq) FROM alert_events WHERE rule_id = $1 AND suppress_delivery`,
		rule.ID).Scan(&events, &positions); err != nil {
		t.Fatalf("count events: %v", err)
	}
	if events != len(page) || positions != len(page) {
		t.Errorf("suppressed events %d with %d distinct positions, want %d of each", events, positions, len(page))
	}
}

// TestRecordActivationAlertEvents_TakesFeedLock checks that a page write waits for the
// org's feed lock, like every other writer of feed positions.
func TestRecordActivationAlertEvents_TakesFeedLock(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	org := s.MustCreateOrg(t, ctx, "ActivationFeedLockOrg")
	rule := s.MustCreateAlertRule(t, ctx, org.ID, "ActivationFeedLockRule")
	const cve = "CVE-2024-86001"
	ingestCVEs(t, s, cve)

	holder := mustBegin(t, s.DB())
	mustExec(t, holder, lockFeedSQL, org.ID)

	type result struct {
		written int64
		err     error
	}
	done := make(chan result, 1)
	go func() {
		n, err := s.RecordActivationAlertEvents(ctx, org.ID, rule.ID, []store.AlertEventMatch{{CVEID: cve, MaterialHash: "h"}})
		done <- result{n, err}
	}()
	waitForFeedLockWaiters(t, s, org.ID, 1)
	select {
	case r := <-done:
		t.Fatalf("RecordActivationAlertEvents returned (%d, %v) while the feed lock was held", r.written, r.err)
	default:
	}

	mustCommit(t, holder)
	if r := <-done; r.err != nil || r.written != 1 {
		t.Fatalf("after the lock was released: written %d, err %v; want 1, nil", r.written, r.err)
	}
}

// TestRecordActivationAlertEvents_AppRole writes and reopens a page through the
// application role, which needs USAGE on the feed sequence and SELECT on cves.
func TestRecordActivationAlertEvents_AppRole(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	org := s.MustCreateOrg(t, ctx, "ActivationAppRoleOrg")
	rule := s.MustCreateAlertRule(t, ctx, org.ID, "ActivationAppRoleRule")
	const cve = "CVE-2024-86101"
	ingestCVEs(t, s, cve)
	page := []store.AlertEventMatch{{CVEID: cve, MaterialHash: "h"}}

	if n, err := s.AppStore.RecordActivationAlertEvents(ctx, org.ID, rule.ID, page); err != nil || n != 1 {
		t.Fatalf("AppStore.RecordActivationAlertEvents (insert): written %d, err %v", n, err)
	}
	if _, err := s.AppStore.ResolveAlertEvent(ctx, rule.ID, org.ID, cve, nil, nil); err != nil {
		t.Fatalf("AppStore.ResolveAlertEvent: %v", err)
	}
	if n, err := s.AppStore.RecordActivationAlertEvents(ctx, org.ID, rule.ID, page); err != nil || n != 1 {
		t.Fatalf("AppStore.RecordActivationAlertEvents (reopen): written %d, err %v", n, err)
	}
}

// TestRecordActivationAlertEvents_RetentionDeletesEventDuringPage has retention delete an
// expired, resolved event while a page that matches it is being recorded. The retention
// transaction holds the event's row lock while the page write waits on it, then deletes
// the row and commits. The fire must not be lost: the page records a new event for it.
func TestRecordActivationAlertEvents_RetentionDeletesEventDuringPage(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	org := s.MustCreateOrg(t, ctx, "ActivationRetentionRaceOrg")
	rule := s.MustCreateAlertRule(t, ctx, org.ID, "ActivationRetentionRaceRule")
	const cve = "CVE-2024-86201"
	// The page skips a pair whose CVE has no cves row, before it could wait on the event.
	ingestPatch(t, s, "nvd", feed.CanonicalPatch{CVEID: cve})

	oldID := mustSeedResolvedEvent(t, ctx, s, org.ID, rule.ID, cve, "h", false)
	backdateAlertEvent(t, s, oldID, 400*24*time.Hour)

	retention := mustBegin(t, s.DB())
	mustExec(t, retention, "SET LOCAL app.bypass_rls = 'on'")
	mustExec(t, retention, `SELECT id FROM alert_events WHERE id = $1 FOR UPDATE`, oldID)

	res, done := startHeldCall(t, ctx, func() { _ = retention.Rollback() }, func(ctx context.Context) (int64, error) {
		return s.RecordActivationAlertEvents(ctx, org.ID, rule.ID, []store.AlertEventMatch{{CVEID: cve, MaterialHash: "h"}})
	})

	s.WaitForLockWait(t, ctx, "alert_events", done)
	mustExec(t, retention, `DELETE FROM alert_events WHERE id = $1`, oldID)
	mustCommit(t, retention)

	got := <-res
	if got.err != nil {
		t.Fatalf("RecordActivationAlertEvents: %v", got.err)
	}
	if got.val != 1 {
		t.Errorf("written = %d, want 1: the fire was lost when retention deleted the event", got.val)
	}
	var id uuid.UUID
	err := s.DB().QueryRowContext(ctx,
		`SELECT id FROM alert_events WHERE rule_id = $1 AND cve_id = $2 AND material_hash = 'h'`,
		rule.ID, cve).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		t.Fatal("no event for the pair: the fire was lost when retention deleted the event")
	}
	if err != nil {
		t.Fatalf("read event: %v", err)
	}
	if id == oldID {
		t.Fatalf("the pair's event is the deleted event %v, want a new event", oldID)
	}
	if e := readAlertEventState(t, s, id); !e.LastMatchState || !e.SuppressDelivery || e.TimesFired != 1 {
		t.Errorf("recorded event = %+v, want open, suppressed, fired once", e)
	}
}

// TestRecordActivationAlertEvents_ReopenTimeIsRecordingStatementStart has a test trigger
// compare a page reopen's last_fired_at with statement_timestamp() inside the page
// statement. The page's transaction first waits for the org's feed lock, held by the
// test, so the transaction's start and the page statement's start differ. The reopened
// event keeps its ID and first fire, and retention with a cutoff after its old fire
// keeps it.
func TestRecordActivationAlertEvents_ReopenTimeIsRecordingStatementStart(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	org := s.MustCreateOrg(t, ctx, "ActivationReopenTimeOrg")
	rule := s.MustCreateAlertRule(t, ctx, org.ID, "ActivationReopenTimeRule")
	const cve = "CVE-2024-86301"
	ingestPatch(t, s, "nvd", feed.CanonicalPatch{CVEID: cve})

	id := mustSeedResolvedEvent(t, ctx, s, org.ID, rule.ID, cve, "h", false)
	backdateAlertEvent(t, s, id, 400*24*time.Hour)
	before := readAlertEventState(t, s, id)
	readReopenTimes := installReopenTimeProbe(t, ctx, s)

	holder := mustBegin(t, s.DB())
	mustExec(t, holder, lockFeedSQL, org.ID)

	res, done := startHeldCall(t, ctx, func() { _ = holder.Rollback() }, func(ctx context.Context) (int64, error) {
		return s.RecordActivationAlertEvents(ctx, org.ID, rule.ID, []store.AlertEventMatch{{CVEID: cve, MaterialHash: "h"}})
	})

	s.WaitForLockWait(t, ctx, "LockAlertEventFeed", done)
	mustCommit(t, holder)

	got := <-res
	if got.err != nil || got.val != 1 {
		t.Fatalf("RecordActivationAlertEvents: written %d, err %v; want 1, nil", got.val, got.err)
	}
	if recorded := readReopenTimes(); len(recorded) != 1 || !recorded[0] {
		t.Errorf("reopens recorded = %v, want one whose last_fired_at is the page statement's start", recorded)
	}
	after := readAlertEventState(t, s, id)
	if !after.LastMatchState || after.TimesFired != before.TimesFired+1 {
		t.Errorf("event after the page = %+v, want open with times_fired %d", after, before.TimesFired+1)
	}
	if !after.FirstFiredAt.Equal(before.FirstFiredAt) {
		t.Errorf("first_fired_at = %v, want it kept at %v", after.FirstFiredAt, before.FirstFiredAt)
	}

	cutoff := time.Now().Add(-365 * 24 * time.Hour)
	n, err := s.CleanupAlertEvents(ctx, []uuid.UUID{org.ID}, cutoff, 100)
	if err != nil {
		t.Fatalf("CleanupAlertEvents: %v", err)
	}
	if n != 0 {
		t.Errorf("deleted = %d, want 0 (the event fired again after the cutoff)", n)
	}
	if e := readAlertEventState(t, s, id); !e.LastMatchState {
		t.Errorf("event after cleanup = %+v, want it kept and open", e)
	}
}
