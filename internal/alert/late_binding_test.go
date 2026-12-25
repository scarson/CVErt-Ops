// ABOUTME: Tests that a late-binding CVE rename moves alerts, rewrites or retires their fan-out payloads, and which alerts are then sent.
// ABOUTME: The promoting merge runs as the application role, so row-level security applies to it.
package alert_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"

	"github.com/scarson/cvert-ops/internal/alert"
	"github.com/scarson/cvert-ops/internal/feed"
	"github.com/scarson/cvert-ops/internal/merge"
	"github.com/scarson/cvert-ops/internal/notify"
	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
)

func kevPatch(cveID, sourceID string) feed.CanonicalPatch {
	inKEV := true
	return feed.CanonicalPatch{CVEID: cveID, SourceID: sourceID, InCISAKEV: &inKEV}
}

func eventFor(t *testing.T, ctx context.Context, f *cveListFixture, cveID string) (uuid.UUID, bool) {
	t.Helper()
	var id uuid.UUID
	var open bool
	if err := f.db.QueryRowContext(ctx,
		`SELECT id, last_match_state FROM alert_events WHERE rule_id = $1 AND cve_id = $2`, f.rule.ID, cveID).Scan(&id, &open); err != nil {
		t.Fatalf("read event for %s: %v", cveID, err)
	}
	return id, open
}

// feedSeqOf returns the event's position in the ascending alert-event feed.
func feedSeqOf(t *testing.T, ctx context.Context, f *cveListFixture, id uuid.UUID) int64 {
	t.Helper()
	var seq int64
	if err := f.db.QueryRowContext(ctx, `SELECT feed_seq FROM alert_events WHERE id = $1`, id).Scan(&seq); err != nil {
		t.Fatalf("read feed_seq of %s: %v", id, err)
	}
	return seq
}

// canonicalState is what the canonical CVE ID holds for the rule when a rename moves the
// source ID's event onto it.
type canonicalState int

const (
	canonicalNone                    canonicalState = iota // no event
	canonicalOpenSameHash                                  // an open event at the source event's hash
	canonicalResolvedSameHash                              // a resolved event at the source event's hash, its payload claimed
	canonicalOpenOtherHash                                 // an open event at another hash, its payload owed
	canonicalOpenOtherHashSuppressed                       // an open event at another hash, fired while the org was suspended
	canonicalResolvedOtherHash                             // a resolved event at another hash, its payload claimed
)

// sourceState is the state of the source ID's event when the rename runs.
type sourceState int

const (
	sourceOpen             sourceState = iota // open, its payload owed
	sourceResolvedLeftover                    // resolved, its payload left over
	sourceClaimed                             // open, its payload already claimed
)

const (
	renameNative    = "GHSA-rename-fixture"
	renameCanonical = "CVE-2026-40010"
	// renameUnlisted is a CVE ID outside the corpus, so a watchlist holding only it
	// matches neither fixture CVE.
	renameUnlisted = "CVE-2026-49999"
	// renameCanonicalScore is the CVSS v3 score that gives the canonical CVE a hash of its
	// own in the other-hash states.
	renameCanonicalScore = 9.8
	// renameEPSSNative and renameEPSSSource are the source ID and its advisory in the
	// EPSS-only variant. The EPSS feed scores only CVE IDs, so there the advisory is first
	// stored under another CVE ID, which the promotion renames.
	renameEPSSNative = "CVE-2026-40011"
	renameEPSSSource = "GHSA-rename-epss"
	// renameEPSSScore is both CVEs' EPSS score in the EPSS-only variant, above the rule's
	// threshold.
	renameEPSSScore = 0.9
)

// epssOnlyCondition is the EPSS-only variant's rule condition.
const epssOnlyCondition = `[{"field":"epss_score","operator":"gt","value":0.5}]`

// renameFixture is one org whose rule has events on a source ID and on its canonical CVE
// ID, as canonicalState and sourceState describe, after the merge that promotes the
// source advisory to the canonical ID. The recording dispatcher claims nothing, so every
// stored payload stays on its event.
type renameFixture struct {
	*cveListFixture
	native, canonical string
	nativeSource      string    // the source ID of the advisory the promotion moves
	epssOnly          bool      // the rule's only condition is on epss_score
	canonicalEvent    uuid.UUID // uuid.Nil for canonicalNone
	canonicalPayload  json.RawMessage
	sourceEvent       uuid.UUID
	sourcePayload     json.RawMessage // the source event's payload before the promotion
	sourceFeedSeq     int64           // the source event's feed position before the promotion
	sourceResolvedAt  sql.NullTime    // the source event's resolved_at before the promotion
}

// renameEvent is the stored state of one alert event.
type renameEvent struct {
	cveID      string
	open       bool
	suppressed bool
	hash       string
	payload    json.RawMessage // nil when null
	feedSeq    int64
}

// newRenameFixture builds the canonical and source events and runs the promotion. The
// rule matches through its watchlist of CVE IDs, and both CVEs are in KEV, so each step
// sets the full watchlist to decide what matches. Every state is checked before the
// promotion.
func newRenameFixture(t *testing.T, canonical canonicalState, source sourceState) *renameFixture {
	t.Helper()
	return buildRenameFixture(t, canonical, source, false)
}

// newEPSSOnlyRenameFixture is newRenameFixture with a rule whose only condition is on
// epss_score, bound to the same watchlist. Both CVEs get an EPSS score above its
// threshold through the EPSS adapter. Its events are fired and resolved by the EPSS
// evaluation path, which evaluates every CVE it selects, not one CVE.
func newEPSSOnlyRenameFixture(t *testing.T, canonical canonicalState, source sourceState) *renameFixture {
	t.Helper()
	return buildRenameFixture(t, canonical, source, true)
}

func buildRenameFixture(t *testing.T, canonical canonicalState, source sourceState, epssOnly bool) *renameFixture {
	t.Helper()
	tdb := testutil.NewTestDB(t)
	ctx := context.Background()
	f := &renameFixture{native: renameNative, nativeSource: renameNative, canonical: renameCanonical, epssOnly: epssOnly}
	if epssOnly {
		f.native, f.nativeSource = renameEPSSNative, renameEPSSSource
	}

	// The CVEs: the same material content gives both one hash, and a CVSS v3 score on the
	// canonical CVE gives it a hash of its own. The EPSS score is not part of the hash.
	sameHash := canonical == canonicalOpenSameHash || canonical == canonicalResolvedSameHash
	canonicalPatch := kevPatch(f.canonical, "KEV-"+f.canonical)
	if !sameHash {
		score := renameCanonicalScore
		canonicalPatch.CVSSv3Score = &score
	}
	for _, p := range []feed.CanonicalPatch{kevPatch(f.native, f.nativeSource), canonicalPatch} {
		if err := merge.Ingest(ctx, tdb.Store, p, "osv"); err != nil {
			t.Fatalf("merge.Ingest(%s): %v", p.CVEID, err)
		}
		if epssOnly {
			applyEPSSScore(t, ctx, tdb, p.CVEID, renameEPSSScore)
		}
	}
	nativeHash, canonicalHash := cveMaterialHash(t, ctx, tdb, f.native), cveMaterialHash(t, ctx, tdb, f.canonical)
	if (nativeHash == canonicalHash) != sameHash {
		t.Fatalf("CVE hashes %s=%q %s=%q, want equal=%v", f.native, nativeHash, f.canonical, canonicalHash, sameHash)
	}
	f.cveListFixture = newCVEListFixture(t, ctx, tdb, kevCondition)
	if epssOnly {
		f.useEPSSOnlyRule(t, ctx)
	}

	// The canonical event, fired while the watchlist holds only the canonical ID.
	canonicalOpen := false
	if canonical != canonicalNone {
		suppressed := canonical == canonicalOpenOtherHashSuppressed
		f.push(t, ctx, f.canonical)
		if suppressed {
			setSuspended(t, f.db, f.orgID, true)
		}
		f.evaluateCVE(t, ctx, f.canonical)
		if suppressed {
			setSuspended(t, f.db, f.orgID, false)
		}
		f.canonicalEvent, _ = eventFor(t, ctx, f.cveListFixture, f.canonical)
		canonicalOpen = true
		if canonical == canonicalResolvedSameHash || canonical == canonicalResolvedOtherHash {
			f.claim(t, ctx, f.canonicalEvent)
			f.push(t, ctx, f.native)
			f.evaluateCVE(t, ctx, f.canonical)
			canonicalOpen = false
		}
	}

	// The source event, fired by evaluating the native ID. An open canonical event stays
	// listed, so it stays open. A resolved source event is resolved by listing only the
	// other IDs, plus a CVE outside the corpus so the list is never empty.
	others := []string{renameUnlisted}
	if canonicalOpen {
		others = append(others, f.canonical)
	}
	f.push(t, ctx, append(others, f.native)...)
	f.evaluateCVE(t, ctx, f.native)
	f.sourceEvent, _ = eventFor(t, ctx, f.cveListFixture, f.native)
	switch source {
	case sourceResolvedLeftover:
		f.push(t, ctx, others...)
		f.evaluateCVE(t, ctx, f.native)
	case sourceClaimed:
		f.claim(t, ctx, f.sourceEvent)
	}

	// The states before the promotion.
	src := f.eventRow(t, ctx, f.sourceEvent)
	sourceOpenState := source != sourceResolvedLeftover
	if src.cveID != f.native || src.open != sourceOpenState || src.suppressed || src.hash != nativeHash {
		t.Fatalf("source event before the promotion = %+v, want on %s, open=%v, not suppressed, at hash %q",
			src, f.native, sourceOpenState, nativeHash)
	}
	switch {
	case source == sourceClaimed && src.payload != nil:
		t.Fatalf("source event before the promotion has payload %s, want null", src.payload)
	case source == sourceClaimed:
	case src.payload == nil:
		t.Fatalf("source event before the promotion has no payload")
	default:
		assert.JSONEq(t, dispatcherSnapshotJSON(t, ctx, tdb, f.native), string(src.payload), "source payload before the promotion")
	}
	f.sourcePayload, f.sourceFeedSeq = src.payload, src.feedSeq
	f.sourceResolvedAt = f.resolvedAtOf(t, ctx, f.sourceEvent)
	if canonical != canonicalNone {
		c := f.eventRow(t, ctx, f.canonicalEvent)
		suppressed := canonical == canonicalOpenOtherHashSuppressed
		if c.cveID != f.canonical || c.open != canonicalOpen || c.suppressed != suppressed || c.hash != canonicalHash {
			t.Fatalf("canonical event before the promotion = %+v, want on %s, open=%v, suppressed=%v, at hash %q",
				c, f.canonical, canonicalOpen, suppressed, canonicalHash)
		}
		if (c.hash == src.hash) != sameHash {
			t.Fatalf("canonical event hash %q, source event hash %q, want equal=%v", c.hash, src.hash, sameHash)
		}
		owed := canonical == canonicalOpenSameHash || canonical == canonicalOpenOtherHash
		switch {
		case owed && c.payload == nil:
			t.Fatalf("canonical event before the promotion has no payload, want its fire's")
		case owed:
			assert.JSONEq(t, dispatcherSnapshotJSON(t, ctx, tdb, f.canonical), string(c.payload), "canonical payload before the promotion")
		case c.payload != nil:
			t.Fatalf("canonical event before the promotion has payload %s, want null", c.payload)
		}
		f.canonicalPayload = c.payload
	}

	if err := merge.Ingest(ctx, tdb.AppStore, kevPatch(f.canonical, f.nativeSource), "osv"); err != nil {
		t.Fatalf("merge.Ingest (promotion): %v", err)
	}
	return f
}

// useEPSSOnlyRule replaces the fixture's rule with an active EPSS-only rule bound to the
// same watchlist. The KEV rule is deleted, so it records no events.
func (f *renameFixture) useEPSSOnlyRule(t *testing.T, ctx context.Context) {
	t.Helper()
	if err := f.tdb.SoftDeleteAlertRule(ctx, f.orgID, f.rule.ID); err != nil {
		t.Fatalf("SoftDeleteAlertRule: %v", err)
	}
	rule, err := f.tdb.CreateAlertRule(ctx, f.orgID, store.CreateAlertRuleParams{
		Name:             "epss rename",
		Logic:            "and",
		Conditions:       json.RawMessage(epssOnlyCondition),
		WatchlistIds:     []uuid.UUID{f.watchlist},
		HasEpssCondition: true,
		IsEpssOnly:       true,
		Status:           "draft",
	})
	if err != nil {
		t.Fatalf("CreateAlertRule: %v", err)
	}
	activateRule(t, ctx, f.tdb.Store, f.orgID, rule.ID)
	f.rule = rule
}

// claim claims an event's payload. No channel is bound to the rule, so the claim retires
// the payload with no delivery.
func (f *renameFixture) claim(t *testing.T, ctx context.Context, id uuid.UUID) {
	t.Helper()
	claimed, err := f.tdb.FanOutAlertEvent(ctx, f.orgID, id, false, 0)
	if err != nil || !claimed {
		t.Fatalf("FanOutAlertEvent(%s) = %v, %v, want claimed", id, claimed, err)
	}
}

// evaluateCVE evaluates the rule against cveID: through the realtime path, which
// evaluates only that CVE, or for the EPSS-only rule through the EPSS path, which
// evaluates every CVE it selects.
func (f *renameFixture) evaluateCVE(t *testing.T, ctx context.Context, cveID string) {
	t.Helper()
	if f.epssOnly {
		if err := f.evaluator.EvaluateEPSS(ctx); err != nil {
			t.Fatalf("EvaluateEPSS: %v", err)
		}
		return
	}
	f.evaluateRealtime(t, ctx, cveID)
}

// evaluateRealtime evaluates the active rules against one CVE.
func (f *renameFixture) evaluateRealtime(t *testing.T, ctx context.Context, cveID string) {
	t.Helper()
	if err := f.evaluator.EvaluateRealtime(ctx, cveID); err != nil {
		t.Fatalf("EvaluateRealtime(%s): %v", cveID, err)
	}
}

// eventRow reads the stored state of an event.
func (f *renameFixture) eventRow(t *testing.T, ctx context.Context, id uuid.UUID) renameEvent {
	t.Helper()
	var e renameEvent
	var payload []byte
	if err := f.db.QueryRowContext(ctx,
		`SELECT cve_id, last_match_state, suppress_delivery, material_hash, fanout_payload, feed_seq
		 FROM alert_events WHERE id = $1`, id).
		Scan(&e.cveID, &e.open, &e.suppressed, &e.hash, &payload, &e.feedSeq); err != nil {
		t.Fatalf("read event %s: %v", id, err)
	}
	if payload != nil {
		e.payload = payload
	}
	return e
}

// payloadOf returns the event's stored payload, or nil when it is null.
func (f *renameFixture) payloadOf(t *testing.T, ctx context.Context, id uuid.UUID) json.RawMessage {
	t.Helper()
	return f.eventRow(t, ctx, id).payload
}

// feedSeqOf returns the event's position in the ascending alert-event feed.
func (f *renameFixture) feedSeqOf(t *testing.T, ctx context.Context, id uuid.UUID) int64 {
	t.Helper()
	return feedSeqOf(t, ctx, f.cveListFixture, id)
}

// reevaluateMatching lists only the canonical ID and runs a batch evaluation, with the
// org suspended first when suspended is set; the caller unsuspends it when a later step
// needs the org active. It is the re-evaluation of a resolved canonical event that a
// same-hash rename left in place, so it first checks that the canonical CVE is still at
// that event's hash: only a match at the event's own hash reopens it. The canonical ID is
// a batch candidate whatever the batch cursor, through the promotion's re-check stamp
// and its new watchlist listing.
func (f *renameFixture) reevaluateMatching(t *testing.T, ctx context.Context, suspended bool) {
	t.Helper()
	if hash, current := f.eventRow(t, ctx, f.canonicalEvent).hash, cveMaterialHash(t, ctx, f.tdb, f.canonical); hash != current {
		t.Fatalf("canonical CVE at hash %q after the promotion, its event at %q", current, hash)
	}
	if suspended {
		setSuspended(t, f.db, f.orgID, true)
	}
	f.push(t, ctx, f.canonical)
	f.evaluateBatch(t, ctx)
}

// reevaluateNotMatching lists a CVE outside the corpus and evaluates the canonical ID,
// which no longer matches.
func (f *renameFixture) reevaluateNotMatching(t *testing.T, ctx context.Context) {
	t.Helper()
	f.push(t, ctx, renameUnlisted)
	f.evaluateRealtime(t, ctx, f.canonical)
}

// cveMaterialHash returns the CVE's stored material_hash, which must be set.
func cveMaterialHash(t *testing.T, ctx context.Context, tdb *testutil.TestDB, cveID string) string {
	t.Helper()
	hashes, err := tdb.GetCVEChangeHashes(ctx, cveID)
	if err != nil {
		t.Fatalf("GetCVEChangeHashes(%s): %v", cveID, err)
	}
	if hashes.Material == "" {
		t.Fatalf("%s has no material_hash", cveID)
	}
	return hashes.Material
}

func TestLateBinding_MovesOpenAlertToNewCVE(t *testing.T) {
	t.Parallel()
	tdb := testutil.NewTestDB(t)
	ctx := context.Background()
	const native, cve = "GHSA-late-move", "CVE-2026-40001"
	if err := merge.Ingest(ctx, tdb.Store, kevPatch(native, native), "osv"); err != nil {
		t.Fatalf("merge.Ingest: %v", err)
	}

	orgs := []*cveListFixture{newCVEListFixture(t, ctx, tdb, kevCondition), newCVEListFixture(t, ctx, tdb, kevCondition)}
	ids := make([]uuid.UUID, len(orgs))
	seqs := make([]int64, len(orgs))
	for i, f := range orgs {
		f.push(t, ctx, native, cve)
		f.evaluateBatch(t, ctx)
		ids[i], _ = eventFor(t, ctx, f, native)
		seqs[i] = feedSeqOf(t, ctx, f, ids[i])
	}

	if err := merge.Ingest(ctx, tdb.AppStore, kevPatch(cve, native), "osv"); err != nil {
		t.Fatalf("merge.Ingest (promotion): %v", err)
	}

	for i, f := range orgs {
		id, open := eventFor(t, ctx, f, cve)
		if id != ids[i] || !open {
			t.Errorf("org %d: event %s open=%v, want %s open", i, id, open, ids[i])
		}
		// The event now names another CVE, so a feed poller must see it again.
		if seq := feedSeqOf(t, ctx, f, ids[i]); seq <= seqs[i] {
			t.Errorf("org %d: feed position %d after the move, want above %d", i, seq, seqs[i])
		}
		if n := countAlertEvents(t, f.db, f.rule.ID, native); n != 0 {
			t.Errorf("org %d: %d events remain under the old ID", i, n)
		}
		f.evaluateBatch(t, ctx)
		if n := f.fanouts(cve); n != 0 {
			t.Errorf("org %d: %d notifications for the moved event, want 0", i, n)
		}
	}
}

func TestLateBinding_EventCollidingAtTargetIsClosed(t *testing.T) {
	t.Parallel()
	tdb := testutil.NewTestDB(t)
	ctx := context.Background()
	const native, cve = "GHSA-late-collide", "CVE-2026-40002"
	for _, p := range []feed.CanonicalPatch{kevPatch(native, native), kevPatch(cve, "KEV-"+cve)} {
		if err := merge.Ingest(ctx, tdb.Store, p, "osv"); err != nil {
			t.Fatalf("merge.Ingest: %v", err)
		}
	}
	f := newCVEListFixture(t, ctx, tdb, kevCondition)
	f.push(t, ctx, native, cve)
	f.evaluateBatch(t, ctx)
	targetID, _ := eventFor(t, ctx, f, cve)
	collidingID, _ := eventFor(t, ctx, f, native)
	targetSeq, collidingSeq := feedSeqOf(t, ctx, f, targetID), feedSeqOf(t, ctx, f, collidingID)

	if err := merge.Ingest(ctx, tdb.AppStore, kevPatch(cve, native), "osv"); err != nil {
		t.Fatalf("merge.Ingest (promotion): %v", err)
	}

	if _, open := eventFor(t, ctx, f, native); open {
		t.Error("the colliding event under the old ID is still open")
	}
	if id, _ := eventFor(t, ctx, f, cve); id != targetID {
		t.Errorf("target event = %s, want %s unchanged", id, targetID)
	}
	// Closing the colliding event is a change a feed poller must see. The target is unchanged.
	if seq := feedSeqOf(t, ctx, f, collidingID); seq <= collidingSeq {
		t.Errorf("closed event's feed position %d, want above %d", seq, collidingSeq)
	}
	if seq := feedSeqOf(t, ctx, f, targetID); seq != targetSeq {
		t.Errorf("target event's feed position %d, want %d unchanged", seq, targetSeq)
	}
}

// TestLateBinding_UnchangedTargetResolvesMovedAlert moves an alert onto a CVE whose hash
// does not change and which is outside the batch window. The rule's watchlist names only
// the old ID, so the moved alert no longer matches and must resolve.
func TestLateBinding_UnchangedTargetResolvesMovedAlert(t *testing.T) {
	t.Parallel()
	tdb := testutil.NewTestDB(t)
	ctx := context.Background()
	const native, cve = "GHSA-late-unchanged", "CVE-2026-40003"
	for _, p := range []feed.CanonicalPatch{kevPatch(native, native), kevPatch(cve, "KEV-"+cve)} {
		if err := merge.Ingest(ctx, tdb.Store, p, "osv"); err != nil {
			t.Fatalf("merge.Ingest: %v", err)
		}
	}
	f := newCVEListFixture(t, ctx, tdb, kevCondition)
	f.push(t, ctx, native)
	f.evaluateBatch(t, ctx)
	ageCorpus(t, ctx, f.db)
	f.evaluateBatch(t, ctx)

	if err := merge.Ingest(ctx, tdb.AppStore, kevPatch(cve, native), "osv"); err != nil {
		t.Fatalf("merge.Ingest (promotion): %v", err)
	}
	f.evaluateBatch(t, ctx)

	if _, open := eventFor(t, ctx, f, cve); open {
		t.Error("the moved alert is still open although the rule no longer matches the CVE")
	}
}

// TestLateBinding_RenamedCVEReachesBatch renames a record with no alerts to its CVE ID and
// skips the realtime evaluation the ingest handler would run. Neither hash covers the ID, so
// only the rename's re-check stamp brings the CVE into the next batch run, where a rule whose
// watchlist names the new ID matches it.
func TestLateBinding_RenamedCVEReachesBatch(t *testing.T) {
	t.Parallel()
	tdb := testutil.NewTestDB(t)
	ctx := context.Background()
	const native, cve = "GHSA-late-recheck", "CVE-2026-40005"
	if err := merge.Ingest(ctx, tdb.Store, kevPatch(native, native), "osv"); err != nil {
		t.Fatalf("merge.Ingest: %v", err)
	}
	f := newCVEListFixture(t, ctx, tdb, kevCondition)
	f.push(t, ctx, cve)
	f.evaluateBatch(t, ctx)
	cursor := getCursorSince(t, f.db, "alert:batch")
	if cursor.IsZero() {
		t.Fatal("batch cursor is zero after the first run")
	}
	ageCorpus(t, ctx, f.db)
	// A recently listed CVE is a batch candidate by its listing; age that out too.
	if _, err := f.db.ExecContext(ctx,
		`UPDATE watchlist_items SET created_at = now() - interval '1 hour' WHERE watchlist_id = $1`, f.watchlist); err != nil {
		t.Fatalf("age watchlist items: %v", err)
	}
	f.evaluateBatch(t, ctx)

	before, err := tdb.GetCVEChangeHashes(ctx, native)
	if err != nil {
		t.Fatalf("GetCVEChangeHashes(%s): %v", native, err)
	}
	if err := merge.Ingest(ctx, tdb.AppStore, kevPatch(cve, native), "osv"); err != nil {
		t.Fatalf("merge.Ingest (promotion): %v", err)
	}
	after, err := tdb.GetCVEChangeHashes(ctx, cve)
	if err != nil {
		t.Fatalf("GetCVEChangeHashes(%s): %v", cve, err)
	}
	if before != after {
		t.Fatalf("change hashes %+v -> %+v, want unchanged by the rename", before, after)
	}
	if modified := dateModified(t, ctx, f.db, cve); !modified.Before(cursor.Add(-2 * time.Minute)) {
		t.Fatalf("date_modified_canonical %v is inside the batch rescan window of cursor %v", modified, cursor)
	}
	if n := countAlertEvents(t, f.db, f.rule.ID, cve); n != 0 {
		t.Fatalf("%d events before the batch run, want 0", n)
	}

	f.evaluateBatch(t, ctx)
	if n := countAlertEvents(t, f.db, f.rule.ID, cve); n != 1 {
		t.Errorf("%d events under %s after the batch run, want 1", n, cve)
	}
	if n := f.fanouts(cve); n != 1 {
		t.Errorf("%d notifications for %s, want 1", n, cve)
	}
}

// TestLateBinding_EPSSOnlyAlertFollowsTheNewIDsScore: an EPSS-only rule is evaluated on
// the EPSS path alone, so its moved event must reach that path when the CVE it moved to has
// no score, or has its own score that did not change.
func TestLateBinding_EPSSOnlyAlertFollowsTheNewIDsScore(t *testing.T) {
	t.Parallel()
	tdb := testutil.NewTestDB(t)
	ctx := context.Background()
	ev := newTestEvaluator(t, tdb)
	orgID := tdb.MustCreateOrg(t, ctx, "alert evaluator").ID
	for i, tt := range []struct {
		name     string
		newScore float64 // 0: the new ID has no record before the rename
		wantOpen bool
	}{
		{"no score", 0, false},
		{"its own low score", 0.1, false},
		{"its own high score", 0.97, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			oldID, newID, advisory := fmt.Sprintf("CVE-2026-4005%d", i), fmt.Sprintf("CVE-2026-4006%d", i), fmt.Sprintf("GHSA-late-epss-%d", i)
			if err := merge.Ingest(ctx, tdb.Store, kevPatch(oldID, advisory), "osv"); err != nil {
				t.Fatalf("merge.Ingest: %v", err)
			}
			applyEPSSScore(t, ctx, tdb, oldID, 0.95)
			rule := mustEPSSRule(t, ctx, tdb.Store, orgID, "and", `[{"field":"epss_score","operator":"gte","value":0.9}]`, true)
			activateRule(t, ctx, tdb.Store, orgID, rule.ID)
			if err := ev.EvaluateEPSS(ctx); err != nil {
				t.Fatalf("EvaluateEPSS before the rename: %v", err)
			}
			assertEventOpen(t, tdb.DB(), rule.ID, oldID)
			if tt.newScore != 0 {
				ingestCritical(t, ctx, tdb, newID)
				applyEPSSScore(t, ctx, tdb, newID, tt.newScore)
			}
			ageCorpus(t, ctx, tdb.DB())

			if err := merge.Ingest(ctx, tdb.AppStore, kevPatch(newID, advisory), "osv"); err != nil {
				t.Fatalf("merge.Ingest (rename): %v", err)
			}
			if err := ev.EvaluateEPSS(ctx); err != nil {
				t.Fatalf("EvaluateEPSS after the rename: %v", err)
			}
			if open := getMatchState(t, tdb.DB(), rule.ID, newID); open != tt.wantOpen {
				t.Errorf("moved event open = %v, want %v", open, tt.wantOpen)
			}
		})
	}
}

// TestEvaluate_SkipsCVERenamedAfterCandidateRead renames a matching record to its CVE ID
// after the batch evaluation's candidate read and before it records any event: nothing
// is recorded or sent under the old ID. Another matching CVE of the same candidate read
// (the control) is recorded and sent.
func TestEvaluate_SkipsCVERenamedAfterCandidateRead(t *testing.T) {
	t.Parallel()
	tdb := testutil.NewTestDB(t)
	ctx := context.Background()
	const native, cve, control = "GHSA-late-racing", "CVE-2026-40004", "CVE-2026-40014"
	for _, p := range []feed.CanonicalPatch{kevPatch(native, native), kevPatch(control, "KEV-"+control)} {
		if err := merge.Ingest(ctx, tdb.Store, p, "osv"); err != nil {
			t.Fatalf("merge.Ingest: %v", err)
		}
	}
	f := newCVEListFixture(t, ctx, tdb, kevCondition)
	f.push(t, ctx, native, cve, control)

	// The late-binding promotion runs after the candidate query, before any event is inserted.
	rules := &candidateReadHookStore{AlertRuleStore: tdb.AppStore, afterCandidateRead: func() {
		if err := merge.Ingest(ctx, tdb.Store, kevPatch(cve, native), "osv"); err != nil {
			t.Errorf("merge.Ingest (promotion): %v", err)
		}
	}}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	evaluator := alert.New(tdb.AppStore.DB(), rules, alert.NewRuleCache(), log, 0)
	evaluator.SetDispatcher(f.dispatcher)
	if err := evaluator.EvaluateBatch(ctx); err != nil {
		t.Fatalf("EvaluateBatch: %v", err)
	}

	if n := countAlertEvents(t, f.db, f.rule.ID, native); n != 0 {
		t.Errorf("%d events recorded under a renamed CVE", n)
	}
	if n := f.fanouts(native); n != 0 {
		t.Errorf("%d notifications for a renamed CVE", n)
	}
	if n := countAlertEvents(t, f.db, f.rule.ID, control); n != 1 {
		t.Errorf("%d events for the control %s, want 1", n, control)
	}
	if n := f.fanouts(control); n != 1 {
		t.Errorf("%d notifications for the control %s, want 1", n, control)
	}
}

// assertPayload checks a stored payload against want, where nil means null.
func assertPayload(t *testing.T, got, want json.RawMessage, what string) {
	t.Helper()
	switch {
	case want == nil && got != nil:
		t.Errorf("%s = %s, want null", what, got)
	case want != nil && got == nil:
		t.Errorf("%s is null, want %s", what, want)
	case want != nil:
		assert.JSONEq(t, string(want), string(got), what)
	}
}

// assertCanonicalUnchanged checks that the rename left the canonical event on the
// canonical ID with its open state and payload.
func (f *renameFixture) assertCanonicalUnchanged(t *testing.T, ctx context.Context, open bool) {
	t.Helper()
	c := f.eventRow(t, ctx, f.canonicalEvent)
	if c.cveID != f.canonical || c.open != open {
		t.Errorf("canonical event after the promotion = %+v, want on %s with open=%v", c, f.canonical, open)
	}
	assertPayload(t, c.payload, f.canonicalPayload, "canonical payload after the promotion")
}

// assertSourceClosedOnNative checks that a same-hash collision left the source event on
// the native ID, closed, with its payload retired. The closing is characterization.
func (f *renameFixture) assertSourceClosedOnNative(t *testing.T, ctx context.Context) {
	t.Helper()
	src := f.eventRow(t, ctx, f.sourceEvent)
	if src.cveID != f.native || src.open {
		t.Errorf("source event after the promotion = %+v, want on %s and closed", src, f.native)
	}
	assertPayload(t, src.payload, nil, "source payload after the promotion")
}

// assertSourceMoved checks that the rename moved the source event onto the canonical ID,
// with its open state kept and at a new feed position. These are characterization.
func (f *renameFixture) assertSourceMoved(t *testing.T, ctx context.Context, open bool) renameEvent {
	t.Helper()
	src := f.eventRow(t, ctx, f.sourceEvent)
	if src.cveID != f.canonical || src.open != open {
		t.Errorf("source event after the promotion = %+v, want on %s with open=%v", src, f.canonical, open)
	}
	if src.feedSeq <= f.sourceFeedSeq {
		t.Errorf("moved event's feed position %d, want above %d", src.feedSeq, f.sourceFeedSeq)
	}
	return src
}

// rewrittenSourcePayload returns the source event's payload from before the promotion
// with cve_id set to the canonical ID. It fails the test if that is also the payload the
// canonical CVE's current row gives, since a payload rebuilt from the row would then
// pass for a rewritten one.
func (f *renameFixture) rewrittenSourcePayload(t *testing.T, ctx context.Context) json.RawMessage {
	t.Helper()
	var want map[string]json.RawMessage
	if err := json.Unmarshal(f.sourcePayload, &want); err != nil {
		t.Fatalf("unmarshal source payload %s: %v", f.sourcePayload, err)
	}
	canonicalID, err := json.Marshal(f.canonical)
	if err != nil {
		t.Fatalf("marshal canonical ID: %v", err)
	}
	want["cve_id"] = canonicalID
	wantJSON, err := json.Marshal(want)
	if err != nil {
		t.Fatalf("marshal rewritten payload: %v", err)
	}
	var rewritten, rebuilt any
	if err := json.Unmarshal(wantJSON, &rewritten); err != nil {
		t.Fatalf("unmarshal rewritten payload: %v", err)
	}
	if err := json.Unmarshal([]byte(dispatcherSnapshotJSON(t, ctx, f.tdb, f.canonical)), &rebuilt); err != nil {
		t.Fatalf("unmarshal canonical snapshot: %v", err)
	}
	if reflect.DeepEqual(rewritten, rebuilt) {
		t.Fatalf("rewritten payload %s equals the canonical CVE's current snapshot, so a rebuilt payload would pass", wantJSON)
	}
	return wantJSON
}

// resolvedAtOf returns when the event resolved, null for an open one.
func (f *renameFixture) resolvedAtOf(t *testing.T, ctx context.Context, id uuid.UUID) (at sql.NullTime) {
	t.Helper()
	if err := f.tdb.DB().QueryRowContext(ctx, `SELECT resolved_at FROM alert_events WHERE id = $1`, id).Scan(&at); err != nil {
		t.Fatalf("read resolved_at: %v", err)
	}
	return at
}

// TestLateBinding_SameHashCollisionRetiresPayload renames a source ID whose open event
// collides with a canonical event at the same hash. The source event is not moved: it is
// closed on the old ID at a new feed position (characterization), and its payload is
// retired. With a resolved canonical event, only a later evaluation that matches while
// the org is active leaves a payload owed, the reopened canonical event's own.
func TestLateBinding_SameHashCollisionRetiresPayload(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("open canonical event", func(t *testing.T) {
		f := newRenameFixture(t, canonicalOpenSameHash, sourceOpen)
		f.assertSourceClosedOnNative(t, ctx)
		if seq := f.feedSeqOf(t, ctx, f.sourceEvent); seq <= f.sourceFeedSeq {
			t.Errorf("closed event's feed position %d, want above %d", seq, f.sourceFeedSeq)
		}
		f.assertCanonicalUnchanged(t, ctx, true)
	})

	// Retention counts from resolved_at, which the rename must not move.
	t.Run("resolved source event", func(t *testing.T) {
		f := newRenameFixture(t, canonicalOpenSameHash, sourceResolvedLeftover)
		f.assertSourceClosedOnNative(t, ctx)
		if at := f.resolvedAtOf(t, ctx, f.sourceEvent); !at.Valid || at != f.sourceResolvedAt {
			t.Errorf("resolved_at = %+v, want %+v as before the promotion", at, f.sourceResolvedAt)
		}
	})

	t.Run("resolved canonical event", func(t *testing.T) {
		t.Run("matching, org active", func(t *testing.T) {
			f := newRenameFixture(t, canonicalResolvedSameHash, sourceOpen)
			f.assertSourceClosedOnNative(t, ctx)
			f.assertCanonicalUnchanged(t, ctx, false)

			f.reevaluateMatching(t, ctx, false)
			c := f.eventRow(t, ctx, f.canonicalEvent)
			if c.cveID != f.canonical || !c.open || c.suppressed {
				t.Errorf("canonical event after the re-evaluation = %+v, want open on %s and not suppressed", c, f.canonical)
			}
			assertPayload(t, c.payload, json.RawMessage(dispatcherSnapshotJSON(t, ctx, f.tdb, f.canonical)),
				"canonical payload after the re-evaluation")
			assertPayload(t, f.payloadOf(t, ctx, f.sourceEvent), nil, "source payload after the re-evaluation")
		})

		t.Run("not matching", func(t *testing.T) {
			f := newRenameFixture(t, canonicalResolvedSameHash, sourceOpen)
			f.assertSourceClosedOnNative(t, ctx)

			f.reevaluateNotMatching(t, ctx)
			c := f.eventRow(t, ctx, f.canonicalEvent)
			if c.cveID != f.canonical || c.open {
				t.Errorf("canonical event after the re-evaluation = %+v, want resolved on %s", c, f.canonical)
			}
			assertPayload(t, c.payload, nil, "canonical payload after the re-evaluation")
			assertPayload(t, f.payloadOf(t, ctx, f.sourceEvent), nil, "source payload after the re-evaluation")
		})

		t.Run("matching, org suspended", func(t *testing.T) {
			f := newRenameFixture(t, canonicalResolvedSameHash, sourceOpen)
			f.assertSourceClosedOnNative(t, ctx)

			f.reevaluateMatching(t, ctx, true)
			c := f.eventRow(t, ctx, f.canonicalEvent)
			if c.cveID != f.canonical || !c.open || !c.suppressed {
				t.Errorf("canonical event after the re-evaluation = %+v, want open on %s and suppressed", c, f.canonical)
			}
			assertPayload(t, c.payload, nil, "canonical payload after the re-evaluation")
			assertPayload(t, f.payloadOf(t, ctx, f.sourceEvent), nil, "source payload after the re-evaluation")
		})
	})
}

// TestLateBinding_OpenEventAtOtherHashRetiresMovedPayload renames a source ID whose open
// event has a hash the canonical ID's events do not, while the canonical ID has an open
// event at another hash, owed or suppressed. The source event moves (characterization),
// and its payload is retired: the canonical CVE's alert is already sent, owed or
// suppressed. The canonical event is unchanged.
func TestLateBinding_OpenEventAtOtherHashRetiresMovedPayload(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for _, tc := range []struct {
		name      string
		canonical canonicalState
	}{
		{"owed canonical event", canonicalOpenOtherHash},
		{"suppressed canonical event", canonicalOpenOtherHashSuppressed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newRenameFixture(t, tc.canonical, sourceOpen)
			src := f.assertSourceMoved(t, ctx, true)
			assertPayload(t, src.payload, nil, "moved payload")
			f.assertCanonicalUnchanged(t, ctx, true)
		})
	}
}

// TestLateBinding_MovedPayloadRewritesCVEID renames a source ID whose open event moves
// onto a canonical ID with no open event for the rule: one resolved at another hash, or
// none. The source event moves (characterization), and its payload is kept with cve_id
// naming the canonical ID and every other key unchanged. The canonical CVE's own row
// gives another payload, so the assertion tells a rewrite from a rebuild. A source event
// whose payload was already claimed keeps a null payload (characterization).
func TestLateBinding_MovedPayloadRewritesCVEID(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for _, tc := range []struct {
		name      string
		canonical canonicalState
		source    sourceState
	}{
		{"resolved canonical event at another hash", canonicalResolvedOtherHash, sourceOpen},
		{"no canonical event", canonicalNone, sourceOpen},
		{"no canonical event, source payload already claimed", canonicalNone, sourceClaimed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newRenameFixture(t, tc.canonical, tc.source)
			src := f.assertSourceMoved(t, ctx, true)
			if tc.source == sourceClaimed {
				assertPayload(t, src.payload, nil, "moved payload")
			} else {
				assertPayload(t, src.payload, f.rewrittenSourcePayload(t, ctx), "moved payload")
			}
			if tc.canonical != canonicalNone {
				f.assertCanonicalUnchanged(t, ctx, false)
			}
		})
	}
}

// TestLateBinding_ResolvedSourceLeftoverMoves renames a source ID whose resolved event
// still has its payload and has a hash the canonical ID's events do not. The event moves
// and stays resolved, at a new feed position as every moved event is (characterization).
// With no canonical event, its leftover payload is kept with cve_id rewritten, as for an
// open event (characterization). With an open canonical event at another hash, the
// leftover payload is retired (characterization).
func TestLateBinding_ResolvedSourceLeftoverMoves(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("no canonical event", func(t *testing.T) {
		f := newRenameFixture(t, canonicalNone, sourceResolvedLeftover)
		src := f.assertSourceMoved(t, ctx, false)
		assertPayload(t, src.payload, f.rewrittenSourcePayload(t, ctx), "moved payload")
	})

	t.Run("open canonical event at another hash", func(t *testing.T) {
		f := newRenameFixture(t, canonicalOpenOtherHash, sourceResolvedLeftover)
		src := f.assertSourceMoved(t, ctx, false)
		assertPayload(t, src.payload, nil, "moved payload")
		f.assertCanonicalUnchanged(t, ctx, true)
	})
}

// TestLateBinding_SameHashCollisionEPSSOnlyRuleLeavesNothingOwed is the same-hash
// collision with a resolved canonical event for a rule whose only condition is on
// epss_score. The source event is closed on the old ID with its payload retired. The
// batch evaluation does not evaluate EPSS-only rules, so although the canonical CVE is
// listed and a batch candidate, nothing reopens the canonical event and no alert is owed.
func TestLateBinding_SameHashCollisionEPSSOnlyRuleLeavesNothingOwed(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newEPSSOnlyRenameFixture(t, canonicalResolvedSameHash, sourceOpen)
	f.assertSourceClosedOnNative(t, ctx)
	f.assertCanonicalUnchanged(t, ctx, false)
	events := countAllAlertEventsForRule(t, f.db, f.rule.ID)

	f.reevaluateMatching(t, ctx, false)
	c := f.eventRow(t, ctx, f.canonicalEvent)
	if c.cveID != f.canonical || c.open {
		t.Errorf("canonical event after the batch evaluation = %+v, want resolved on %s", c, f.canonical)
	}
	assertPayload(t, c.payload, nil, "canonical payload after the batch evaluation")
	assertPayload(t, f.payloadOf(t, ctx, f.sourceEvent), nil, "source payload after the batch evaluation")
	if n := countAllAlertEventsForRule(t, f.db, f.rule.ID); n != events {
		t.Errorf("%d events for the rule after the batch evaluation, want %d", n, events)
	}
}

// TestLateBinding_ResolvedSourceLeftoverRetiredWithoutNewPosition renames a source ID
// whose resolved event still has its payload, while the canonical ID has an open event at
// the same hash. The source event stays on the old ID, resolved (characterization), its
// leftover payload is retired, and its feed position is unchanged (characterization): it
// did not change from open to resolved.
func TestLateBinding_ResolvedSourceLeftoverRetiredWithoutNewPosition(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newRenameFixture(t, canonicalOpenSameHash, sourceResolvedLeftover)
	f.assertSourceClosedOnNative(t, ctx)
	if seq := f.feedSeqOf(t, ctx, f.sourceEvent); seq != f.sourceFeedSeq {
		t.Errorf("resolved source event's feed position %d, want %d unchanged", seq, f.sourceFeedSeq)
	}
	f.assertCanonicalUnchanged(t, ctx, true)
}

// useDeliveringDispatcher binds a new webhook channel to the fixture's rule and gives its
// evaluator the real dispatcher, with no debounce, through a pausingDispatcher with
// pause. It runs after the promotion, which ran with the recording dispatcher, and checks
// that the rule has no delivery yet. It returns the dispatcher and the channel's ID.
func (f *renameFixture) useDeliveringDispatcher(t *testing.T, ctx context.Context, pause func(orgID, eventID uuid.UUID)) (*pausingDispatcher, uuid.UUID) {
	t.Helper()
	channelID := createWebhookChannel(t, ctx, f.tdb, f.orgID, "rename-channel")
	if _, err := f.tdb.BindChannelToRule(ctx, f.rule.ID, channelID, f.orgID); err != nil {
		t.Fatalf("BindChannelToRule: %v", err)
	}
	d := &pausingDispatcher{Dispatcher: notify.NewDispatcher(f.tdb.Store, 0), pause: pause}
	f.evaluator.SetDispatcher(d)
	assertNoRuleDeliveries(t, f.db, f.rule.ID, "after the promotion")
	return d, channelID
}

// owedControl is an eligible control's open event, whose payload is owed.
type owedControl struct {
	ruleID  uuid.UUID
	eventID uuid.UUID
	cveID   string
	payload json.RawMessage
}

// recordOwedControl records an owed open event that a fan-out or recovery sends: a fire
// with its payload, recorded through the store, of another active rule of the fixture's
// org bound to channelID, for a CVE outside the rename.
func (f *renameFixture) recordOwedControl(t *testing.T, ctx context.Context, channelID uuid.UUID) owedControl {
	t.Helper()
	const cveID = "CVE-2026-40020"
	if err := merge.Ingest(ctx, f.tdb.Store, kevPatch(cveID, "KEV-"+cveID), "osv"); err != nil {
		t.Fatalf("merge.Ingest(%s): %v", cveID, err)
	}
	rule := mustRule(t, ctx, f.tdb.Store, f.orgID, "and", kevCondition, nil)
	if _, err := f.tdb.BindChannelToRule(ctx, rule.ID, channelID, f.orgID); err != nil {
		t.Fatalf("BindChannelToRule: %v", err)
	}
	activateRule(t, ctx, f.tdb.Store, f.orgID, rule.ID)
	payload := json.RawMessage(dispatcherSnapshotJSON(t, ctx, f.tdb, cveID))
	id, suppressed, err := f.tdb.RecordAlertEvent(ctx, f.orgID, rule.ID, cveID, cveMaterialHash(t, ctx, f.tdb, cveID), payload, nil)
	if err != nil || id == uuid.Nil || suppressed {
		t.Fatalf("RecordAlertEvent(control, nil) = %v, %v, %v, want an event with delivery enabled", id, suppressed, err)
	}
	return owedControl{ruleID: rule.ID, eventID: id, cveID: cveID, payload: payload}
}

// TestLateBinding_RenameDeliveries_SameHashResolvedCanonical sends the alerts of a
// same-hash collision with a resolved canonical event. The promotion closes the source
// event and retires its payload; then the rule delivers to a channel through the real
// dispatcher. A re-evaluation that matches while the org is active reopens the canonical
// event, and its fan-out sends the reopening fire's payload, which it claims. One that
// does not match sends nothing (characterization), and one while the org is suspended
// sends nothing, also after unsuspend and a recovery pass (characterization).
func TestLateBinding_RenameDeliveries_SameHashResolvedCanonical(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("matching, org active", func(t *testing.T) {
		f := newRenameFixture(t, canonicalResolvedSameHash, sourceOpen)
		// The payload is read in the fan-out, before the real dispatcher claims it.
		var beforeClaim json.RawMessage
		d, _ := f.useDeliveringDispatcher(t, ctx, func(_, eventID uuid.UUID) {
			beforeClaim = f.payloadOf(t, ctx, eventID)
		})

		f.reevaluateMatching(t, ctx, false)
		if got := d.fanouts(); !slices.Equal(got, []uuid.UUID{f.canonicalEvent}) {
			t.Fatalf("Fanout calls %v, want one for the canonical event %s", got, f.canonicalEvent)
		}
		if beforeClaim == nil {
			t.Fatal("canonical payload is null before its fan-out, want the reopening fire's")
		}
		assertPayload(t, beforeClaim, json.RawMessage(dispatcherSnapshotJSON(t, ctx, f.tdb, f.canonical)),
			"canonical payload before its fan-out")
		assertOneAlertBatch(t, f.db, f.rule.ID, beforeClaim)
		assertPayload(t, f.payloadOf(t, ctx, f.canonicalEvent), nil, "canonical payload after its fan-out")
		assertPayload(t, f.payloadOf(t, ctx, f.sourceEvent), nil, "source payload after the re-evaluation")
	})

	t.Run("not matching", func(t *testing.T) {
		f := newRenameFixture(t, canonicalResolvedSameHash, sourceOpen)
		d, channelID := f.useDeliveringDispatcher(t, ctx, nil)

		f.reevaluateNotMatching(t, ctx)
		if got := d.fanouts(); len(got) != 0 {
			t.Errorf("Fanout calls %v, want none", got)
		}
		assertNoRuleDeliveries(t, f.db, f.rule.ID, "after a re-evaluation that does not match")

		// The control: an owed event's fan-out through the same dispatcher and channel delivers.
		control := f.recordOwedControl(t, ctx, channelID)
		if err := d.Fanout(ctx, f.orgID, control.eventID); err != nil {
			t.Fatalf("Fanout(control): %v", err)
		}
		assertOneAlertBatch(t, f.db, control.ruleID, control.payload)
		assertNoRuleDeliveries(t, f.db, f.rule.ID, "after the control's fan-out")
	})

	t.Run("matching, org suspended", func(t *testing.T) {
		f := newRenameFixture(t, canonicalResolvedSameHash, sourceOpen)
		d, channelID := f.useDeliveringDispatcher(t, ctx, nil)

		f.reevaluateMatching(t, ctx, true)
		if got := d.fanouts(); len(got) != 0 {
			t.Errorf("Fanout calls %v, want none (the fire is suppressed)", got)
		}
		assertNoRuleDeliveries(t, f.db, f.rule.ID, "after a re-evaluation while suspended")

		// After unsuspend, both events and an owed control are aged past the recovery
		// bound, so the rename's events are left out for their state, not their age.
		setSuspended(t, f.db, f.orgID, false)
		control := f.recordOwedControl(t, ctx, channelID)
		ageAlertEvents(t, f.db, f.rule.ID, f.canonical, f.native)
		ageAlertEvents(t, f.db, control.ruleID, control.cveID)
		runRecoveryPass(ctx, f.tdb, 0)
		assertNoRuleDeliveries(t, f.db, f.rule.ID, "after recovery")
		assertOneAlertBatch(t, f.db, control.ruleID, control.payload)
	})
}

// TestLateBinding_RenameDeliveries_ResolvedSourceLeftover fans out the source event of a
// rename that retired its leftover payload: a resolved source event collided with an
// open canonical event at the same hash. The fan-out writes nothing. The control is the
// canonical event's fan-out, which sends its owed payload.
func TestLateBinding_RenameDeliveries_ResolvedSourceLeftover(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newRenameFixture(t, canonicalOpenSameHash, sourceResolvedLeftover)
	d, _ := f.useDeliveringDispatcher(t, ctx, nil)

	if err := d.Fanout(ctx, f.orgID, f.sourceEvent); err != nil {
		t.Fatalf("Fanout(source event): %v", err)
	}
	assertNoRuleDeliveries(t, f.db, f.rule.ID, "after the source event's fan-out")

	if err := d.Fanout(ctx, f.orgID, f.canonicalEvent); err != nil {
		t.Fatalf("Fanout(canonical event): %v", err)
	}
	assertOneAlertBatch(t, f.db, f.rule.ID, f.canonicalPayload)
	assertPayload(t, f.payloadOf(t, ctx, f.canonicalEvent), nil, "canonical payload after its fan-out")
}
