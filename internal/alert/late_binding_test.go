// ABOUTME: Tests that an alert follows a CVE that is renamed by late-binding, with its fan-out payload moved, rewritten or retired.
// ABOUTME: The promoting merge runs as the application role, so row-level security applies to it.
package alert_test

import (
	"context"
	"encoding/json"
	"log/slog"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"

	"github.com/scarson/cvert-ops/internal/alert"
	"github.com/scarson/cvert-ops/internal/feed"
	"github.com/scarson/cvert-ops/internal/merge"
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
)

// renameFixture is one org whose rule has events on a source ID and on its canonical CVE
// ID, as canonicalState and sourceState describe, after the merge that promotes the
// source advisory to the canonical ID. The recording dispatcher claims nothing, so every
// stored payload stays on its event.
type renameFixture struct {
	*cveListFixture
	native, canonical string
	canonicalEvent    uuid.UUID // uuid.Nil for canonicalNone
	canonicalPayload  json.RawMessage
	sourceEvent       uuid.UUID
	sourcePayload     json.RawMessage // the source event's payload before the promotion
	sourceFeedSeq     int64           // the source event's feed position before the promotion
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
	tdb := testutil.NewTestDB(t)
	ctx := context.Background()
	f := &renameFixture{native: renameNative, canonical: renameCanonical}

	// The CVEs: the same material content gives both one hash, and a CVSS v3 score on the
	// canonical CVE gives it a hash of its own.
	sameHash := canonical == canonicalOpenSameHash || canonical == canonicalResolvedSameHash
	canonicalPatch := kevPatch(f.canonical, "KEV-"+f.canonical)
	if !sameHash {
		score := renameCanonicalScore
		canonicalPatch.CVSSv3Score = &score
	}
	for _, p := range []feed.CanonicalPatch{kevPatch(f.native, f.native), canonicalPatch} {
		if err := merge.Ingest(ctx, tdb.Store, p, "osv"); err != nil {
			t.Fatalf("merge.Ingest(%s): %v", p.CVEID, err)
		}
	}
	nativeHash, canonicalHash := cveMaterialHash(t, ctx, tdb, f.native), cveMaterialHash(t, ctx, tdb, f.canonical)
	if (nativeHash == canonicalHash) != sameHash {
		t.Fatalf("CVE hashes %s=%q %s=%q, want equal=%v", f.native, nativeHash, f.canonical, canonicalHash, sameHash)
	}
	f.cveListFixture = newCVEListFixture(t, ctx, tdb, kevCondition)

	// The canonical event, fired while the watchlist holds only the canonical ID.
	canonicalOpen := false
	if canonical != canonicalNone {
		suppressed := canonical == canonicalOpenOtherHashSuppressed
		f.push(t, ctx, f.canonical)
		if suppressed {
			setSuspended(t, f.db, f.orgID, true)
		}
		f.evaluateRealtime(t, ctx, f.canonical)
		if suppressed {
			setSuspended(t, f.db, f.orgID, false)
		}
		f.canonicalEvent, _ = eventFor(t, ctx, f.cveListFixture, f.canonical)
		canonicalOpen = true
		if canonical == canonicalResolvedSameHash || canonical == canonicalResolvedOtherHash {
			// No channel is bound to the rule, so the claim retires the payload with no delivery.
			claimed, err := tdb.FanOutAlertEvent(ctx, f.orgID, f.canonicalEvent, false, 0)
			if err != nil || !claimed {
				t.Fatalf("FanOutAlertEvent(canonical event) = %v, %v, want claimed", claimed, err)
			}
			f.push(t, ctx, f.native)
			f.evaluateRealtime(t, ctx, f.canonical)
			canonicalOpen = false
		}
	}

	// The source event, fired by evaluating the native ID. An open canonical event stays
	// listed, so it stays open.
	listed := []string{f.native}
	if canonicalOpen {
		listed = []string{f.canonical, f.native}
	}
	f.push(t, ctx, listed...)
	f.evaluateRealtime(t, ctx, f.native)
	f.sourceEvent, _ = eventFor(t, ctx, f.cveListFixture, f.native)
	if source == sourceResolvedLeftover {
		f.push(t, ctx, listed[:len(listed)-1]...)
		f.evaluateRealtime(t, ctx, f.native)
	}

	// The states before the promotion.
	src := f.eventRow(t, ctx, f.sourceEvent)
	if src.cveID != f.native || src.open != (source == sourceOpen) || src.suppressed || src.hash != nativeHash {
		t.Fatalf("source event before the promotion = %+v, want on %s, open=%v, not suppressed, at hash %q",
			src, f.native, source == sourceOpen, nativeHash)
	}
	if src.payload == nil {
		t.Fatalf("source event before the promotion has no payload")
	}
	assert.JSONEq(t, dispatcherSnapshotJSON(t, ctx, tdb, f.native), string(src.payload), "source payload before the promotion")
	f.sourcePayload, f.sourceFeedSeq = src.payload, src.feedSeq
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

	if err := merge.Ingest(ctx, tdb.AppStore, kevPatch(f.canonical, f.native), "osv"); err != nil {
		t.Fatalf("merge.Ingest (promotion): %v", err)
	}
	return f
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
// org suspended first when suspended is set (the test unsuspends it). It is the
// re-evaluation of a resolved canonical event that a same-hash rename left in place, so
// it first checks that the canonical CVE is still at that event's hash: only a match at
// the event's own hash reopens it.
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

// cveMaterialHash returns the CVE's stored material_hash.
func cveMaterialHash(t *testing.T, ctx context.Context, tdb *testutil.TestDB, cveID string) string {
	t.Helper()
	var hash string
	if err := tdb.DB().QueryRowContext(ctx, `SELECT COALESCE(material_hash, '') FROM cves WHERE cve_id = $1`, cveID).Scan(&hash); err != nil {
		t.Fatalf("read material_hash of %s: %v", cveID, err)
	}
	return hash
}

func TestLateBinding_MovesOpenAlertToNewCVE(t *testing.T) {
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

func TestEvaluate_SkipsCVERenamedAfterCandidateRead(t *testing.T) {
	tdb := testutil.NewTestDB(t)
	ctx := context.Background()
	const native, cve = "GHSA-late-racing", "CVE-2026-40004"
	if err := merge.Ingest(ctx, tdb.Store, kevPatch(native, native), "osv"); err != nil {
		t.Fatalf("merge.Ingest: %v", err)
	}
	f := newCVEListFixture(t, ctx, tdb, kevCondition)
	f.push(t, ctx, native, cve)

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
// still open and at a new feed position. These are characterization.
func (f *renameFixture) assertSourceMoved(t *testing.T, ctx context.Context) renameEvent {
	t.Helper()
	src := f.eventRow(t, ctx, f.sourceEvent)
	if src.cveID != f.canonical || !src.open {
		t.Errorf("source event after the promotion = %+v, want on %s and open", src, f.canonical)
	}
	if src.feedSeq <= f.sourceFeedSeq {
		t.Errorf("moved event's feed position %d, want above %d", src.feedSeq, f.sourceFeedSeq)
	}
	return src
}

// TestLateBinding_SameHashCollisionRetiresPayload renames a source ID whose open event
// collides with a canonical event at the same hash. The source event is not moved: it is
// closed on the old ID at a new feed position (characterization), and its payload is
// retired. With a resolved canonical event, only a later evaluation that matches while
// the org is active leaves a payload owed, the reopened canonical event's own.
func TestLateBinding_SameHashCollisionRetiresPayload(t *testing.T) {
	ctx := context.Background()

	t.Run("open canonical event", func(t *testing.T) {
		f := newRenameFixture(t, canonicalOpenSameHash, sourceOpen)
		f.assertSourceClosedOnNative(t, ctx)
		if seq := f.feedSeqOf(t, ctx, f.sourceEvent); seq <= f.sourceFeedSeq {
			t.Errorf("closed event's feed position %d, want above %d", seq, f.sourceFeedSeq)
		}
		f.assertCanonicalUnchanged(t, ctx, true)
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
			src := f.assertSourceMoved(t, ctx)
			assertPayload(t, src.payload, nil, "moved payload")
			f.assertCanonicalUnchanged(t, ctx, true)
		})
	}
}

// TestLateBinding_MovedPayloadRewritesCVEID renames a source ID whose open event moves
// onto a canonical ID with no open event for the rule: one resolved at another hash, or
// none. The source event moves (characterization), and its payload is kept with cve_id
// naming the canonical ID and every other key unchanged.
func TestLateBinding_MovedPayloadRewritesCVEID(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name      string
		canonical canonicalState
	}{
		{"resolved canonical event at another hash", canonicalResolvedOtherHash},
		{"no canonical event", canonicalNone},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newRenameFixture(t, tc.canonical, sourceOpen)
			src := f.assertSourceMoved(t, ctx)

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
			assertPayload(t, src.payload, wantJSON, "moved payload")
			if tc.canonical != canonicalNone {
				f.assertCanonicalUnchanged(t, ctx, false)
			}
		})
	}
}

// TestLateBinding_ResolvedSourceLeftoverRetiredWithoutNewPosition renames a source ID
// whose resolved event still has its payload, while the canonical ID has an open event at
// the same hash. The source event stays on the old ID, resolved (characterization), its
// leftover payload is retired, and its feed position is unchanged (characterization): it
// did not change from open to resolved.
func TestLateBinding_ResolvedSourceLeftoverRetiredWithoutNewPosition(t *testing.T) {
	ctx := context.Background()
	f := newRenameFixture(t, canonicalOpenSameHash, sourceResolvedLeftover)
	f.assertSourceClosedOnNative(t, ctx)
	if seq := f.feedSeqOf(t, ctx, f.sourceEvent); seq != f.sourceFeedSeq {
		t.Errorf("resolved source event's feed position %d, want %d unchanged", seq, f.sourceFeedSeq)
	}
	f.assertCanonicalUnchanged(t, ctx, true)
}
