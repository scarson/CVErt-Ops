// ABOUTME: Integration tests for CVE changes that are stored but are not material (PLAN.md section 5.3).
// ABOUTME: They must not fire a rule again, and must still let a rule fire that starts to match.
package alert_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/check"
	"github.com/scarson/cvert-ops/internal/feed"
)

// TestNonMaterialChange_DescriptionAndPublishedDateReachRules: rules can match on the
// description and the published date, so a change to either re-checks the CVE. The rule
// that starts to match fires once, and a rule whose match did not change does not fire again.
func TestNonMaterialChange_DescriptionAndPublishedDateReachRules(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newRecheckFixture(t)
	const cveID = "CVE-2026-33001"
	sevRule := f.activeRule(t, ctx, highSeverityCond)
	descRule := f.activeRule(t, ctx, `[{"field":"description_primary","operator":"contains","value":"Example Gateway"}]`)
	ftsRule := f.activeRule(t, ctx, `[{"field":"fts_query","operator":"matches","value":"gateway"}]`)
	dateRule := f.activeRule(t, ctx, `[{"field":"date_published","operator":"lt","value":"2026-03-01T00:00:00Z"}]`)

	high := "HIGH"
	patch := func(description string, published time.Time) feed.CanonicalPatch {
		return feed.CanonicalPatch{CVEID: cveID, Severity: &high, DescriptionPrimary: &description, DatePublished: &published}
	}
	march := time.Date(2026, time.March, 5, 0, 0, 0, 0, time.UTC)
	february := time.Date(2026, time.February, 20, 0, 0, 0, 0, time.UTC)

	f.mergeAndEvaluate(t, ctx, f.tdb.Store, patch("A flaw in a network product.", march), "ghsa")
	if n := countAlertEvents(t, f.db, sevRule.ID, cveID); n != 1 {
		t.Fatalf("severity rule: %d events, want 1", n)
	}
	modified := dateModified(t, ctx, f.db, cveID)

	before, after := f.mergeAndEvaluate(t, ctx, f.tdb.Store, patch("A flaw in Example Gateway.", march), "nvd")
	requireMatchInputsOnlyChange(t, before, after)
	before, after = f.mergeAndEvaluate(t, ctx, f.tdb.Store, patch("A flaw in Example Gateway.", february), "nvd")
	requireMatchInputsOnlyChange(t, before, after)

	if got := dateModified(t, ctx, f.db, cveID); !got.Equal(modified) {
		t.Errorf("date_modified_canonical moved: %v -> %v", modified, got)
	}
	for name, rule := range map[string]struct{ events, sent int }{
		"severity":       {countAlertEvents(t, f.db, sevRule.ID, cveID), f.fanouts(sevRule.ID, cveID)},
		"description":    {countAlertEvents(t, f.db, descRule.ID, cveID), f.fanouts(descRule.ID, cveID)},
		"full text":      {countAlertEvents(t, f.db, ftsRule.ID, cveID), f.fanouts(ftsRule.ID, cveID)},
		"published date": {countAlertEvents(t, f.db, dateRule.ID, cveID), f.fanouts(dateRule.ID, cveID)},
	} {
		if rule.events != 1 || rule.sent != 1 {
			t.Errorf("%s rule: %d events, %d notifications, want 1 and 1", name, rule.events, rule.sent)
		}
	}
}

// TestNonMaterialChange_StatusWordsFireOnce takes a matching CVE through NVD's analysis
// states and MITRE's publication, evaluating on the realtime and batch paths after each
// merge as production does. The rule has exactly one event and one notification.
func TestNonMaterialChange_StatusWordsFireOnce(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newRecheckFixture(t)
	const cveID = "CVE-2026-33002"
	rule := f.activeRule(t, ctx, highSeverityCond)

	upper, lower, score := "HIGH", "high", 8.1
	deliveries := []struct {
		source, status string
		severity       *string
	}{
		{"acme-feed", "", &lower},
		{"ghsa", "", &upper},
		{"nvd", "Received", &upper},
		{"nvd", "Awaiting Analysis", &upper},
		{"nvd", "Undergoing Analysis", &upper},
		{"nvd", "Analyzed", &upper},
		{"mitre", "PUBLISHED", &upper},
		{"nvd", "Modified", &upper},
	}
	for _, d := range deliveries {
		f.mergeAndEvaluate(t, ctx, f.tdb.Store, feed.CanonicalPatch{
			CVEID: cveID, Status: d.status, Severity: d.severity, CVSSv3Score: &score,
		}, d.source)
		if err := f.evaluator.EvaluateBatch(ctx); err != nil {
			t.Fatalf("EvaluateBatch after %s %q: %v", d.source, d.status, err)
		}
		if n, sent := countAlertEvents(t, f.db, rule.ID, cveID), f.fanouts(rule.ID, cveID); n != 1 || sent != 1 {
			t.Errorf("after %s %q: %d events, %d notifications, want 1 and 1", d.source, d.status, n, sent)
		}
	}
}

// TestRetractedStatusHasOneMeaning: the realtime and batch evaluators leave out exactly
// the statuses that check.IsRetracted names, however a source spells them.
func TestRetractedStatusHasOneMeaning(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newRecheckFixture(t)
	const text = "A flaw in Example Gateway."
	const cond = `[{"field":"description_primary","operator":"contains","value":"Example Gateway"}]`
	realtimeRule := f.activeRule(t, ctx, cond)

	statuses := []string{"", "PUBLISHED", "Deferred", "Rejected", "REJECTED", "withdrawn", "Withdrawn"}
	cveID := func(i int) string { return fmt.Sprintf("CVE-2026-3301%d", i) }
	for i, status := range statuses {
		description := text
		f.mergeAndEvaluate(t, ctx, f.tdb.Store, feed.CanonicalPatch{CVEID: cveID(i), Status: status, DescriptionPrimary: &description}, "nvd")
	}
	batchRule := f.activeRule(t, ctx, cond)
	if err := f.evaluator.EvaluateBatch(ctx); err != nil {
		t.Fatalf("EvaluateBatch: %v", err)
	}
	for i, status := range statuses {
		want := 1
		if check.IsRetracted(status) {
			want = 0
		}
		for path, rule := range map[string]uuid.UUID{"realtime": realtimeRule.ID, "batch": batchRule.ID} {
			if n := countAlertEvents(t, f.db, rule, cveID(i)); n != want {
				t.Errorf("status %q: %d events on the %s path, want %d", status, n, path, want)
			}
		}
	}
}
