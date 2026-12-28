// ABOUTME: Integration tests for CVE changes that are stored but are not material (PLAN.md section 5.3).
// ABOUTME: They must not fire a rule again, and must still let a rule fire that starts to match.
package alert_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/alert/dsl"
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

// TestNonMaterialChange_PackageSpellingReachesRules: material_hash takes a PyPI name in
// its folded form, while substring and full-text conditions read the stored spelling. A
// second source that spells the name differently re-checks the CVE.
func TestNonMaterialChange_PackageSpellingReachesRules(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newRecheckFixture(t)
	const cveID = "CVE-2026-33003"
	dotted := f.activeRule(t, ctx, `[{"field":"affected.package","operator":"starts_with","value":"zope.inter"}]`)
	hyphened := f.activeRule(t, ctx, `[{"field":"affected.package","operator":"starts_with","value":"zope-inter"}]`)
	exact := f.activeRule(t, ctx, `[{"field":"affected.package","operator":"eq","value":"zope.interface"}]`)

	patch := func(name string) feed.CanonicalPatch {
		return feed.CanonicalPatch{CVEID: cveID, AffectedPackages: []feed.AffectedPackage{
			{Ecosystem: "PyPI", PackageName: name, RangeType: "ECOSYSTEM", Introduced: "0", Fixed: "5.0"},
		}}
	}
	f.mergeAndEvaluate(t, ctx, f.tdb.Store, patch("zope.interface"), "ghsa")
	for name, rule := range map[string]struct {
		id   uuid.UUID
		want int
	}{"dotted": {dotted.ID, 1}, "hyphened": {hyphened.ID, 0}, "exact": {exact.ID, 1}} {
		if n := countAlertEvents(t, f.db, rule.id, cveID); n != rule.want {
			t.Fatalf("%s rule after the first source: %d events, want %d", name, n, rule.want)
		}
	}

	before, after := f.mergeAndEvaluate(t, ctx, f.tdb.Store, patch("zope-interface"), "osv")
	requireMatchInputsOnlyChange(t, before, after)
	if n, sent := countAlertEvents(t, f.db, hyphened.ID, cveID), f.fanouts(hyphened.ID, cveID); n != 1 || sent != 1 {
		t.Errorf("hyphened rule: %d events, %d notifications, want 1 and 1", n, sent)
	}
	if getMatchState(t, f.db, dotted.ID, cveID) {
		t.Error("dotted rule: event still open although no stored name matches")
	}
	if n, sent := countAlertEvents(t, f.db, exact.ID, cveID), f.fanouts(exact.ID, cveID); n != 1 || sent != 1 {
		t.Errorf("exact rule: %d events, %d notifications, want 1 and 1: it matches both spellings", n, sent)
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

// TestRetraction_OutweighsALiveAdvisoryUntilReversed rejects a CVE whose GitHub advisory
// stays live, restores it, and then rewords the description a second rule matched. The
// event resolves on the rejection, an advisory update does not reopen it, the restoration
// notifies once more, and the reworded description resolves its rule's event.
func TestRetraction_OutweighsALiveAdvisoryUntilReversed(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newRecheckFixture(t)
	const cveID = "CVE-2026-33004"
	severity := f.activeRule(t, ctx, highSeverityCond)
	wording := f.activeRule(t, ctx, `[{"field":"description_primary","operator":"contains","value":"gateway"}]`)

	high, text, edited, reworded := "HIGH", "A flaw in Example Gateway.", "A flaw in Example Gateway, explained.", "A flaw in Example Proxy."
	for _, step := range []struct {
		name, source, status       string
		description                *string
		withdrawn                  bool
		severityOpen, wordingOpen  bool
		severityFires, wordingFire int
	}{
		{"advisory", "ghsa", "", &text, false, true, true, 1, 1},
		{"published", "nvd", "Analyzed", &text, false, true, true, 1, 1},
		{"rejected", "nvd", "Rejected", &text, true, false, false, 1, 1},
		{"advisory edited", "ghsa", "", &edited, false, false, false, 1, 1},
		{"restored", "nvd", "Modified", &text, false, true, true, 2, 2},
		{"reworded", "nvd", "Modified", &reworded, false, true, false, 2, 2},
	} {
		f.mergeAndEvaluate(t, ctx, f.tdb.Store, feed.CanonicalPatch{
			CVEID: cveID, Status: step.status, Severity: &high, DescriptionPrimary: step.description, IsWithdrawn: step.withdrawn,
		}, step.source)
		if err := f.evaluator.EvaluateBatch(ctx); err != nil {
			t.Fatalf("EvaluateBatch after %s: %v", step.name, err)
		}
		for name, r := range map[string]struct {
			id    uuid.UUID
			open  bool
			fires int
		}{"severity": {severity.ID, step.severityOpen, step.severityFires}, "description": {wording.ID, step.wordingOpen, step.wordingFire}} {
			open, fires := getMatchState(t, f.db, r.id, cveID), f.fanouts(r.id, cveID)
			if open != r.open || fires != r.fires {
				t.Errorf("after %s, %s rule: open %v with %d notifications, want %v with %d", step.name, name, open, fires, r.open, r.fires)
			}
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

// TestEveryRuleField_StoredChangeIsEvaluated changes each field a rule can read, one at a
// time, and requires the evaluation that production would run to fire the rule that starts
// to match, on the realtime path and, had realtime failed, on the batch path.
// epss_score has its own path, and date_modified_source_max alone is not evaluated by
// decision (PLAN.md section 5.3).
func TestEveryRuleField_StoredChangeIsEvaluated(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newRecheckFixture(t)

	yes, low, high, before, after := true, 5.0, 9.8, "A flaw.", "A flaw in Example Gateway."
	medium, critical := "MEDIUM", "CRITICAL"
	january, march := time.Date(2026, time.January, 5, 0, 0, 0, 0, time.UTC), time.Date(2026, time.March, 5, 0, 0, 0, 0, time.UTC)
	pkg := func(eco, name string) []feed.AffectedPackage {
		return []feed.AffectedPackage{{Ecosystem: eco, PackageName: name, Introduced: "0"}}
	}
	base := feed.CanonicalPatch{
		Severity: &medium, CVSSv3Score: &low, CVSSv4Score: &low, DescriptionPrimary: &before,
		DatePublished: &march, AffectedPackages: pkg("npm", "left-pad"), InCISAKEV: &yes, KEVDateAdded: &march, KEVDueDate: &march,
	}
	cases := map[string]struct {
		cond   string
		change func(p *feed.CanonicalPatch)
	}{
		"severity":           {`"operator":"eq","value":"critical"`, func(p *feed.CanonicalPatch) { p.Severity = &critical }},
		"cvss_v3_score":      {`"operator":"gte","value":9`, func(p *feed.CanonicalPatch) { p.CVSSv3Score = &high }},
		"cvss_v4_score":      {`"operator":"gte","value":9`, func(p *feed.CanonicalPatch) { p.CVSSv4Score = &high }},
		"date_published":     {`"operator":"lt","value":"2026-02-01T00:00:00Z"`, func(p *feed.CanonicalPatch) { p.DatePublished = &january }},
		"cwe_ids":            {`"operator":"contains_any","value":["CWE-79"]`, func(p *feed.CanonicalPatch) { p.CWEIDs = []string{"CWE-79"} }},
		"in_cisa_kev":        {`"operator":"eq","value":false`, func(p *feed.CanonicalPatch) { p.InCISAKEV = nil }},
		"kev_ransomware_use": {`"operator":"eq","value":true`, func(p *feed.CanonicalPatch) { p.KEVRansomwareUse = &yes }},
		"kev_date_added":     {`"operator":"lt","value":"2026-02-01T00:00:00Z"`, func(p *feed.CanonicalPatch) { p.KEVDateAdded = &january }},
		"kev_due_date":       {`"operator":"lt","value":"2026-02-01T00:00:00Z"`, func(p *feed.CanonicalPatch) { p.KEVDueDate = &january }},
		"exploit_available":  {`"operator":"eq","value":true`, func(p *feed.CanonicalPatch) { p.ExploitAvailable = &yes }},
		"affected.ecosystem": {`"operator":"eq","value":"PyPI"`, func(p *feed.CanonicalPatch) { p.AffectedPackages = pkg("PyPI", "left-pad") }},
		"affected.package":   {`"operator":"eq","value":"right-pad"`, func(p *feed.CanonicalPatch) { p.AffectedPackages = pkg("npm", "right-pad") }},
		"affected.cpe_product": {`"operator":"eq","value":"nodejs:node.js"`, func(p *feed.CanonicalPatch) {
			p.CPEMatches = []feed.CPEMatch{{CPE: "cpe:2.3:a:nodejs:node.js:*:*:*:*:*:*:*:*", CPENormalized: "cpe:2.3:a:nodejs:node.js:*:*:*:*:*:*:*:*", Vulnerable: true}}
		}},
		"description_primary": {`"operator":"contains","value":"example gateway"`, func(p *feed.CanonicalPatch) { p.DescriptionPrimary = &after }},
		"fts_query":           {`"operator":"matches","value":"gateway"`, func(p *feed.CanonicalPatch) { p.DescriptionPrimary = &after }},
	}
	elsewhere := map[string]string{
		"cve_id":                   "TestLateBinding_RenamedCVEReachesBatch",
		"epss_score":               "the EPSS path",
		"date_modified_source_max": "not evaluated on its own",
	}

	n := 0
	for _, field := range dsl.ExportFieldDescriptions() {
		c, ok := cases[field.Name]
		if !ok {
			if elsewhere[field.Name] == "" {
				t.Errorf("rule field %s has no case: say what makes a stored change of it reach the evaluators", field.Name)
			}
			continue
		}
		n++
		cveID := fmt.Sprintf("CVE-2026-340%02d", n)
		cond := fmt.Sprintf(`[{"field":%q,%s},{"field":"cve_id","operator":"eq","value":%q}]`, field.Name, c.cond, cveID)
		realtime, batch := f.activeRule(t, ctx, cond), mustRule(t, ctx, f.tdb.Store, f.orgID, "and", cond, nil)
		patch := base
		patch.CVEID = cveID
		f.mergeAndEvaluate(t, ctx, f.tdb.Store, patch, "nvd")
		if got := countAlertEvents(t, f.db, realtime.ID, cveID); got != 0 {
			t.Fatalf("%s: %d events before the change, want 0", field.Name, got)
		}
		// A stored cursor and old change dates: only the change makes the CVE a batch candidate.
		if err := f.evaluator.EvaluateBatch(ctx); err != nil {
			t.Fatalf("EvaluateBatch: %v", err)
		}
		ageCorpus(t, ctx, f.db)

		c.change(&patch)
		f.mergeAndEvaluate(t, ctx, f.tdb.Store, patch, "nvd")
		activateRule(t, ctx, f.tdb.Store, f.orgID, batch.ID)
		if err := f.evaluator.EvaluateBatch(ctx); err != nil {
			t.Fatalf("EvaluateBatch: %v", err)
		}
		for path, rule := range map[string]uuid.UUID{"realtime": realtime.ID, "batch": batch.ID} {
			if got := countAlertEvents(t, f.db, rule, cveID); got != 1 {
				t.Errorf("%s: %d events on the %s path after the change, want 1", field.Name, got, path)
			}
		}
	}
}
