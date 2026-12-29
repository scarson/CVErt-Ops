// ABOUTME: Integration tests of the packages with a version that a delivery payload names for each CVE.
// ABOUTME: Alerts and digests must name what the version check lists, with its verdict and fix.
package alert_test

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"

	"github.com/scarson/cvert-ops/internal/check"
	"github.com/scarson/cvert-ops/internal/ecosystem"
	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// storedMatch returns the matched packages in the payload of the rule's event for the CVE.
func (f *cveListFixture) storedMatch(t *testing.T, ctx context.Context, cveID string) store.CVESnapshot {
	t.Helper()
	var payload []byte
	if err := f.db.QueryRowContext(ctx, `SELECT fanout_payload FROM alert_events WHERE rule_id = $1 AND cve_id = $2`, f.rule.ID, cveID).Scan(&payload); err != nil {
		t.Fatalf("read payload of %s: %v", cveID, err)
	}
	var snap store.CVESnapshot
	if err := json.Unmarshal(payload, &snap); err != nil {
		t.Fatalf("payload of %s: %v", cveID, err)
	}
	return snap
}

func TestMatchedPackages_DjangoReleaseLines(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := newVersionListFixture(t, ctx)
	advisory := testutil.DjangoAdvisory()
	f.tdb.MustIngest(t, ctx, advisory, "osv")
	var items []store.CreateWatchlistItemParams
	var want []store.MatchedPackage
	for _, tc := range testutil.DjangoVersions {
		items = append(items, versionItem("PyPI", "django", tc.Version))
		if tc.Verdict == "not_affected" {
			continue
		}
		p := store.MatchedPackage{Ecosystem: "PyPI", PackageName: "django", Version: tc.Version, Verdict: tc.Verdict, Reason: check.Reason(tc.Reason)}
		if tc.Verdict == check.VerdictAffected {
			p.FixedVersion = "5.2.11"
		}
		want = append(want, p)
	}
	f.replace(t, ctx, items...)
	f.evaluateBatch(t, ctx)
	matched := f.storedMatch(t, ctx, advisory.CVEID).MatchedPackages
	assert.Equal(t, len(want), matched.Total)
	assert.ElementsMatch(t, want, matched.Packages)
	rows, err := f.tdb.AppStore.DigestCVEs(ctx, store.DigestQuery{OrgID: f.orgID, WatchlistIDs: []uuid.UUID{f.watchlist}})
	if err != nil || len(rows) != 1 {
		t.Fatalf("digest: %d rows, %v", len(rows), err)
	}
	assert.Equal(t, advisory.CVEID, rows[0].CveID)
	assert.Equal(t, matched, rows[0].Matched)
}

func TestMatchedPackages_AlertAndDigest(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newVersionListFixture(t, ctx)
	second := watchlistOf(t, ctx, f.tdb, f.orgID, verWidget("1.0.0"), verWidget("1.5.0")) // 1.0.0 is on both
	if _, _, err := f.tdb.UpdateAlertRule(ctx, f.orgID, f.rule.ID, func(r *store.AlertRuleRow) error {
		r.WatchlistIds = append(r.WatchlistIds, second)
		return nil
	}); err != nil {
		t.Fatalf("UpdateAlertRule: %v", err)
	}
	f.replace(t, ctx, verWidget("1.0.0"), verWidget("2.0.0"), packageItem("PyPI", "Ver_Widget"))
	f.evaluateBatch(t, ctx)

	npm := func(version, verdict string, reason check.Reason, fixed string) store.MatchedPackage {
		return store.MatchedPackage{Ecosystem: "npm", PackageName: "ver-widget", Version: version, Verdict: verdict, Reason: reason, FixedVersion: fixed}
	}
	want := map[string]store.MatchedPackages{
		cveVerBelow2: {Total: 2, Packages: []store.MatchedPackage{
			npm("1.0.0", check.VerdictAffected, "", "2.0.0"), npm("1.5.0", check.VerdictAffected, "", "2.0.0")}},
		cveVerFrom2: {Total: 1, Packages: []store.MatchedPackage{npm("2.0.0", check.VerdictAffected, "", "2.5.0")}},
		cveVerPyPI:  {}, // matches an item without a version
	}
	digest, err := f.tdb.AppStore.DigestCVEs(ctx, store.DigestQuery{OrgID: f.orgID, WatchlistIDs: []uuid.UUID{f.watchlist, second}})
	if err != nil {
		t.Fatalf("DigestCVEs: %v", err)
	}
	inDigest := map[string]store.MatchedPackages{}
	for _, row := range digest {
		inDigest[row.CveID] = row.Matched
	}
	for cveID, matched := range want {
		if cveID != cveVerPyPI { // no event: the list's history does not alert (PLAN.md section 9.2)
			snap := f.storedMatch(t, ctx, cveID)
			assert.Equal(t, matched, snap.MatchedPackages, "alert of %s", cveID)
			assert.Equal(t, "description of "+cveID, snap.Description, "the rest of the payload of %s", cveID)
		}
		got, listed := inDigest[cveID]
		assert.True(t, listed, "%s in the digest", cveID)
		assert.Equal(t, matched, got, "digest entry of %s", cveID)
	}
	// Every verdict is the check's, those that are not possible to evaluate included.
	for _, cveID := range []string{cveVerNoOrder, cveVerCNA} {
		got := f.storedMatch(t, ctx, cveID).MatchedPackages
		assert.Equal(t, inDigest[cveID], got, "alert and digest of %s", cveID)
		assert.Equal(t, 3, got.Total, "packages of %s", cveID)
		for _, p := range got.Packages {
			answer := checkAnswers(t, ctx, f.tdb, f.orgID, p.Ecosystem, p.PackageName, p.Version)[cveID]
			assert.Equal(t, answer.verdict, p.Verdict, "%s %s", cveID, p.Version)
			assert.Equal(t, answer.reason, string(p.Reason), "%s %s", cveID, p.Version)
		}
	}
}

// TestMatchedPackages_SpellingsOfOnePackage: two spellings that the check reads as one package
// count once.
func TestMatchedPackages_SpellingsOfOnePackage(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newVersionListFixture(t, ctx)
	f.replace(t, ctx, versionItem("PyPI", "Ver_Widget", "1.0"), versionItem("PyPI", "ver.widget", "1.0"), versionItem("PyPI", "ver.widget", "1.0.0"),
		versionItem("Packagist", "drupal/ver_form", "1.0.0"), versionItem(ecosystem.DrupalPackages, "drupal/ver_form", "1.0.0"))
	f.evaluateBatch(t, ctx)
	got := f.storedMatch(t, ctx, cveVerPyPI)
	assert.Equal(t, 2, got.Total, "PyPI versions")
	assert.Equal(t, []string{"1.0", "1.0.0"}, []string{got.Packages[0].Version, got.Packages[1].Version})
	assert.Equal(t, 1, f.storedMatch(t, ctx, cveVerDrupal).Total, "Packagist and Drupal's repository")
}

// A payload names a few of many versions, and says how many there are.
func TestMatchedPackages_ManyVersions(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newVersionListFixture(t, ctx)
	items := make([]store.CreateWatchlistItemParams, 30)
	for i := range items {
		items[i] = verWidget(fmt.Sprintf("1.0.%d", i))
	}
	f.replace(t, ctx, items...)
	f.evaluateBatch(t, ctx)
	got := f.storedMatch(t, ctx, cveVerBelow2)
	assert.Len(t, got.Packages, 10)
	assert.Equal(t, 30, got.Total)
}

// TestMatchedPackages_ReadOnce: the write of an event reads the rows of the versioned items'
// packages once, to judge the match again and to name the packages in the payload. The evaluation
// before it reads them only for a CVE that no item without a version matches. A list without
// versions reads none.
func TestMatchedPackages_ReadOnce(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		items []store.CreateWatchlistItemParams
		reads int
		total int
	}{
		"version":                {[]store.CreateWatchlistItemParams{verWidget("1.0.0")}, 2, 1},
		"no version":             {[]store.CreateWatchlistItemParams{packageItem("npm", "ver-widget")}, 0, 0},
		"both match":             {[]store.CreateWatchlistItemParams{packageItem("npm", "ver-widget"), verWidget("1.0.0")}, 1, 1},
		"version does not match": {[]store.CreateWatchlistItemParams{packageItem("npm", "ver-widget"), verWidget("2.0.0")}, 1, 0},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			f := newVersionListFixture(t, ctx)
			f.replace(t, ctx, tc.items...)
			const limit = 1000
			hook := &statementHook{text: versionedRowsStatement, nth: limit}
			if err := hookedEvaluator(f.hookedStore(t, ctx, hook)).EvaluateRealtime(ctx, cveVerBelow2); err != nil {
				t.Fatalf("EvaluateRealtime: %v", err)
			}
			snap := f.storedMatch(t, ctx, cveVerBelow2)
			assert.Equal(t, tc.total, snap.Total, "packages in the payload")
			assert.Len(t, snap.Packages, tc.total)
			assert.Equal(t, "description of "+cveVerBelow2, snap.Description)
			assert.Equal(t, tc.reads, limit-hook.nth, "readings of the package rows")
		})
	}
}
