// ABOUTME: Integration tests for what CPE watchlist items match: platform CPEs of real golden CVEs, and literal prefixes.
// ABOUTME: Pins that items match vulnerable: false platform CPEs, so a hardware watchlist still sees its firmware CVEs.
package alert_test

import (
	"context"
	"database/sql"
	"testing"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/feed"
	"github.com/scarson/cvert-ops/internal/merge"
	"github.com/scarson/cvert-ops/internal/store"
	generated "github.com/scarson/cvert-ops/internal/store/generated"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// NVD marks hardware as vulnerable: false when the flaw is in its firmware
// (CVE-2017-12542), and an operating system as vulnerable: false when an
// application running on it is affected (CVE-2026-3909). CPE watchlist items
// match both. Dropping the first kind would silently stop alerts for a device
// someone is watching, which is worse than the noise from the second kind.
//
// Red Hat names its products with CPE 2.2 URIs, which an item matches as the
// formatted strings they are stored as.
func TestEvaluatorRealtime_CPEWatchlistMatchesGoldenCVEs(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		feed      string
		cveID     string
		watched   string
		wantMatch bool
	}{
		{"hardware named for its firmware", "nvd", "CVE-2017-12542", "cpe:2.3:h:hp:integrated_lights-out_4", true},
		{"firmware itself", "nvd", "CVE-2017-12542", "cpe:2.3:o:hp:integrated_lights-out_4_firmware", true},
		{"platform an application runs on", "nvd", "CVE-2026-3909", "cpe:2.3:o:microsoft:windows", true},
		{"unrelated product", "nvd", "CVE-2017-12542", "cpe:2.3:a:nodejs:node.js", false},
		{"Red Hat product release", "redhat", "CVE-2026-27962", "cpe:2.3:a:redhat:quay:3.12:", true},
		{"another Red Hat product release", "redhat", "CVE-2026-27962", "cpe:2.3:a:redhat:quay:3.13:", false},
		{"Red Hat release whose fix is deferred", "redhat", "CVE-2025-40110", "cpe:2.3:o:redhat:enterprise_linux:9:", true},
		{"Red Hat release that is not affected", "redhat", "CVE-2025-14174", "cpe:2.3:o:redhat:enterprise_linux:10:", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tdb := testutil.NewTestDB(t)
			ev := newTestEvaluator(t, tdb)
			ctx := context.Background()
			orgID := tdb.MustCreateOrg(t, ctx, "alert evaluator").ID

			if err := merge.Ingest(ctx, tdb.Store, testutil.GoldenPatch(t, tc.feed, tc.cveID), tc.feed); err != nil {
				t.Fatalf("Ingest: %v", err)
			}
			watchlist, err := tdb.CreateWatchlist(ctx, orgID, uuid.NullUUID{}, "platforms", sql.NullString{})
			if err != nil {
				t.Fatalf("CreateWatchlist: %v", err)
			}
			watched := tc.watched
			if _, err := tdb.CreateWatchlistItem(ctx, orgID, watchlist.ID, store.CreateWatchlistItemParams{
				ItemType:      generated.WatchlistItemTypeCpe,
				CpeNormalized: &watched,
			}); err != nil {
				t.Fatalf("CreateWatchlistItem: %v", err)
			}
			rule := mustRule(t, ctx, tdb.Store, orgID, "and",
				`[{"field":"cvss_v3_score","operator":"gte","value":0}]`, []uuid.UUID{watchlist.ID})
			activateRule(t, ctx, tdb.Store, orgID, rule.ID)

			if err := ev.EvaluateRealtime(ctx, tc.cveID); err != nil {
				t.Fatalf("EvaluateRealtime: %v", err)
			}

			got := countAlertEvents(t, tdb.DB(), rule.ID, tc.cveID) == 1
			if got != tc.wantMatch {
				t.Errorf("matched = %v, want %v", got, tc.wantMatch)
			}
		})
	}
}

// TestWatchlistCPEMatch_LiteralPrefix: every character of a CPE item stands for itself,
// letters in either case. CPE names hold backslashes, underscores and percent signs, which a
// LIKE pattern reads as an escape and as wildcards. Feeds' CPEs are stored in lower case.
func TestWatchlistCPEMatch_LiteralPrefix(t *testing.T) {
	t.Parallel()
	const cveID = "CVE-2026-10020"
	tests := []struct {
		name      string
		item      string
		cpe       string
		wantMatch bool
	}{
		{"escaped characters", `cpe:2.3:a:gnu:g\+\+:`, `cpe:2.3:a:gnu:g\+\+:9.1:*:*:*:*:*:*:*`, true},
		{"underscore against another character", `cpe:2.3:a:acme:foo_bar:`, `cpe:2.3:a:acme:foo-bar:1.0:*:*:*:*:*:*:*`, false},
		{"underscore against itself", `cpe:2.3:a:acme:foo_bar:`, `cpe:2.3:a:acme:foo_bar:1.0:*:*:*:*:*:*:*`, true},
		{"item stored in mixed case", `cpe:2.3:a:Acme:Foo_Bar:`, `cpe:2.3:a:acme:foo_bar:1.0:*:*:*:*:*:*:*`, true},
		{"percent sign against another character", `cpe:2.3:a:acme:100%25:`, `cpe:2.3:a:acme:100x25:1.0:*:*:*:*:*:*:*`, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tdb := testutil.NewTestDB(t)
			ev := newTestEvaluator(t, tdb)
			ctx := context.Background()
			orgID := tdb.MustCreateOrg(t, ctx, "alert evaluator").ID

			score := 9.8
			if err := merge.Ingest(ctx, tdb.Store, feed.CanonicalPatch{
				CVEID:        cveID,
				Status:       "Analyzed",
				CVSSv3Score:  &score,
				AffectedCPEs: []feed.AffectedCPE{{CPE: tc.cpe, CPENormalized: tc.cpe}},
			}, "nvd"); err != nil {
				t.Fatalf("Ingest: %v", err)
			}
			// A stored CPE that differed from the one written could give the wanted result
			// for the wrong reason.
			var stored string
			if err := tdb.DB().QueryRowContext(ctx,
				`SELECT string_agg(cpe_normalized, ' ') FROM cve_affected_cpes WHERE cve_id = $1`, cveID).Scan(&stored); err != nil {
				t.Fatalf("read stored CPE: %v", err)
			}
			if stored != tc.cpe {
				t.Fatalf("stored CPE = %q, want %q", stored, tc.cpe)
			}

			watchlist, err := tdb.CreateWatchlist(ctx, orgID, uuid.NullUUID{}, "products", sql.NullString{})
			if err != nil {
				t.Fatalf("CreateWatchlist: %v", err)
			}
			watched := tc.item
			item, err := tdb.CreateWatchlistItem(ctx, orgID, watchlist.ID, store.CreateWatchlistItemParams{
				ItemType:      generated.WatchlistItemTypeCpe,
				CpeNormalized: &watched,
			})
			if err != nil {
				t.Fatalf("CreateWatchlistItem: %v", err)
			}
			rule := mustRule(t, ctx, tdb.Store, orgID, "and",
				`[{"field":"cvss_v3_score","operator":"gte","value":0}]`, []uuid.UUID{watchlist.ID})
			activateRule(t, ctx, tdb.Store, orgID, rule.ID)
			if err := ev.EvaluateRealtime(ctx, cveID); err != nil {
				t.Fatalf("EvaluateRealtime: %v", err)
			}

			events, err := tdb.AppStore.ListAlertEvents(ctx, orgID, store.ListAlertEventsParams{Limit: 10, ExpandRule: true})
			if err != nil {
				t.Fatalf("ListAlertEvents: %v", err)
			}
			if !tc.wantMatch {
				if len(events) != 0 {
					t.Errorf("%d events, want none", len(events))
				}
				return
			}
			if len(events) != 1 {
				t.Fatalf("%d events, want 1", len(events))
			}
			// The listing names the item, by the same condition as the rule.
			if m := events[0].Rule.WatchlistMatches; len(m) != 1 || m[0].ItemID != item.ID {
				t.Errorf("listed matches = %+v, want only item %s", m, item.ID)
			}
		})
	}
}
