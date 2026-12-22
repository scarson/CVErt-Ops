// ABOUTME: Integration test for the digest of a report some of whose watchlists were deleted.
// ABOUTME: The digest covers the lists that are left, and its payload counts the others.
package notify_test

import (
	"context"
	"maps"
	"testing"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/testutil"
)

func TestWorker_Digest_DeletedWatchlists(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	org := s.MustCreateOrg(t, ctx, "DigestDeletedListOrg")
	live := packageWatchlist(t, ctx, s, org.ID, "widget")
	deleted := packageWatchlist(t, ctx, s, org.ID, "sprocket")

	type want struct {
		scope   string
		deleted int
		cves    map[string]int
	}
	reports := map[uuid.UUID]want{}
	for name, tc := range map[string]struct {
		lists []uuid.UUID
		want  want
	}{
		"no lists":      {nil, want{"all", 0, map[string]int{"CVE-2026-54001": 1, "CVE-2026-54002": 1}}},
		"one of two":    {[]uuid.UUID{live, deleted}, want{"watchlists", 1, map[string]int{"CVE-2026-54001": 1}}},
		"the only list": {[]uuid.UUID{deleted}, want{"watchlists_empty", 1, map[string]int{}}},
	} {
		reports[newBoundReport(t, ctx, s, org.ID, dueReportParams(name, true, tc.lists...)).ID] = tc.want
	}
	if err := s.DeleteWatchlist(ctx, org.ID, deleted); err != nil {
		t.Fatalf("DeleteWatchlist: %v", err)
	}
	ingestPackageCVE(t, ctx, s, "CVE-2026-54001", "widget")
	ingestPackageCVE(t, ctx, s, "CVE-2026-54002", "sprocket")

	newTestWorker(s, nil, digestWorkerConfig).RunDigestOnce(ctx)

	for id, want := range reports {
		name := mustGetReport(t, ctx, s, org.ID, id).Name
		var scope string
		var count int
		if err := s.DB().QueryRowContext(ctx,
			`SELECT payload->>'scope', (payload->>'deleted_watchlists')::int FROM notification_deliveries WHERE report_id = $1`,
			id).Scan(&scope, &count); err != nil {
			t.Fatalf("%s: read the digest: %v", name, err)
		}
		if scope != want.scope || count != want.deleted {
			t.Errorf("%s: scope %q and %d deleted watchlists, want %q and %d", name, scope, count, want.scope, want.deleted)
		}
		if got := digestCVECounts(t, ctx, s.DB(), id); !maps.Equal(got, want.cves) {
			t.Errorf("%s: digests per CVE = %v, want %v", name, got, want.cves)
		}
	}
}
