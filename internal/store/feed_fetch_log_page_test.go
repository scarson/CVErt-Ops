// ABOUTME: Direct tests for ListFeedFetchLogsPaginated: one feed's fetch logs, newest first, by keyset.
// ABOUTME: Covers the feed filter, a tie on started_at, the cursor, and the returned fields.
package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
)

func TestListFeedFetchLogsPaginated(t *testing.T) {
	t.Parallel()
	tdb := testutil.NewTestDB(t)
	ctx := context.Background()

	insert := func(feedName string, startedAt time.Time, status string, fetched, upserted int32) uuid.UUID {
		t.Helper()
		ended := startedAt.Add(time.Minute)
		id, err := tdb.InsertFeedFetchLog(ctx, store.FeedFetchLog{
			FeedName: feedName, StartedAt: startedAt, EndedAt: &ended,
			Status: status, ItemsFetched: fetched, ItemsUpserted: upserted,
		})
		if err != nil {
			t.Fatalf("setup: InsertFeedFetchLog: %v", err)
		}
		return id
	}
	// InsertFeedFetchLog stores the given started_at, so no clock reading is involved.
	nvd := []keysetRow{
		{adminListBase.Add(3 * time.Hour), uuid.Nil},
		{adminListBase.Add(2 * time.Hour), uuid.Nil},
		{adminListBase.Add(2 * time.Hour), uuid.Nil}, // ties with the row above
		{adminListBase.Add(1 * time.Hour), uuid.Nil},
	}
	counts := map[uuid.UUID][2]int32{} // fetched, upserted
	for i := range nvd {
		fetched, upserted := int32(10+i), int32(5+i) //nolint:gosec // G115: small loop index
		nvd[i].id = insert("nvd", nvd[i].at, "success", fetched, upserted)
		counts[nvd[i].id] = [2]int32{fetched, upserted}
	}
	kevAt := adminListBase.Add(5 * time.Hour) // newer than every nvd row
	kevID := insert("kev", kevAt, "error", 7, 3)
	// An older kev row inside the nvd rows' time span: a continuation that dropped the
	// feed filter would return it after the cursor.
	kevOldAt := adminListBase.Add(90 * time.Minute)
	kevOldID := insert("kev", kevOldAt, "success", 1, 1)
	startedAt := map[uuid.UUID]time.Time{kevID: kevAt, kevOldID: kevOldAt}
	for _, r := range nvd {
		startedAt[r.id] = r.at
	}
	want := keysetOrder(nvd...)

	list := func(t *testing.T, feedName string, afterAt *time.Time, afterID *uuid.UUID, limit int) []store.FeedFetchLog {
		t.Helper()
		logs, err := tdb.AppStore.ListFeedFetchLogsPaginated(ctx, feedName, afterAt, afterID, limit)
		if err != nil {
			t.Fatalf("ListFeedFetchLogsPaginated(%q): %v", feedName, err)
		}
		return logs
	}
	ids := func(logs []store.FeedFetchLog) []uuid.UUID {
		out := make([]uuid.UUID, len(logs))
		for i, l := range logs {
			out[i] = l.ID
		}
		return out
	}

	t.Run("feed_filter", func(t *testing.T) {
		assertIDs(t, "nvd logs", ids(list(t, "nvd", nil, nil, 10)), want)
	})
	t.Run("first_page", func(t *testing.T) {
		assertIDs(t, "first page", ids(list(t, "nvd", nil, nil, 2)), want[:2])
	})
	t.Run("next_page_after_tie", func(t *testing.T) {
		cursorAt, cursorID := startedAt[want[1]], want[1]
		assertIDs(t, "next page", ids(list(t, "nvd", &cursorAt, &cursorID, 10)), want[2:])
	})
	t.Run("other_feed", func(t *testing.T) {
		assertIDs(t, "kev logs", ids(list(t, "kev", nil, nil, 10)), []uuid.UUID{kevID, kevOldID})
	})
	t.Run("unknown_feed", func(t *testing.T) {
		if got := list(t, "osv", nil, nil, 10); len(got) != 0 {
			t.Errorf("osv logs = %v, want none", ids(got))
		}
	})
	t.Run("fields", func(t *testing.T) {
		got := list(t, "kev", nil, nil, 10)
		if len(got) != 2 {
			t.Fatalf("got %d kev logs, want 2", len(got))
		}
		l := got[0]
		wantEnded := kevAt.Add(time.Minute)
		if l.FeedName != "kev" || l.Status != "error" || l.ItemsFetched != 7 || l.ItemsUpserted != 3 ||
			!l.StartedAt.Equal(kevAt) || l.EndedAt == nil || !l.EndedAt.Equal(wantEnded) {
			t.Errorf("log = %+v, want kev, error, 7 fetched, 3 upserted, started %v, ended %v", l, kevAt, wantEnded)
		}
		// Each nvd row keeps its own counts.
		nvdLogs := list(t, "nvd", nil, nil, 10)
		if len(nvdLogs) != len(nvd) {
			t.Fatalf("got %d nvd logs, want %d", len(nvdLogs), len(nvd))
		}
		for _, l := range nvdLogs {
			if want := counts[l.ID]; l.ItemsFetched != want[0] || l.ItemsUpserted != want[1] {
				t.Errorf("nvd log %s: %d fetched, %d upserted; want %d and %d", l.ID, l.ItemsFetched, l.ItemsUpserted, want[0], want[1])
			}
		}
	})
}
