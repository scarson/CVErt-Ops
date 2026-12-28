// ABOUTME: Integration tests for store/ai.go — AI quota, cache, and request log store methods.
// ABOUTME: Uses testutil.NewTestDB; each test runs in its own container (t.Parallel).
package store_test

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
)

func TestIncrementAIUsage_CreatesAndIncrements(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "AIUsageOrg1")

	// First call creates the row with count=1.
	day := mustCountAIUsage(t, s.Store, org.ID, "nl_search", 2)
	if got := aiUsageCount(t, s, org.ID, "nl_search", day); got != 1 {
		t.Errorf("count after first increment = %d, want 1", got)
	}

	// Second call increments to 2.
	mustCountAIUsage(t, s.Store, org.ID, "nl_search", 2)
	if got := aiUsageCount(t, s, org.ID, "nl_search", day); got != 2 {
		t.Errorf("count after second increment = %d, want 2", got)
	}
}

func TestIncrementAIUsage_StopsAtTheLimit(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	org := s.MustCreateOrg(t, ctx, "AIUsageLimitOrg")

	// The steps run in order on one counter: the limit can change between requests.
	steps := []struct {
		limit       int
		wantCounted bool
		wantCount   int
	}{
		{0, false, 0},          // no row yet, and none is made
		{1, true, 1},           // first request of the day
		{1, false, 1},          // at the limit
		{2, true, 2},           // raised
		{1, false, 2},          // lowered below the count
		{0, false, 2},          // switched off
		{-1, true, 3},          // unlimited
		{-7, true, 4},          // every negative limit is unlimited
		{4, false, 4},          // limited again
		{math.MaxInt, true, 5}, // wider than the count's column
	}
	for i, step := range steps {
		_, counted, err := s.AppStore.IncrementAIUsage(ctx, org.ID, "summarize", step.limit)
		if err != nil {
			t.Fatalf("step %d: IncrementAIUsage(limit %d): %v", i, step.limit, err)
		}
		if counted != step.wantCounted {
			t.Errorf("step %d: limit %d counted = %v, want %v", i, step.limit, counted, step.wantCounted)
		}
		var rows, count int
		if err := s.DB().QueryRowContext(ctx,
			"SELECT count(*), COALESCE(SUM(count), 0) FROM ai_usage_counters WHERE org_id = $1", org.ID).Scan(&rows, &count); err != nil {
			t.Fatalf("read usage: %v", err)
		}
		if count != step.wantCount || (step.wantCount == 0) != (rows == 0) {
			t.Errorf("step %d: %d rows with count %d, want count %d", i, rows, count, step.wantCount)
		}
	}
}

func TestIncrementAIUsage_ConcurrentRequestsStopAtTheLimit(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	org := s.MustCreateOrg(t, ctx, "AIUsageConcurrentOrg")

	const limit, requests = 5, 20
	var countedTotal atomic.Int32
	var wg sync.WaitGroup
	for range requests {
		wg.Go(func() {
			_, counted, err := s.IncrementAIUsage(ctx, org.ID, "nl_search", limit)
			if err != nil {
				t.Errorf("IncrementAIUsage: %v", err)
			}
			if counted {
				countedTotal.Add(1)
			}
		})
	}
	wg.Wait()
	if got := countedTotal.Load(); got != limit {
		t.Errorf("%d of %d requests counted, want %d", got, requests, limit)
	}
}

// TestIncrementAIUsage_CountsOnTheUTCDay sets the database's time zone to one whose date
// differs from the UTC date at the time of the test.
func TestIncrementAIUsage_CountsOnTheUTCDay(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	org := s.MustCreateOrg(t, ctx, "AIUsageUTCOrg")

	zone := "Etc/GMT+12" // 12 hours behind UTC
	if time.Now().UTC().Hour() >= 12 {
		zone = "Etc/GMT-14" // 14 hours ahead of UTC
	}
	if _, err := s.DB().ExecContext(ctx, fmt.Sprintf(`DO $$ BEGIN
		EXECUTE format('ALTER DATABASE %%I SET timezone = %%L', current_database(), '%s'); END $$`, zone)); err != nil {
		t.Fatalf("set the database time zone: %v", err)
	}
	s.Pool().Reset() // connections opened from here on use the zone

	var local, utcBefore string
	if err := s.DB().QueryRowContext(ctx,
		"SELECT CURRENT_DATE::text, (now() AT TIME ZONE 'UTC')::date::text").Scan(&local, &utcBefore); err != nil {
		t.Fatalf("read the dates: %v", err)
	}
	if local == utcBefore {
		t.Fatalf("the date is %s in %s and in UTC, so the test shows nothing", local, zone)
	}
	day := mustCountAIUsage(t, s.Store, org.ID, "nl_search", 1)
	// A test that runs across midnight UTC may see the day after utcBefore.
	if got, utcAfter := day.Format(time.DateOnly), time.Now().UTC().Format(time.DateOnly); got != utcBefore && got != utcAfter {
		t.Errorf("counted on %s, want the UTC date %s", got, utcBefore)
	}

	// The returned day finds the row again.
	if err := s.UpdateAIUsageTokens(ctx, org.ID, "nl_search", day, 4, 2); err != nil {
		t.Fatalf("UpdateAIUsageTokens: %v", err)
	}
	if in, out := aiTokenTotals(t, s, org.ID, "nl_search"); in != 4 || out != 2 {
		t.Errorf("tokens = %d in, %d out; want 4 and 2", in, out)
	}
	if err := s.DecrementAIUsage(ctx, org.ID, "nl_search", day); err != nil {
		t.Fatalf("DecrementAIUsage: %v", err)
	}
	if got := aiUsageCount(t, s, org.ID, "nl_search", day); got != 0 {
		t.Errorf("count after the decrement = %d, want 0", got)
	}
}

// TestAIUsage_ADayDoesNotTouchAnother covers a request counted before midnight and recorded
// after it, and a limit reached yesterday.
func TestAIUsage_ADayDoesNotTouchAnother(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	org := s.MustCreateOrg(t, ctx, "AIUsageDaysOrg")

	today := mustCountAIUsage(t, s.Store, org.ID, "nl_search", 2)
	yesterday := today.AddDate(0, 0, -1)
	if _, err := s.DB().ExecContext(ctx,
		"INSERT INTO ai_usage_counters (org_id, feature, date, count) VALUES ($1, 'nl_search', $2, 2)", org.ID, yesterday); err != nil {
		t.Fatalf("seed yesterday's usage: %v", err)
	}

	if err := s.AppStore.DecrementAIUsage(ctx, org.ID, "nl_search", yesterday); err != nil {
		t.Fatalf("DecrementAIUsage: %v", err)
	}
	if err := s.AppStore.UpdateAIUsageTokens(ctx, org.ID, "nl_search", yesterday, 9, 8); err != nil {
		t.Fatalf("UpdateAIUsageTokens: %v", err)
	}
	mustCountAIUsage(t, s.AppStore, org.ID, "nl_search", 2)

	for _, want := range []struct {
		day           time.Time
		count, tokens int
	}{{yesterday, 1, 17}, {today, 2, 0}} {
		if got := aiUsageCount(t, s, org.ID, "nl_search", want.day); got != want.count {
			t.Errorf("count on %s = %d, want %d", want.day.Format(time.DateOnly), got, want.count)
		}
		var tokens int
		if err := s.DB().QueryRowContext(ctx,
			"SELECT input_tokens + output_tokens FROM ai_usage_counters WHERE org_id = $1 AND date = $2", org.ID, want.day).Scan(&tokens); err != nil {
			t.Fatalf("read tokens: %v", err)
		}
		if tokens != want.tokens {
			t.Errorf("tokens on %s = %d, want %d", want.day.Format(time.DateOnly), tokens, want.tokens)
		}
	}
}

func TestIncrementAIUsage_SeparateFeatures(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "AIUsageOrg2")

	// Increment nl_search twice.
	mustCountAIUsage(t, s.Store, org.ID, "nl_search", 2)
	day := mustCountAIUsage(t, s.Store, org.ID, "nl_search", 2)
	if got := aiUsageCount(t, s, org.ID, "nl_search", day); got != 2 {
		t.Errorf("nl_search count = %d, want 2", got)
	}

	// Increment summarize once — independent counter.
	day = mustCountAIUsage(t, s.Store, org.ID, "summarize", 1)
	if got := aiUsageCount(t, s, org.ID, "summarize", day); got != 1 {
		t.Errorf("summarize count = %d, want 1", got)
	}
}

func TestDecrementAIUsage_FloorsAtZero(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "AIUsageOrg3")

	// Create a row with count=1.
	day := mustCountAIUsage(t, s.Store, org.ID, "nl_search", 1)

	// Decrement to 0, then again — should stay at 0 (GREATEST floor).
	for range 2 {
		if err := s.DecrementAIUsage(ctx, org.ID, "nl_search", day); err != nil {
			t.Fatalf("DecrementAIUsage: %v", err)
		}
		if got := aiUsageCount(t, s, org.ID, "nl_search", day); got != 0 {
			t.Errorf("count after a decrement = %d, want 0", got)
		}
	}
}

func TestUpdateAIUsageTokens(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	org := s.MustCreateOrg(t, ctx, "AIUsageOrg4")

	// IncrementAIUsage creates the row (count=1, tokens=0).
	day := mustCountAIUsage(t, s.Store, org.ID, "summarize", 1)

	// Add token counts.
	if err := s.UpdateAIUsageTokens(ctx, org.ID, "summarize", day, 100, 50); err != nil {
		t.Fatalf("UpdateAIUsageTokens: %v", err)
	}

	// Add more tokens — should accumulate.
	if err := s.UpdateAIUsageTokens(ctx, org.ID, "summarize", day, 200, 150); err != nil {
		t.Fatalf("UpdateAIUsageTokens (second): %v", err)
	}

	// No store method reads tokens back, so read the counter row directly.
	if in, out := aiTokenTotals(t, s, org.ID, "summarize"); in != 300 || out != 200 {
		t.Errorf("tokens = %d in, %d out; want 300 and 200", in, out)
	}
}

// mustCountAIUsage counts one request that limit must allow, and returns its day.
func mustCountAIUsage(t *testing.T, s *store.Store, orgID uuid.UUID, feature string, limit int) time.Time {
	t.Helper()
	day, counted, err := s.IncrementAIUsage(context.Background(), orgID, feature, limit)
	if err != nil {
		t.Fatalf("IncrementAIUsage: %v", err)
	}
	if !counted {
		t.Fatalf("IncrementAIUsage(limit %d) refused the request", limit)
	}
	return day
}

// aiUsageCount reads an org's request count for a feature and day through the superuser
// connection.
func aiUsageCount(t *testing.T, s *testutil.TestDB, orgID uuid.UUID, feature string, day time.Time) int {
	t.Helper()
	var count int
	if err := s.DB().QueryRowContext(context.Background(),
		"SELECT count FROM ai_usage_counters WHERE org_id = $1 AND feature = $2 AND date = $3",
		orgID, feature, day).Scan(&count); err != nil {
		t.Fatalf("read usage count: %v", err)
	}
	return count
}

// aiTokenTotals reads the token totals of an org's usage counter row for a feature
// through the superuser connection.
func aiTokenTotals(t *testing.T, s *testutil.TestDB, orgID uuid.UUID, feature string) (input, output int) {
	t.Helper()
	if err := s.DB().QueryRowContext(context.Background(),
		"SELECT input_tokens, output_tokens FROM ai_usage_counters WHERE org_id = $1 AND feature = $2",
		orgID, feature).Scan(&input, &output); err != nil {
		t.Fatalf("read token totals: %v", err)
	}
	return input, output
}

// aiRequestLogRow is the stored part of an AI request log entry that the tests check.
type aiRequestLogRow struct {
	Feature, InputHash, Status, ErrorType string
	CacheHit                              bool
	InputTokens, OutputTokens             int
}

// aiRequestLogRows reads an org's AI request log rows, ordered by input hash,
// through the superuser connection. A token count that is NULL reads as -1.
func aiRequestLogRows(t *testing.T, s *testutil.TestDB, orgID uuid.UUID) []aiRequestLogRow {
	t.Helper()
	rows, err := s.DB().QueryContext(context.Background(), `
		SELECT feature, input_hash, status, coalesce(error_type, ''), cache_hit,
		       coalesce(input_tokens, -1), coalesce(output_tokens, -1)
		FROM ai_request_log WHERE org_id = $1 ORDER BY input_hash`, orgID)
	if err != nil {
		t.Fatalf("read AI request log: %v", err)
	}
	defer rows.Close() //nolint:errcheck // read-only query in a test
	var out []aiRequestLogRow
	for rows.Next() {
		var r aiRequestLogRow
		if err := rows.Scan(&r.Feature, &r.InputHash, &r.Status, &r.ErrorType, &r.CacheHit, &r.InputTokens, &r.OutputTokens); err != nil {
			t.Fatalf("scan AI request log: %v", err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("read AI request log: %v", err)
	}
	return out
}

func TestGetAIQuotaOverride_NotFound(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "AIQuotaOrg1")

	limit, found, err := s.GetAIQuotaOverride(ctx, org.ID, "nl_search")
	if err != nil {
		t.Fatalf("GetAIQuotaOverride: %v", err)
	}
	if found {
		t.Error("expected found=false for missing override")
	}
	if limit != 0 {
		t.Errorf("limit = %d, want 0 when not found", limit)
	}
}

func TestSetAndGetAIQuotaOverride(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "AIQuotaOrg2")

	// Set an override.
	if err := s.SetAIQuotaOverride(ctx, org.ID, "nl_search", 500); err != nil {
		t.Fatalf("SetAIQuotaOverride: %v", err)
	}

	// Read it back.
	limit, found, err := s.GetAIQuotaOverride(ctx, org.ID, "nl_search")
	if err != nil {
		t.Fatalf("GetAIQuotaOverride: %v", err)
	}
	if !found {
		t.Fatal("expected found=true after setting override")
	}
	if limit != 500 {
		t.Errorf("limit = %d, want 500", limit)
	}

	// Upsert with a different value.
	if err := s.SetAIQuotaOverride(ctx, org.ID, "nl_search", 1000); err != nil {
		t.Fatalf("SetAIQuotaOverride (upsert): %v", err)
	}
	limit, found, err = s.GetAIQuotaOverride(ctx, org.ID, "nl_search")
	if err != nil {
		t.Fatalf("GetAIQuotaOverride (after upsert): %v", err)
	}
	if !found || limit != 1000 {
		t.Errorf("after upsert: found=%v, limit=%d, want found=true, limit=1000", found, limit)
	}
}

func TestDeleteAIQuotaOverride(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "AIQuotaOrg3")

	if err := s.SetAIQuotaOverride(ctx, org.ID, "summarize", 200); err != nil {
		t.Fatalf("SetAIQuotaOverride: %v", err)
	}

	if err := s.DeleteAIQuotaOverride(ctx, org.ID, "summarize"); err != nil {
		t.Fatalf("DeleteAIQuotaOverride: %v", err)
	}

	_, found, err := s.GetAIQuotaOverride(ctx, org.ID, "summarize")
	if err != nil {
		t.Fatalf("GetAIQuotaOverride (after delete): %v", err)
	}
	if found {
		t.Error("expected found=false after deleting override")
	}
}

func TestListAIQuotaOverrides(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org1 := s.MustCreateOrg(t, ctx, "AIQuotaOrg4a")
	org2 := s.MustCreateOrg(t, ctx, "AIQuotaOrg4b")

	// Set overrides for two orgs.
	if err := s.SetAIQuotaOverride(ctx, org1.ID, "nl_search", 100); err != nil {
		t.Fatalf("SetAIQuotaOverride org1 nl_search: %v", err)
	}
	if err := s.SetAIQuotaOverride(ctx, org2.ID, "summarize", 200); err != nil {
		t.Fatalf("SetAIQuotaOverride org2 summarize: %v", err)
	}

	rows, err := s.ListAIQuotaOverrides(ctx)
	if err != nil {
		t.Fatalf("ListAIQuotaOverrides: %v", err)
	}
	if len(rows) < 2 {
		t.Fatalf("ListAIQuotaOverrides returned %d rows, want >= 2", len(rows))
	}

	// Verify our overrides are in the results.
	foundOrg1, foundOrg2 := false, false
	for _, r := range rows {
		if r.OrgID == org1.ID && r.Feature == "nl_search" && r.DailyLimit == 100 {
			foundOrg1 = true
		}
		if r.OrgID == org2.ID && r.Feature == "summarize" && r.DailyLimit == 200 {
			foundOrg2 = true
		}
	}
	if !foundOrg1 {
		t.Error("org1 nl_search override not found in list")
	}
	if !foundOrg2 {
		t.Error("org2 summarize override not found in list")
	}
}

func TestListAIQuotaOverridesForOrg(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "AIQuotaOrg5")

	if err := s.SetAIQuotaOverride(ctx, org.ID, "nl_search", 100); err != nil {
		t.Fatalf("SetAIQuotaOverride nl_search: %v", err)
	}
	if err := s.SetAIQuotaOverride(ctx, org.ID, "summarize", 200); err != nil {
		t.Fatalf("SetAIQuotaOverride summarize: %v", err)
	}

	rows, err := s.ListAIQuotaOverridesForOrg(ctx, org.ID)
	if err != nil {
		t.Fatalf("ListAIQuotaOverridesForOrg: %v", err)
	}
	if len(rows) != 2 {
		t.Fatalf("ListAIQuotaOverridesForOrg returned %d rows, want 2", len(rows))
	}

	// Ordered by feature: nl_search, summarize.
	if rows[0].Feature != "nl_search" || rows[0].DailyLimit != 100 {
		t.Errorf("rows[0] = {%q, %d}, want {nl_search, 100}", rows[0].Feature, rows[0].DailyLimit)
	}
	if rows[1].Feature != "summarize" || rows[1].DailyLimit != 200 {
		t.Errorf("rows[1] = {%q, %d}, want {summarize, 200}", rows[1].Feature, rows[1].DailyLimit)
	}
}

func TestGetAICache_Miss(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "AICacheOrg1")

	resp, found, err := s.GetAICache(ctx, org.ID, "nl_search", "v1", "abc123")
	if err != nil {
		t.Fatalf("GetAICache: %v", err)
	}
	if found {
		t.Error("expected found=false for cache miss")
	}
	if resp != nil {
		t.Errorf("expected nil response for cache miss, got %s", resp)
	}
}

func TestPutAndGetAICache(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "AICacheOrg2")

	payload := json.RawMessage(`{"result":"test response"}`)

	// Put a cache entry with 1 hour TTL.
	if err := s.PutAICache(ctx, org.ID, "nl_search", "v1", "hash123", payload, time.Hour); err != nil {
		t.Fatalf("PutAICache: %v", err)
	}

	// Get it back.
	resp, found, err := s.GetAICache(ctx, org.ID, "nl_search", "v1", "hash123")
	if err != nil {
		t.Fatalf("GetAICache: %v", err)
	}
	if !found {
		t.Fatal("expected found=true for cached entry")
	}

	var got map[string]string
	if err := json.Unmarshal(resp, &got); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	if got["result"] != "test response" {
		t.Errorf("cached response = %q, want 'test response'", got["result"])
	}
}

func TestPutAICache_Upsert(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "AICacheOrg3")

	// Put initial entry.
	if err := s.PutAICache(ctx, org.ID, "nl_search", "v1", "hash456", json.RawMessage(`{"v":1}`), time.Hour); err != nil {
		t.Fatalf("PutAICache (initial): %v", err)
	}

	// Upsert with different response.
	if err := s.PutAICache(ctx, org.ID, "nl_search", "v1", "hash456", json.RawMessage(`{"v":2}`), time.Hour); err != nil {
		t.Fatalf("PutAICache (upsert): %v", err)
	}

	// Verify the upserted value.
	resp, found, err := s.GetAICache(ctx, org.ID, "nl_search", "v1", "hash456")
	if err != nil {
		t.Fatalf("GetAICache: %v", err)
	}
	if !found {
		t.Fatal("expected found=true after upsert")
	}
	var got map[string]int
	if err := json.Unmarshal(resp, &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if got["v"] != 2 {
		t.Errorf("cached v = %d, want 2", got["v"])
	}
}

// DeleteAICache removes the answer it is given, whatever its formatting, and no other: not
// one that has replaced it, nor another org's.
func TestDeleteAICache_RemovesOnlyTheGivenAnswer(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	org, other := s.MustCreateOrg(t, ctx, "AICacheDelete"), s.MustCreateOrg(t, ctx, "AICacheDeleteOther")
	for _, id := range []uuid.UUID{org.ID, other.ID} {
		if err := s.PutAICache(ctx, id, "nl_search", "v1", "hash", json.RawMessage(`{"a":1,"b":2}`), time.Hour); err != nil {
			t.Fatalf("PutAICache: %v", err)
		}
	}
	for _, step := range []struct {
		response string
		cached   bool // whether the org's answer is there afterwards
	}{
		{`{"a":1,"b":3}`, true},
		{`{ "b": 2, "a": 1 }`, false},
	} {
		if err := s.AppStore.DeleteAICache(ctx, org.ID, "nl_search", "v1", "hash", json.RawMessage(step.response)); err != nil {
			t.Fatalf("DeleteAICache: %v", err)
		}
		if _, found, err := s.GetAICache(ctx, org.ID, "nl_search", "v1", "hash"); err != nil || found != step.cached {
			t.Errorf("after deleting %s: found = %t, err = %v, want found %t", step.response, found, err, step.cached)
		}
	}
	if _, found, err := s.GetAICache(ctx, other.ID, "nl_search", "v1", "hash"); err != nil || !found {
		t.Errorf("the other org's answer: found = %t, err = %v, want it kept", found, err)
	}
}

func TestGetAICache_DifferentPromptVersion(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "AICacheOrg4")

	// Cache for v1.
	if err := s.PutAICache(ctx, org.ID, "nl_search", "v1", "hash789", json.RawMessage(`{"v":"v1"}`), time.Hour); err != nil {
		t.Fatalf("PutAICache v1: %v", err)
	}

	// Miss for v2 (different prompt version).
	_, found, err := s.GetAICache(ctx, org.ID, "nl_search", "v2", "hash789")
	if err != nil {
		t.Fatalf("GetAICache v2: %v", err)
	}
	if found {
		t.Error("expected cache miss for different prompt version")
	}
}

func TestInsertAIRequestLog(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "AILogOrg1")
	userID := uuid.New()

	// Insert a success entry.
	err := s.InsertAIRequestLog(ctx, store.AIRequestLogEntry{
		OrgID:         org.ID,
		UserID:        userID,
		Feature:       "nl_search",
		InputHash:     "abc123",
		PromptVersion: "v1",
		Model:         "gemini-2.0-flash",
		CacheHit:      false,
		InputTokens:   100,
		OutputTokens:  50,
		LatencyMS:     250,
		Status:        "success",
	})
	if err != nil {
		t.Fatalf("InsertAIRequestLog (success): %v", err)
	}

	// Insert an error entry with error_type.
	err = s.InsertAIRequestLog(ctx, store.AIRequestLogEntry{
		OrgID:         org.ID,
		UserID:        userID,
		Feature:       "summarize",
		InputHash:     "def456",
		PromptVersion: "v1",
		Model:         "gemini-2.0-flash",
		CacheHit:      false,
		InputTokens:   0,
		OutputTokens:  0,
		LatencyMS:     500,
		Status:        "error",
		ErrorType:     "rate_limited",
	})
	if err != nil {
		t.Fatalf("InsertAIRequestLog (error): %v", err)
	}

	// Insert a cache hit entry (no tokens).
	err = s.InsertAIRequestLog(ctx, store.AIRequestLogEntry{
		OrgID:         org.ID,
		UserID:        userID,
		Feature:       "nl_search",
		InputHash:     "ghi789",
		PromptVersion: "v1",
		Model:         "gemini-2.0-flash",
		CacheHit:      true,
		LatencyMS:     5,
		Status:        "success",
	})
	if err != nil {
		t.Fatalf("InsertAIRequestLog (cache hit): %v", err)
	}

	want := []aiRequestLogRow{
		{Feature: "nl_search", InputHash: "abc123", Status: "success", InputTokens: 100, OutputTokens: 50},
		{Feature: "summarize", InputHash: "def456", Status: "error", ErrorType: "rate_limited"},
		{Feature: "nl_search", InputHash: "ghi789", Status: "success", CacheHit: true},
	}
	if got := aiRequestLogRows(t, s, org.ID); !reflect.DeepEqual(got, want) {
		t.Errorf("request log = %+v, want %+v", got, want)
	}
}

func TestAIUsage_OrgIsolation(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org1 := s.MustCreateOrg(t, ctx, "AIIsoOrg1")
	org2 := s.MustCreateOrg(t, ctx, "AIIsoOrg2")

	// Reach the limit with org1's counter.
	day := mustCountAIUsage(t, s.Store, org1.ID, "nl_search", 1)

	// Org2's counter is independent.
	mustCountAIUsage(t, s.Store, org2.ID, "nl_search", 1)
	for name, org := range map[string]uuid.UUID{"org1": org1.ID, "org2": org2.ID} {
		if got := aiUsageCount(t, s, org, "nl_search", day); got != 1 {
			t.Errorf("%s count = %d, want 1", name, got)
		}
	}

	// A refund and token counts of org1 change neither org2's counter nor org1's other feature.
	mustCountAIUsage(t, s.Store, org1.ID, "summarize", 1)
	if err := s.DecrementAIUsage(ctx, org1.ID, "nl_search", day); err != nil {
		t.Fatalf("DecrementAIUsage: %v", err)
	}
	if err := s.UpdateAIUsageTokens(ctx, org1.ID, "nl_search", day, 9, 8); err != nil {
		t.Fatalf("UpdateAIUsageTokens: %v", err)
	}
	for _, want := range []struct {
		name    string
		org     uuid.UUID
		feature string
		count   int
		in, out int
	}{{"org1", org1.ID, "nl_search", 0, 9, 8}, {"org1", org1.ID, "summarize", 1, 0, 0}, {"org2", org2.ID, "nl_search", 1, 0, 0}} {
		if got := aiUsageCount(t, s, want.org, want.feature, day); got != want.count {
			t.Errorf("%s %s count after org1's refund = %d, want %d", want.name, want.feature, got, want.count)
		}
		if in, out := aiTokenTotals(t, s, want.org, want.feature); in != want.in || out != want.out {
			t.Errorf("%s %s tokens = %d in, %d out; want %d and %d", want.name, want.feature, in, out, want.in, want.out)
		}
	}
}

func TestAICache_OrgIsolation(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org1 := s.MustCreateOrg(t, ctx, "AICacheIso1")
	org2 := s.MustCreateOrg(t, ctx, "AICacheIso2")

	// Cache entry for org1.
	if err := s.PutAICache(ctx, org1.ID, "nl_search", "v1", "shared_hash", json.RawMessage(`{"org":1}`), time.Hour); err != nil {
		t.Fatalf("PutAICache org1: %v", err)
	}

	// Org2 should not see org1's cache.
	_, found, err := s.GetAICache(ctx, org2.ID, "nl_search", "v1", "shared_hash")
	if err != nil {
		t.Fatalf("GetAICache org2: %v", err)
	}
	if found {
		t.Error("org2 should not see org1's cache entry")
	}
}

// ── AppStore RLS tests ──────────────────────────────────────────────────────
// These tests use AppStore (cvert_ops_app, NOBYPASSRLS) to verify that
// RLS policies on ai_usage_counters, ai_cache, and ai_request_log are enforced.

func TestIncrementAIUsage_AppStoreRLS(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org1 := s.MustCreateOrg(t, ctx, "AIUsageRLS1")
	org2 := s.MustCreateOrg(t, ctx, "AIUsageRLS2")

	// Increment via AppStore for both orgs.
	day := mustCountAIUsage(t, s.AppStore, org1.ID, "nl_search", 2)
	mustCountAIUsage(t, s.AppStore, org2.ID, "nl_search", 2)

	// Increment org1 again — should be 2, not 3 (no cross-org contamination).
	mustCountAIUsage(t, s.AppStore, org1.ID, "nl_search", 2)
	if got := aiUsageCount(t, s, org1.ID, "nl_search", day); got != 2 {
		t.Errorf("org1 count after 2nd increment = %d, want 2", got)
	}
	if got := aiUsageCount(t, s, org2.ID, "nl_search", day); got != 1 {
		t.Errorf("org2 count = %d, want 1 (independent from org1)", got)
	}
}

func TestDecrementAIUsage_AppStoreRLS(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "AIDecrRLS")

	// Create a row via superuser store, decrement via AppStore.
	day := mustCountAIUsage(t, s.Store, org.ID, "nl_search", 1)

	if err := s.AppStore.DecrementAIUsage(ctx, org.ID, "nl_search", day); err != nil {
		t.Fatalf("AppStore.DecrementAIUsage: %v", err)
	}
	if got := aiUsageCount(t, s, org.ID, "nl_search", day); got != 0 {
		t.Errorf("count after decrement = %d, want 0", got)
	}
}

func TestUpdateAIUsageTokens_AppStoreRLS(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "AITokenRLS")

	// Create usage row first.
	day := mustCountAIUsage(t, s.Store, org.ID, "summarize", 1)

	// Update tokens via AppStore.
	if err := s.AppStore.UpdateAIUsageTokens(ctx, org.ID, "summarize", day, 100, 50); err != nil {
		t.Fatalf("AppStore.UpdateAIUsageTokens: %v", err)
	}

	// Under RLS an update that matches no row is not an error, so read the row back.
	if in, out := aiTokenTotals(t, s, org.ID, "summarize"); in != 100 || out != 50 {
		t.Errorf("tokens = %d in, %d out; want 100 and 50", in, out)
	}
}

func TestGetAIQuotaOverride_AppStoreRLS(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org1 := s.MustCreateOrg(t, ctx, "AIQuotaRLS1")
	org2 := s.MustCreateOrg(t, ctx, "AIQuotaRLS2")

	// Set override via superuser bypass TX.
	if err := s.SetAIQuotaOverride(ctx, org1.ID, "nl_search", 500); err != nil {
		t.Fatalf("SetAIQuotaOverride org1: %v", err)
	}
	if err := s.SetAIQuotaOverride(ctx, org2.ID, "nl_search", 999); err != nil {
		t.Fatalf("SetAIQuotaOverride org2: %v", err)
	}

	// Read via AppStore — org1 should see 500, not 999.
	limit, found, err := s.AppStore.GetAIQuotaOverride(ctx, org1.ID, "nl_search")
	if err != nil {
		t.Fatalf("AppStore.GetAIQuotaOverride org1: %v", err)
	}
	if !found {
		t.Fatal("expected found=true for org1 override")
	}
	if limit != 500 {
		t.Errorf("org1 limit = %d, want 500", limit)
	}
}

func TestGetAICache_AppStoreRLS(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org1 := s.MustCreateOrg(t, ctx, "AICacheRLS1")
	org2 := s.MustCreateOrg(t, ctx, "AICacheRLS2")

	// Seed cache via superuser store.
	if err := s.PutAICache(ctx, org1.ID, "nl_search", "v1", "rlshash", json.RawMessage(`{"org":"one"}`), time.Hour); err != nil {
		t.Fatalf("PutAICache org1: %v", err)
	}

	// AppStore with org1 context should find it.
	resp, found, err := s.AppStore.GetAICache(ctx, org1.ID, "nl_search", "v1", "rlshash")
	if err != nil {
		t.Fatalf("AppStore.GetAICache org1: %v", err)
	}
	if !found {
		t.Fatal("expected cache hit for org1")
	}
	if resp == nil {
		t.Fatal("expected non-nil response")
	}

	// AppStore with org2 context should miss — RLS isolates the cache.
	_, found, err = s.AppStore.GetAICache(ctx, org2.ID, "nl_search", "v1", "rlshash")
	if err != nil {
		t.Fatalf("AppStore.GetAICache org2: %v", err)
	}
	if found {
		t.Error("org2 should not see org1's cache entry via AppStore (RLS violation)")
	}
}

func TestPutAICache_AppStoreRLS(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "AIPutCacheRLS")

	// Put via AppStore.
	if err := s.AppStore.PutAICache(ctx, org.ID, "nl_search", "v1", "putrlshash", json.RawMessage(`{"ok":true}`), time.Hour); err != nil {
		t.Fatalf("AppStore.PutAICache: %v", err)
	}

	// Verify readable via AppStore.
	_, found, err := s.AppStore.GetAICache(ctx, org.ID, "nl_search", "v1", "putrlshash")
	if err != nil {
		t.Fatalf("AppStore.GetAICache: %v", err)
	}
	if !found {
		t.Error("expected cache hit after AppStore.PutAICache")
	}
}

func TestInsertAIRequestLog_AppStoreRLS(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "AILogRLS")
	userID := uuid.New()

	// Insert via AppStore — must succeed (WITH CHECK clause for org_id).
	err := s.AppStore.InsertAIRequestLog(ctx, store.AIRequestLogEntry{
		OrgID:         org.ID,
		UserID:        userID,
		Feature:       "nl_search",
		InputHash:     "rlshash1",
		PromptVersion: "v1",
		Model:         "gemini-2.0-flash",
		CacheHit:      false,
		InputTokens:   50,
		OutputTokens:  25,
		LatencyMS:     100,
		Status:        "success",
	})
	if err != nil {
		t.Fatalf("AppStore.InsertAIRequestLog: %v", err)
	}

	want := []aiRequestLogRow{{Feature: "nl_search", InputHash: "rlshash1", Status: "success", InputTokens: 50, OutputTokens: 25}}
	if got := aiRequestLogRows(t, s, org.ID); !reflect.DeepEqual(got, want) {
		t.Errorf("request log = %+v, want %+v", got, want)
	}
}
