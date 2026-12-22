// ABOUTME: Tests that a tier's limit on an org's resources holds when two requests create at once.
// ABOUTME: A table lock held by the test keeps both requests in progress before either has inserted.
package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"testing"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/testutil"
)

// setTierOverride sets one of the org's tier limits to limit.
func setTierOverride(t *testing.T, ctx context.Context, db *testutil.TestDB, orgID uuid.UUID, key string, limit int) {
	t.Helper()
	overrides, err := json.Marshal(map[string]int{key: limit})
	if err != nil {
		t.Fatalf("marshal override: %v", err)
	}
	if _, err := db.DB().ExecContext(ctx, "UPDATE organizations SET tier_overrides = $2 WHERE id = $1", orgID, overrides); err != nil {
		t.Fatalf("set tier override: %v", err)
	}
}

// TestTierLimits_SimultaneousCreates gives an org room for one more of a resource and sends
// two requests that create one. SHARE mode on the table lets both count and blocks every
// insert, so the second is in progress before the first is stored. One is refused.
func TestTierLimits_SimultaneousCreates(t *testing.T) {
	t.Parallel()
	rule := func(name string) string {
		return `{"name":"` + name + `","logic":"and","conditions":[{"field":"in_cisa_kev","operator":"eq","value":true}]}`
	}
	for _, tc := range []struct {
		name          string
		key           string
		limit         int
		table, path   string
		first, second string
		created       int
		refused       int
	}{
		{"alert rules", "max_alert_rules", 1, "alert_rules", "/alert-rules", rule("a"), rule("b"), http.StatusCreated, http.StatusForbidden},
		{"watchlists", "max_watchlists", 1, "watchlists", "/watchlists", `{"name":"a"}`, `{"name":"b"}`, http.StatusCreated, http.StatusForbidden},
		// The org's owner takes one of the two slots.
		{"invitations", "max_members", 2, "org_invitations", "/invitations", `{"email":"a@example.com"}`, `{"email":"b@example.com"}`, http.StatusAccepted, http.StatusForbidden},
		{"invitations to one email", "max_members", -1, "org_invitations", "/invitations", `{"email":"a@example.com"}`, `{"email":"A@example.com"}`, http.StatusAccepted, http.StatusConflict},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newAuditFixture(t)
			ctx := context.Background()
			setTierOverride(t, ctx, f.db, f.orgID, tc.key, tc.limit)
			cookies := []*http.Cookie{requestCookie("access_token", f.token)}

			lock := holdLock(t, ctx, f.db, "LOCK TABLE "+tc.table+" IN SHARE MODE")
			first := sendUntilLockWait(t, ctx, f.db, f.ts, http.MethodPost, f.base+tc.path, tc.first, cookies, sqlcStatement, 1)
			second := sendUntilLockWait(t, ctx, f.db, f.ts, http.MethodPost, f.base+tc.path, tc.second, cookies, sqlcStatement, 2)
			if err := lock.Commit(); err != nil {
				t.Fatalf("release table: %v", err)
			}
			got := []int{receiveResponse(t, first).StatusCode, receiveResponse(t, second).StatusCode}
			slices.Sort(got)
			want := []int{tc.created, tc.refused}
			if !slices.Equal(got, want) {
				t.Errorf("answers = %v, want %v", got, want)
			}
			var stored int
			if err := f.db.DB().QueryRowContext(ctx, fmt.Sprintf("SELECT count(*) FROM %s WHERE org_id = $1", tc.table), f.orgID).Scan(&stored); err != nil {
				t.Fatalf("count: %v", err)
			}
			if stored != 1 {
				t.Errorf("stored = %d, want 1", stored)
			}
		})
	}
}
