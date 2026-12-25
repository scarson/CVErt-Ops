// ABOUTME: Tests that API timestamps are in UTC when the server's time zone is not (PLAN.md §16).
// ABOUTME: TestMain sets this package's zone; the expected times are formatted by Postgres.
package api

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/scarson/cvert-ops/internal/testutil"
)

// utcSecond returns the timestamptz that query selects as RFC 3339 in UTC, to the second,
// formatted by Postgres.
func utcSecond(t *testing.T, db *testutil.TestDB, column, from string, id any) string {
	t.Helper()
	var s string
	query := `SELECT to_char(` + column + ` AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') FROM ` + from + ` WHERE id = $1`
	if err := db.DB().QueryRowContext(context.Background(), query, id).Scan(&s); err != nil {
		t.Fatalf("read %s of %s: %v", column, from, err)
	}
	return s
}

// requireUTCSecond checks that got is an RFC 3339 time written with Z and that it is want,
// apart from a fraction of a second.
func requireUTCSecond(t *testing.T, field, got, want string) {
	t.Helper()
	parsed, err := time.Parse(time.RFC3339, got)
	if err != nil {
		t.Fatalf("%s: %v", field, err)
	}
	if got[len(got)-1] != 'Z' {
		t.Errorf("%s = %s, want it in UTC with a Z", field, got)
	}
	if second := parsed.UTC().Truncate(time.Second).Format(time.RFC3339); second != want {
		t.Errorf("%s = %s, want %s", field, got, want)
	}
}

// TestTimestampsAreInUTC reads one organization's creation time from a handler that formats
// it and from one that leaves it to the JSON encoder.
func TestTimestampsAreInUTC(t *testing.T) {
	t.Parallel()
	a := newFeedAdmin(t)
	var orgID string
	if err := a.db.DB().QueryRowContext(context.Background(), "SELECT id FROM organizations").Scan(&orgID); err != nil {
		t.Fatalf("read the admin's org: %v", err)
	}
	want := utcSecond(t, a.db, "created_at", "organizations", orgID)

	for name, path := range map[string]string{
		"formatted by the handler": "/api/v1/orgs/" + orgID,
		"encoded as a time":        "/api/v1/admin/orgs",
	} {
		t.Run(name, func(t *testing.T) {
			req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, a.ts.URL+path, nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Cookie", "access_token="+a.token)
			resp, err := a.ts.Client().Do(req) //nolint:gosec // G704 false positive
			if err != nil {
				t.Fatalf("GET %s: %v", path, err)
			}
			defer resp.Body.Close() //nolint:errcheck,gosec // G104
			type org struct {
				CreatedAt string `json:"created_at"`
			}
			var body struct {
				org
				Items []org `json:"items"`
			}
			if err := json.Unmarshal(readReportBody(t, resp, http.StatusOK), &body); err != nil {
				t.Fatalf("decode: %v", err)
			}
			got := body.CreatedAt
			if len(body.Items) == 1 {
				got = body.Items[0].CreatedAt
			}
			requireUTCSecond(t, "created_at", got, want)
		})
	}
}

// TestSCIMGroupTimestampsAreInUTC covers the handlers that write the Z themselves: a time
// in another zone would name the wrong instant.
func TestSCIMGroupTimestampsAreInUTC(t *testing.T) {
	t.Parallel()
	env := newSCIMGroupTestEnv(t)
	resp := env.scimRequest(t, http.MethodPost, "/Groups", map[string]any{
		"schemas":     []string{"urn:ietf:params:scim:schemas:core:2.0:Group"},
		"displayName": "Engineering",
	})
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	var group SCIMGroup
	if err := json.Unmarshal(readReportBody(t, resp, http.StatusCreated), &group); err != nil {
		t.Fatalf("decode: %v", err)
	}
	requireUTCSecond(t, "meta.created", group.Meta.Created, utcSecond(t, env.db, "created_at", "scim_groups", group.ID))
	requireUTCSecond(t, "meta.lastModified", group.Meta.LastModified, utcSecond(t, env.db, "updated_at", "scim_groups", group.ID))
}
