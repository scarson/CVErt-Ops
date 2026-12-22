// ABOUTME: Tests for the site admin delivery endpoints: the list's status filter and bulk retry.
// ABOUTME: Verifies the filter takes the stored statuses, and that the retry limit comes only from the query.
package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/auth"
	"github.com/scarson/cvert-ops/internal/testutil"
)

func TestBulkRetryDeliveries_IgnoresBodyLimit(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	// Create admin user.
	admin, err := db.CreateUser(ctx, "admin@example.com", "Admin", "fakehash", 1)
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	if err := db.SetFirstSiteAdmin(ctx, admin.ID); err != nil {
		t.Fatalf("set site admin: %v", err)
	}

	secret := "test-jwt-secret-admin-deliveries"
	token, err := auth.IssueAccessToken([]byte(secret), admin.ID, 1, uuid.Nil, 15*time.Minute)
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}

	srv := newAuthTestServer(t, secret, db)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	// POST with query param limit=50 and body limit=0 (invalid for body validation).
	// The body should be ignored entirely; handler should succeed (200).
	body := `{"limit": 0}`
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost,
		ts.URL+"/api/v1/admin/deliveries/retry-failed?limit=50",
		bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Requested-By", "CVErt-Ops")
	req.AddCookie(requestCookie("access_token", token))

	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive: test server URL
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("got %d, want 200", resp.StatusCode)
	}

	var result map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		t.Fatalf("decode: %v", err)
	}

	if result["status"] != "retried" {
		t.Errorf("status = %v, want %q", result["status"], "retried")
	}
}

func TestBulkRetryDeliveries_DefaultLimit(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	// Create admin user.
	admin, err := db.CreateUser(ctx, "admin@example.com", "Admin", "fakehash", 1)
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	if err := db.SetFirstSiteAdmin(ctx, admin.ID); err != nil {
		t.Fatalf("set site admin: %v", err)
	}

	secret := "test-jwt-secret-admin-deliveries-default"
	token, err := auth.IssueAccessToken([]byte(secret), admin.ID, 1, uuid.Nil, 15*time.Minute)
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}

	srv := newAuthTestServer(t, secret, db)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	// POST without query param or body — should use default limit (100).
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost,
		ts.URL+"/api/v1/admin/deliveries/retry-failed",
		nil)
	req.Header.Set("X-Requested-By", "CVErt-Ops")
	req.AddCookie(requestCookie("access_token", token))

	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive: test server URL
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("got %d, want 200", resp.StatusCode)
	}

	var result map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		t.Fatalf("decode: %v", err)
	}

	if result["status"] != "retried" {
		t.Errorf("status = %v, want %q", result["status"], "retried")
	}
	// Fresh test DB has no failed deliveries, so rows_affected should be 0.
	if result["rows_affected"] != float64(0) {
		t.Errorf("rows_affected = %v, want 0", result["rows_affected"])
	}
}

// TestAdminDeliveries_StatusFilter verifies that the list filters by every status
// the notification_deliveries CHECK constraint allows, and refuses any other value.
func TestAdminDeliveries_StatusFilter(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	admin, err := db.CreateUser(ctx, "admin@example.com", "Admin", "fakehash", 1)
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	if err := db.SetFirstSiteAdmin(ctx, admin.ID); err != nil {
		t.Fatalf("set site admin: %v", err)
	}
	secret := "test-jwt-secret-admin-deliveries-status"
	token, err := auth.IssueAccessToken([]byte(secret), admin.ID, 1, uuid.Nil, 15*time.Minute)
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}
	ts := httptest.NewServer(newAuthTestServer(t, secret, db).Handler())
	t.Cleanup(ts.Close)

	list := func(t *testing.T, status string) *http.Response {
		t.Helper()
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet,
			ts.URL+"/api/v1/admin/deliveries?"+url.Values{"status": {status}}.Encode(), nil)
		req.AddCookie(requestCookie("access_token", token))
		resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive: test server URL
		if err != nil {
			t.Fatalf("request: %v", err)
		}
		t.Cleanup(func() { _ = resp.Body.Close() })
		return resp
	}

	stored := storedDeliveryStatuses(t, ctx, db)
	org := db.MustCreateOrg(t, ctx, "DeliveryStatusOrg")
	deliveryOf := make(map[string]uuid.UUID, len(stored))
	for _, status := range stored {
		id := getDeliveryIDByChannel(t, ctx, db, org.ID, createTestDelivery(t, ctx, db, org.ID, status))
		setDeliveryStatus(t, ctx, db, id, status)
		deliveryOf[status] = id
	}

	for _, status := range stored {
		t.Run(status, func(t *testing.T) {
			resp := list(t, status)
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("got %d, want 200", resp.StatusCode)
			}
			var body struct {
				Items []struct {
					ID     uuid.UUID `json:"id"`
					Status string    `json:"status"`
				} `json:"items"`
			}
			if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
				t.Fatalf("decode: %v", err)
			}
			if len(body.Items) != 1 || body.Items[0].ID != deliveryOf[status] || body.Items[0].Status != status {
				t.Errorf("items = %+v, want only delivery %s with status %s", body.Items, deliveryOf[status], status)
			}
		})
	}

	for _, status := range []string{"claimed", "delivered", "Failed"} {
		t.Run("refuses "+status, func(t *testing.T) {
			resp := list(t, status)
			if resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("got %d, want 400", resp.StatusCode)
			}
			var problem struct {
				Detail string `json:"detail"`
			}
			if err := json.NewDecoder(resp.Body).Decode(&problem); err != nil {
				t.Fatalf("decode: %v", err)
			}
			if want := "invalid status filter (pending, processing, succeeded, failed, cancelled)"; problem.Detail != want {
				t.Errorf("detail = %q, want %q", problem.Detail, want)
			}
		})
	}

	// The published values are the stored ones, so a generated client offers exactly those.
	t.Run("published enum", func(t *testing.T) {
		published := adminDeliveryStatusEnum(t)
		slices.Sort(published)
		if !slices.Equal(published, slices.Sorted(slices.Values(stored))) {
			t.Errorf("published status enum = %v, want the stored statuses %v", published, stored)
		}
	})
}

// storedDeliveryStatuses reads the statuses the database allows from the CHECK
// constraint on notification_deliveries.status.
func storedDeliveryStatuses(t *testing.T, ctx context.Context, db *testutil.TestDB) []string {
	t.Helper()
	var definition string
	if err := db.DB().QueryRowContext(ctx,
		"SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conname = 'notification_deliveries_status_check'",
	).Scan(&definition); err != nil {
		t.Fatalf("read status constraint: %v", err)
	}
	var statuses []string
	for _, match := range regexp.MustCompile(`'([^']+)'`).FindAllStringSubmatch(definition, -1) {
		statuses = append(statuses, match[1])
	}
	if len(statuses) == 0 {
		t.Fatalf("no statuses in constraint %q", definition)
	}
	return statuses
}

// adminDeliveryStatusEnum returns the enum the OpenAPI document gives the status
// parameter of GET /admin/deliveries.
func adminDeliveryStatusEnum(t *testing.T) []string {
	t.Helper()
	spec := fetchSpec(t, newOpenAPITestHandler(t), "/api/v1/openapi.json")
	operation := spec["paths"].(map[string]any)["/admin/deliveries"].(map[string]any)["get"].(map[string]any)
	var values []string
	for _, raw := range operation["parameters"].([]any) {
		param := raw.(map[string]any)
		if param["name"] != "status" {
			continue
		}
		enum, _ := param["schema"].(map[string]any)["enum"].([]any)
		for _, value := range enum {
			values = append(values, value.(string))
		}
	}
	return values
}
