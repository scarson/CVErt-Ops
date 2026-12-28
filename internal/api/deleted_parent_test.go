// ABOUTME: Tests that the sub-resources of a deleted resource, or of another org's, answer 404.
// ABOUTME: Covers group members, rule channels, report channels and watchlist items.
package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// mustStoreReport creates an active daily report of the org.
func mustStoreReport(t *testing.T, ctx context.Context, db *testutil.TestDB, orgID uuid.UUID) *store.ScheduledReportRow {
	t.Helper()
	report, err := db.CreateScheduledReport(ctx, orgID, store.CreateScheduledReportParams{ //nolint:exhaustruct // the optional fields have no value
		Name:          "report",
		ScheduledTime: "09:00:00",
		Timezone:      "UTC",
		NextRunAt:     time.Now().Add(24 * time.Hour),
		SendOnEmpty:   true,
		Status:        "active",
	})
	if err != nil {
		t.Fatalf("CreateScheduledReport: %v", err)
	}
	return report
}

func TestSubResources_DeletedOrForeignParent(t *testing.T) {
	t.Parallel()
	f := newAuditFixture(t)
	ctx := context.Background()
	member := f.db.MustCreateUser(t, ctx, "member@example.com", "Member", "", 0)
	channel, _ := mustStoreChannel(t, f.db, ctx, f.orgID, "channel", "webhook", json.RawMessage(`{"url":"https://example.com/hook"}`))
	f.db.MustCreateOrgMember(t, ctx, f.orgID, member.ID, "member")
	other := f.db.MustCreateOrg(t, ctx, "Other")
	f.db.MustCreateOrgMember(t, ctx, other.ID, member.ID, "member")

	// Each function creates the resource with one child of each kind it can hold.
	group := func(orgID uuid.UUID) uuid.UUID {
		g := f.db.MustCreateGroup(t, ctx, orgID, "group", "")
		if _, _, err := f.db.AddGroupMember(ctx, orgID, g.ID, member.ID); err != nil {
			t.Fatalf("AddGroupMember: %v", err)
		}
		return g.ID
	}
	rule := func(orgID uuid.UUID) uuid.UUID {
		r := f.db.MustCreateAlertRule(t, ctx, orgID, "rule")
		if orgID == f.orgID {
			if _, err := f.db.BindChannelToRule(ctx, r.ID, channel.ID, orgID); err != nil {
				t.Fatalf("BindChannelToRule: %v", err)
			}
		}
		return r.ID
	}
	report := func(orgID uuid.UUID) uuid.UUID {
		r := mustStoreReport(t, ctx, f.db, orgID)
		if orgID == f.orgID {
			if _, err := f.db.BindChannelToReport(ctx, orgID, r.ID, channel.ID); err != nil {
				t.Fatalf("BindChannelToReport: %v", err)
			}
		}
		return r.ID
	}
	watchlist := func(orgID uuid.UUID) uuid.UUID {
		w, err := f.db.CreateWatchlist(ctx, orgID, uuid.NullUUID{}, "watchlist", sql.NullString{})
		if err != nil {
			t.Fatalf("CreateWatchlist: %v", err)
		}
		return w.ID
	}

	for _, resource := range []struct {
		collection string
		create     func(orgID uuid.UUID) uuid.UUID
		requests   []struct{ method, path, body string }
	}{
		{"groups", group, []struct{ method, path, body string }{
			{http.MethodGet, "/members", ""},
			{http.MethodPost, "/members", `{"user_id":"` + member.ID.String() + `"}`},
			{http.MethodDelete, "/members/" + member.ID.String(), ""},
		}},
		{"alert-rules", rule, []struct{ method, path, body string }{
			{http.MethodGet, "/channels", ""},
			{http.MethodPut, "/channels/" + channel.ID.String(), ""},
			{http.MethodDelete, "/channels/" + channel.ID.String(), ""},
		}},
		{"reports", report, []struct{ method, path, body string }{
			{http.MethodGet, "/channels", ""},
			{http.MethodPut, "/channels/" + channel.ID.String(), ""},
			{http.MethodDelete, "/channels/" + channel.ID.String(), ""},
		}},
		{"watchlists", watchlist, []struct{ method, path, body string }{
			{http.MethodGet, "/items", ""},
			{http.MethodPost, "/items", `{"item_type":"package","ecosystem":"npm","package_name":"lodash"}`},
			{http.MethodPut, "/items", `{"items":[]}`},
		}},
	} {
		own := resource.create(f.orgID)
		if status, body := sendWithToken(t, ctx, f.ts, f.token, http.MethodGet, f.base+"/"+resource.collection+"/"+own.String()+resource.requests[0].path, ""); status != http.StatusOK {
			t.Errorf("%s: list under a live parent = %d %s, want 200", resource.collection, status, body)
		}
		foreign := resource.create(other.ID)
		if status, body := sendWithToken(t, ctx, f.ts, f.token, http.MethodDelete, f.base+"/"+resource.collection+"/"+own.String(), ""); status != http.StatusNoContent {
			t.Fatalf("%s: delete = %d %s, want 204", resource.collection, status, body)
		}
		for parent, id := range map[string]uuid.UUID{"deleted": own, "foreign": foreign} {
			for _, req := range resource.requests {
				path := f.base + "/" + resource.collection + "/" + id.String() + req.path
				if status, body := sendWithToken(t, ctx, f.ts, f.token, req.method, path, req.body); status != http.StatusNotFound {
					t.Errorf("%s %s parent: %s %s = %d %s, want 404", resource.collection, parent, req.method, req.path, status, body)
				}
			}
		}
	}
}
