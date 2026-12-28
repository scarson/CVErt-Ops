// ABOUTME: Tests that organization changes leave an audit entry and site admin actions a security event.
// ABOUTME: A request that changes nothing leaves no record, and no record holds a secret.
package api

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/secure"
	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// sendWithToken sends one request with the access token and returns the status and body.
func sendWithToken(t *testing.T, ctx context.Context, ts *httptest.Server, token, method, path, body string) (int, string) {
	t.Helper()
	req := authedRequest(t, ctx, method, ts.URL+path, body, []*http.Cookie{requestCookie("access_token", token)})
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive: test server URL
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	answer, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read answer of %s %s: %v", method, path, err)
	}
	return resp.StatusCode, string(answer)
}

// auditEntries returns the org's successful audit entries of an entity type, oldest first.
func auditEntries(t *testing.T, db *testutil.TestDB, orgID uuid.UUID, entityType string) []store.AuditRow {
	t.Helper()
	rows, err := db.ListAuditEntries(context.Background(), store.AuditListParams{
		OrgID:      orgID,
		EntityType: entityType,
		After:      time.Now().Add(-time.Hour),
		Before:     time.Now().Add(time.Hour),
		PageSize:   100,
	})
	if err != nil {
		t.Fatalf("list audit entries: %v", err)
	}
	var entries []store.AuditRow
	for i := len(rows) - 1; i >= 0; i-- {
		if rows[i].Success {
			entries = append(entries, rows[i])
		}
	}
	return entries
}

// auditStep is one request and the audit entry it must leave; no action means none.
type auditStep struct {
	name         string
	method, path string
	body         string
	status       int
	action       string
	old, new     string // JSON of the entry's states; empty for none
}

// requireAuditSteps sends each step and compares the entries of entityType it added.
func requireAuditSteps(t *testing.T, f auditFixture, entityType, entityID string, steps []auditStep) {
	t.Helper()
	before := len(auditEntries(t, f.db, f.orgID, entityType))
	for _, step := range steps {
		status, body := sendWithToken(t, context.Background(), f.ts, f.token, step.method, step.path, step.body)
		if status != step.status {
			t.Fatalf("%s: %d %s, want %d", step.name, status, body, step.status)
		}
		f.flush()
		entries := auditEntries(t, f.db, f.orgID, entityType)
		added := entries[before:]
		before = len(entries)
		if step.action == "" {
			if len(added) != 0 {
				t.Errorf("%s: %d audit entries, want none", step.name, len(added))
			}
			continue
		}
		if len(added) != 1 {
			t.Fatalf("%s: %d audit entries, want 1", step.name, len(added))
		}
		e := added[0]
		if e.Action != step.action || e.EntityID != entityID || e.ActorID == nil {
			t.Errorf("%s: entry action=%q entity=%q actor=%v, want %q on %q with an actor", step.name, e.Action, e.EntityID, e.ActorID, step.action, entityID)
		}
		requireRecordedState(t, step.name+": old state", string(e.OldState), step.old)
		requireRecordedState(t, step.name+": new state", string(e.NewState), step.new)
	}
}

// requireRecordedState compares two JSON documents; an empty want also accepts null.
func requireRecordedState(t *testing.T, what, got, want string) {
	t.Helper()
	if want == "" {
		if got != "" && got != "null" {
			t.Errorf("%s = %s, want none", what, got)
		}
		return
	}
	normalize := func(doc string) string {
		var v any
		if err := json.Unmarshal([]byte(doc), &v); err != nil {
			t.Errorf("%s: %q is not JSON: %v", what, doc, err)
			return doc
		}
		out, err := json.Marshal(v)
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		return string(out)
	}
	if normalize(got) != normalize(want) {
		t.Errorf("%s = %s, want %s", what, got, want)
	}
}

// auditFixture is an org of the enterprise tier, whose burst allows the tests' requests,
// on a server that writes audit entries.
type auditFixture struct {
	db    *testutil.TestDB
	ts    *httptest.Server
	orgID uuid.UUID
	base  string
	token string
	flush func()
}

func newAuditFixture(t *testing.T) auditFixture {
	t.Helper()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts, aw := newAuditServer(t, db)
	t.Cleanup(aw.Flush) // an answer can come before its entry is written
	orgID, token := signInAdmin(t, ctx, ts)
	orgUUID := mustParseUUID(t, orgID)
	if err := db.UpdateOrgTier(ctx, orgUUID, "enterprise"); err != nil {
		t.Fatalf("UpdateOrgTier: %v", err)
	}
	return auditFixture{db: db, ts: ts, orgID: orgUUID, base: "/api/v1/orgs/" + orgID, token: token, flush: aw.Flush}
}

func TestAudit_ChannelSecrets(t *testing.T) {
	t.Parallel()
	f := newAuditFixture(t)
	ctx := context.Background()
	status, body := sendWithToken(t, ctx, f.ts, f.token, http.MethodPost, f.base+"/channels", validChannelBody)
	var created struct {
		ID     string `json:"id"`
		Secret string `json:"signing_secret"`
	}
	if err := json.Unmarshal([]byte(body), &created); err != nil || status != http.StatusCreated {
		t.Fatalf("create channel = %d %s (%v)", status, body, err)
	}
	path := f.base + "/channels/" + created.ID
	requireAuditSteps(t, f, "channel_signing_secret", created.ID, []auditStep{
		{name: "clear without a secondary", method: http.MethodPost, path: path + "/clear-secondary", status: http.StatusNoContent},
		{name: "rotate", method: http.MethodPost, path: path + "/rotate-secret", status: http.StatusOK, action: "update", new: `{"rotated":true,"secondary_stored":true}`},
		{name: "clear", method: http.MethodPost, path: path + "/clear-secondary", status: http.StatusNoContent, action: "delete", old: `{"secondary_stored":true}`, new: `{"secondary_stored":false}`},
		{name: "clear again", method: http.MethodPost, path: path + "/clear-secondary", status: http.StatusNoContent},
	})
	for _, e := range auditEntries(t, f.db, f.orgID, "channel_signing_secret") {
		if all := string(e.OldState) + string(e.NewState); strings.Contains(all, created.Secret) {
			t.Errorf("entry %s holds the signing secret", e.Action)
		}
	}
}

func TestAudit_OrgUpdate(t *testing.T) {
	t.Parallel()
	f := newAuditFixture(t)
	org, err := f.db.GetOrgByID(context.Background(), f.orgID)
	if err != nil || org == nil {
		t.Fatalf("GetOrgByID: %v", err)
	}
	state := func(name string) string {
		doc, err := json.Marshal(map[string]string{"name": name})
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		return string(doc)
	}
	requireAuditSteps(t, f, "organization", f.orgID.String(), []auditStep{
		{name: "rename", method: http.MethodPatch, path: f.base, body: state("Renamed"), status: http.StatusOK, action: "update", old: state(org.Name), new: state("Renamed")},
		{name: "same name", method: http.MethodPatch, path: f.base, body: state("Renamed"), status: http.StatusOK},
		{name: "no field", method: http.MethodPatch, path: f.base, body: `{}`, status: http.StatusOK},
	})
}

func TestAudit_Member(t *testing.T) {
	t.Parallel()
	f := newAuditFixture(t)
	ctx := context.Background()
	user := f.db.MustCreateUser(t, ctx, "patched@example.com", "Patched", "", 0)
	f.db.MustCreateOrgMember(t, ctx, f.orgID, user.ID, "viewer")
	path := f.base + "/members/" + user.ID.String()
	deactivatedAt := func() string {
		member, err := f.db.GetOrgMemberFull(ctx, f.orgID, user.ID)
		if err != nil || member == nil || !member.DeactivatedAt.Valid {
			t.Fatalf("GetOrgMemberFull = (%+v, %v), want a deactivated member", member, err)
		}
		return member.DeactivatedAt.Time.String()
	}

	requireAuditSteps(t, f, "member", user.ID.String(), []auditStep{
		{name: "change every field", method: http.MethodPatch, path: path, body: `{"role":"member","active":false,"scim_exempt":true}`, status: http.StatusOK, action: "update", old: `{"role":"viewer","active":true,"scim_exempt":false}`, new: `{"role":"member","active":false,"scim_exempt":true}`},
	})
	first := deactivatedAt()
	requireAuditSteps(t, f, "member", user.ID.String(), []auditStep{
		{name: "same values", method: http.MethodPatch, path: path, body: `{"role":"member","active":false,"scim_exempt":true}`, status: http.StatusOK},
	})
	if again := deactivatedAt(); again != first {
		t.Errorf("deactivated_at = %s after a second deactivation, want %s", again, first)
	}
	requireAuditSteps(t, f, "member", user.ID.String(), []auditStep{
		{name: "one changed field", method: http.MethodPatch, path: path, body: `{"role":"member","active":true}`, status: http.StatusOK, action: "update", old: `{"active":false}`, new: `{"active":true}`},
		{name: "refused role", method: http.MethodPatch, path: path, body: `{"role":"owner","active":false}`, status: http.StatusUnprocessableEntity},
	})

	// The end of an exemption gives the member the role their SCIM groups map.
	setupSCIMGroupWithMapping(t, f.db, ctx, f.orgID, user.ID, "Admins", new("admin"))
	requireAuditSteps(t, f, "member", user.ID.String(), []auditStep{
		{name: "end the exemption", method: http.MethodPatch, path: path, body: `{"scim_exempt":false}`, status: http.StatusOK, action: "update", old: `{"scim_exempt":true,"role":"member"}`, new: `{"scim_exempt":false,"role":"admin"}`},
		{name: "exempt again", method: http.MethodPatch, path: path, body: `{"role":"viewer","scim_exempt":true}`, status: http.StatusOK, action: "update", old: `{"scim_exempt":false,"role":"admin"}`, new: `{"scim_exempt":true,"role":"viewer"}`},
		{name: "end it with a role the groups replace", method: http.MethodPatch, path: path, body: `{"role":"member","scim_exempt":false}`, status: http.StatusOK, action: "update", old: `{"scim_exempt":true,"role":"viewer"}`, new: `{"scim_exempt":false,"role":"admin"}`},
		{name: "exempt as admin", method: http.MethodPatch, path: path, body: `{"scim_exempt":true}`, status: http.StatusOK, action: "update", old: `{"scim_exempt":false}`, new: `{"scim_exempt":true}`},
		{name: "end it with a role the groups restore", method: http.MethodPatch, path: path, body: `{"role":"member","scim_exempt":false}`, status: http.StatusOK, action: "update", old: `{"scim_exempt":true}`, new: `{"scim_exempt":false}`},
	})
}

func TestAudit_MFASettings(t *testing.T) {
	t.Parallel()
	f := newAuditFixture(t)
	path := f.base + "/mfa-settings"
	const initial = `{"mfa_required_all":false,"mfa_remember_device_allowed":true,"mfa_remember_device_days":30}`
	const required = `{"mfa_required_all":true,"mfa_remember_device_allowed":true,"mfa_remember_device_days":7}`
	requireAuditSteps(t, f, "org_mfa_settings", f.orgID.String(), []auditStep{
		{name: "change", method: http.MethodPatch, path: path, body: `{"mfa_required_all":true,"mfa_remember_device_days":7}`, status: http.StatusOK, action: "update", old: initial, new: required},
		{name: "same values", method: http.MethodPatch, path: path, body: required, status: http.StatusOK},
		{name: "refused value", method: http.MethodPatch, path: path, body: `{"mfa_required_all":false,"mfa_remember_device_days":91}`, status: http.StatusBadRequest},
	})
}

func TestAudit_SCIMConfig(t *testing.T) {
	t.Parallel()
	f := newAuditFixture(t)
	ctx := context.Background()
	sso, err := f.db.CreateSSOConnection(ctx, f.orgID, "IdP", "https://idp.example.com", "client", []byte("ciphertext"), []string{"openid"}, true)
	if err != nil {
		t.Fatalf("CreateSSOConnection: %v", err)
	}
	scim, err := f.db.CreateSCIMConfig(ctx, f.orgID, sso.ID, true, "token hash", "prefix", "viewer")
	if err != nil {
		t.Fatalf("CreateSCIMConfig: %v", err)
	}
	path := f.base + "/sso/scim"
	const initial, disabled = `{"enabled":true,"default_role":"viewer"}`, `{"enabled":false,"default_role":"viewer"}`
	requireAuditSteps(t, f, "scim_config", scim.ID.String(), []auditStep{
		{name: "disable", method: http.MethodPatch, path: path, body: `{"enabled":false}`, status: http.StatusOK, action: "update", old: initial, new: disabled},
		{name: "same values", method: http.MethodPatch, path: path, body: disabled, status: http.StatusOK},
		{name: "refused value", method: http.MethodPatch, path: path, body: `{"enabled":true,"default_role":"owner"}`, status: http.StatusBadRequest},
	})
}

func TestAudit_DeliveryReplay(t *testing.T) {
	t.Parallel()
	f := newAuditFixture(t)
	ctx := context.Background()
	channelID := createTestDelivery(t, ctx, f.db, f.orgID, "replayed")
	id := getDeliveryIDByChannel(t, ctx, f.db, f.orgID, channelID)
	setDeliveryStatus(t, ctx, f.db, id, "failed")
	path := f.base + "/deliveries/" + id.String() + "/replay"
	requireAuditSteps(t, f, "delivery", id.String(), []auditStep{
		{name: "replay a failed delivery", method: http.MethodPost, path: path, status: http.StatusNoContent, action: "update", new: `{"replayed":true,"channel_id":"` + channelID.String() + `"}`},
		{name: "replay a pending delivery", method: http.MethodPost, path: path, status: http.StatusNoContent},
	})
}

func TestAudit_RuleChannelBinding(t *testing.T) {
	t.Parallel()
	f := newAuditFixture(t)
	ctx := context.Background()
	rule := f.db.MustCreateAlertRule(t, ctx, f.orgID, "bound rule")
	channel, _ := mustStoreChannel(t, f.db, ctx, f.orgID, "bound channel", "webhook", json.RawMessage(`{"url":"https://example.com/hook"}`))
	path := f.base + "/alert-rules/" + rule.ID.String() + "/channels/" + channel.ID.String()
	binding := `{"rule_id":"` + rule.ID.String() + `","channel_id":"` + channel.ID.String() + `"}`
	requireAuditSteps(t, f, "alert_rule_channel_binding", rule.ID.String(), []auditStep{
		{name: "bind", method: http.MethodPut, path: path, status: http.StatusNoContent, action: "bind", new: binding},
		{name: "bind again", method: http.MethodPut, path: path, status: http.StatusNoContent},
		{name: "unbind", method: http.MethodDelete, path: path, status: http.StatusNoContent, action: "unbind", old: binding},
		{name: "unbind again", method: http.MethodDelete, path: path, status: http.StatusNotFound},
	})
}

func TestAudit_ReportChannelBinding(t *testing.T) {
	t.Parallel()
	f := newAuditFixture(t)
	ctx := context.Background()
	report := mustStoreReport(t, ctx, f.db, f.orgID)
	channel, _ := mustStoreChannel(t, f.db, ctx, f.orgID, "bound channel", "webhook", json.RawMessage(`{"url":"https://example.com/hook"}`))
	path := f.base + "/reports/" + report.ID.String() + "/channels/" + channel.ID.String()
	binding := `{"report_id":"` + report.ID.String() + `","channel_id":"` + channel.ID.String() + `"}`
	requireAuditSteps(t, f, "report_channel_binding", report.ID.String(), []auditStep{
		{name: "bind", method: http.MethodPut, path: path, status: http.StatusNoContent, action: "bind", new: binding},
		{name: "bind again", method: http.MethodPut, path: path, status: http.StatusNoContent},
		{name: "unbind", method: http.MethodDelete, path: path, status: http.StatusNoContent, action: "unbind", old: binding},
		{name: "unbind again", method: http.MethodDelete, path: path, status: http.StatusNotFound},
	})
}

func TestAudit_GroupMemberRemoval(t *testing.T) {
	t.Parallel()
	f := newAuditFixture(t)
	ctx := context.Background()
	group := f.db.MustCreateGroup(t, ctx, f.orgID, "group", "")
	user := f.db.MustCreateUser(t, ctx, "in-group@example.com", "In Group", "", 0)
	f.db.MustCreateOrgMember(t, ctx, f.orgID, user.ID, "member")
	if _, _, err := f.db.AddGroupMember(ctx, f.orgID, group.ID, user.ID); err != nil {
		t.Fatalf("AddGroupMember: %v", err)
	}
	path := f.base + "/groups/" + group.ID.String() + "/members/" + user.ID.String()
	requireAuditSteps(t, f, "group_member", group.ID.String(), []auditStep{
		{name: "remove", method: http.MethodDelete, path: path, status: http.StatusNoContent, action: "remove", old: `{"user_id":"` + user.ID.String() + `","group_id":"` + group.ID.String() + `"}`},
		{name: "remove again", method: http.MethodDelete, path: path, status: http.StatusNoContent},
	})
}

// TestSecurityEvents_SiteAdminActions sends each site admin action twice: the first changes
// something and is recorded, the second finds nothing to change and is not.
func TestSecurityEvents_SiteAdminActions(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts, events := newMFAServerWithEvents(t, db)
	_, token := signInAdmin(t, ctx, ts)
	admin, err := db.GetUserByEmail(ctx, "admin@example.com")
	if err != nil || admin == nil {
		t.Fatalf("GetUserByEmail: %v", err)
	}
	if err := db.SetFirstSiteAdmin(ctx, admin.ID); err != nil {
		t.Fatalf("SetFirstSiteAdmin: %v", err)
	}
	org := db.MustCreateOrg(t, ctx, "Customer")
	user := db.MustCreateUser(t, ctx, "user@example.com", "User", "", 0)
	if _, err := db.DB().ExecContext(ctx, "UPDATE users SET locked_at = now() WHERE id = $1", user.ID); err != nil {
		t.Fatalf("lock account: %v", err)
	}
	delivery := getDeliveryIDByChannel(t, ctx, db, org.ID, createTestDelivery(t, ctx, db, org.ID, "retried"))
	setDeliveryStatus(t, ctx, db, delivery, "failed")

	orgPath, userPath := "/api/v1/admin/orgs/"+org.ID.String(), "/api/v1/admin/users/"+user.ID.String()
	retryPath := "/api/v1/admin/deliveries/" + delivery.String() + "/retry"
	target := `{"target_user_id":"` + user.ID.String() + `"}`
	actions := []struct {
		event, severity    string
		method, path, body string
		again              int // status of the second request
		orgID              *uuid.UUID
		details            string
	}{
		{secure.EventAdminOrgTierChanged, secure.SeverityInfo, http.MethodPatch, orgPath, `{"tier":"pro"}`, http.StatusOK, &org.ID, `{"previous_tier":"free","tier":"pro"}`},
		{secure.EventAdminOrgSuspended, secure.SeverityWarning, http.MethodPatch, orgPath, `{"suspend":true}`, http.StatusOK, &org.ID, `null`},
		{secure.EventAdminOrgUnsuspended, secure.SeverityInfo, http.MethodPatch, orgPath, `{"suspend":false}`, http.StatusOK, &org.ID, `null`},
		{secure.EventAdminUserDisabled, secure.SeverityWarning, http.MethodPost, userPath + "/disable", "", http.StatusOK, nil, target},
		{secure.EventAdminUserEnabled, secure.SeverityInfo, http.MethodPost, userPath + "/enable", "", http.StatusOK, nil, target},
		{secure.EventAuthAccountUnlocked, secure.SeverityInfo, http.MethodPost, userPath + "/unlock", "", http.StatusOK, nil, target},
		{secure.EventAdminDeliveryRetried, secure.SeverityInfo, http.MethodPost, retryPath, "", http.StatusConflict, &org.ID, `{"delivery_id":"` + delivery.String() + `"}`},
		{secure.EventAdminFeedPaused, secure.SeverityWarning, http.MethodPost, "/api/v1/admin/feeds/kev/pause", "", http.StatusOK, nil, `{"feed":"kev"}`},
		{secure.EventAdminFeedResumed, secure.SeverityInfo, http.MethodPost, "/api/v1/admin/feeds/kev/resume", "", http.StatusOK, nil, `{"feed":"kev"}`},
	}
	for _, a := range actions {
		for _, want := range []int{http.StatusOK, a.again} {
			if status, body := sendWithToken(t, ctx, ts, token, a.method, a.path, a.body); status != want {
				t.Fatalf("%s %s %s = %d %s, want %d", a.method, a.path, a.body, status, body, want)
			}
		}
	}
	for _, a := range actions {
		recorded := flushAndQueryEvents(t, events, db, a.event)
		if len(recorded) != 1 {
			t.Errorf("%s: %d events, want 1", a.event, len(recorded))
			continue
		}
		e := recorded[0]
		if e["severity"] != a.severity {
			t.Errorf("%s: severity %v, want %s", a.event, e["severity"], a.severity)
		}
		if actor, _ := e["user_id"].(*uuid.UUID); actor == nil || *actor != admin.ID {
			t.Errorf("%s: actor %v, want the site admin", a.event, actor)
		}
		if orgID, _ := e["org_id"].(*uuid.UUID); (orgID == nil) != (a.orgID == nil) || (orgID != nil && *orgID != *a.orgID) {
			t.Errorf("%s: org %v, want %v", a.event, orgID, a.orgID)
		}
		details, err := json.Marshal(e["details"])
		if err != nil {
			t.Fatalf("marshal details: %v", err)
		}
		requireRecordedState(t, a.event+": details", string(details), a.details)
	}
}
