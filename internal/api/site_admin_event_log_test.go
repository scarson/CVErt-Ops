// ABOUTME: Tests that every action of a site admin leaves its security event, however many there are.
// ABOUTME: Also what the site admin gets, and what is changed, when the event cannot be stored.
package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/config"
	"github.com/scarson/cvert-ops/internal/merge"
	"github.com/scarson/cvert-ops/internal/secure"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// siteAdminFixture is a server whose security events go to db, and a signed-in site admin.
type siteAdminFixture struct {
	db     *testutil.TestDB
	ts     *httptest.Server
	events *secure.EventWriter
	token  string
	orgID  uuid.UUID // the site admin's own org, which they own
	admin  uuid.UUID
}

func newSiteAdminFixture(t *testing.T) *siteAdminFixture {
	t.Helper()
	ctx := context.Background()
	db := testutil.NewTestDB(t)
	srv, ts, events := newMFAServerWithEvents(t, db)
	srv.cfg.SecretsFile = filepath.Join(t.TempDir(), "secrets.env")
	if err := os.WriteFile(srv.cfg.SecretsFile, []byte("SMTP_HOST=mail.example.com\n"), 0o600); err != nil {
		t.Fatalf("write secrets file: %v", err)
	}
	srv.configHolder = config.NewHolder(config.LoadFromConfig(srv.cfg))
	orgID, token := signInAdmin(t, ctx, ts)
	admin, err := db.GetUserByEmail(ctx, "admin@example.com")
	if err != nil || admin == nil {
		t.Fatalf("GetUserByEmail: %v", err)
	}
	if err := db.SetFirstSiteAdmin(ctx, admin.ID); err != nil {
		t.Fatalf("SetFirstSiteAdmin: %v", err)
	}
	// The highest API rate limit, for the member routes.
	if _, err := db.Pool().Exec(ctx, "UPDATE organizations SET tier = 'enterprise' WHERE id = $1", orgID); err != nil {
		t.Fatalf("set tier: %v", err)
	}
	return &siteAdminFixture{db: db, ts: ts, events: events, token: token, orgID: uuid.MustParse(orgID), admin: admin.ID}
}

func (f *siteAdminFixture) exec(t *testing.T, query string, args ...any) {
	t.Helper()
	if _, err := f.db.Pool().Exec(context.Background(), query, args...); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
}

func (f *siteAdminFixture) count(t *testing.T, query string, args ...any) int {
	t.Helper()
	var n int
	if err := f.db.Pool().QueryRow(context.Background(), query, args...).Scan(&n); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	return n
}

// siteAdminAction is one request of a site admin that changes something.
type siteAdminAction struct {
	event              string
	method, path, body string
	status             int
	prepare            func() // puts the database in the state the request changes
	// changed counts the rows that show the change; nil for an action outside the database.
	changed func() int
}

// siteAdminActions returns every action that a site admin route or, for a site admin, a member
// route offers.
func siteAdminActions(t *testing.T, f *siteAdminFixture) []siteAdminAction {
	t.Helper()
	ctx := context.Background()
	org := f.db.MustCreateOrg(t, ctx, "Customer")
	user := f.db.MustCreateUser(t, ctx, "user@example.com", "User", "hash", 1)
	f.db.MustCreateOrgMember(t, ctx, f.orgID, user.ID, "member")
	delivery := getDeliveryIDByChannel(t, ctx, f.db, org.ID, createTestDelivery(t, ctx, f.db, org.ID, "retried"))

	orgPath := "/api/v1/admin/orgs/" + org.ID.String()
	userPath := "/api/v1/admin/users/" + user.ID.String()
	memberPath := "/api/v1/orgs/" + f.orgID.String() + "/members/" + user.ID.String()
	set := func(query string, args ...any) func() { return func() { f.exec(t, query, args...) } }
	users := func(condition string) func() int {
		return func() int { return f.count(t, "SELECT count(*) FROM users WHERE id = $1 AND "+condition, user.ID) }
	}
	orgs := func(condition string) func() int {
		return func() int {
			return f.count(t, "SELECT count(*) FROM organizations WHERE id = $1 AND "+condition, org.ID)
		}
	}
	resetSignIn := set("UPDATE users SET force_password_reset = false, token_version = 1 WHERE id = $1", user.ID)
	failDelivery := set("UPDATE notification_deliveries SET status = 'failed' WHERE id = $1", delivery)
	retried := func() int {
		return f.count(t, "SELECT count(*) FROM notification_deliveries WHERE id = $1 AND status = 'pending'", delivery)
	}
	const feedPath = "/api/v1/admin/feeds/kev"
	feedPaused := func(condition string) func() int {
		return func() int {
			return f.count(t, "SELECT count(*) FROM feed_sync_state WHERE feed_name = 'kev' AND paused_at IS "+condition)
		}
	}
	const kevJobs = "SELECT count(*) FROM job_queue WHERE payload->>'feed_name' = 'kev'"
	setPaused := func(value string) func() {
		return set("INSERT INTO feed_sync_state (feed_name, paused_at) VALUES ('kev', " + value + ") ON CONFLICT (feed_name) DO UPDATE SET paused_at = EXCLUDED.paused_at")
	}
	return []siteAdminAction{
		{secure.EventAdminFeedRunStarted, http.MethodPost, feedPath + "/run", "", http.StatusAccepted,
			set("DELETE FROM job_queue"), func() int { return f.count(t, kevJobs) }},
		{secure.EventAdminFeedPaused, http.MethodPost, feedPath + "/pause", "", http.StatusOK,
			setPaused("NULL"), feedPaused("NOT NULL")},
		{secure.EventAdminFeedResumed, http.MethodPost, feedPath + "/resume", "", http.StatusOK,
			setPaused("now()"), feedPaused("NULL")},
		{secure.EventAdminOrgTierChanged, http.MethodPatch, orgPath, `{"tier":"pro"}`, http.StatusOK,
			set("UPDATE organizations SET tier = 'free' WHERE id = $1", org.ID), orgs("tier = 'pro'")},
		{secure.EventAdminOrgSuspended, http.MethodPatch, orgPath, `{"suspend":true}`, http.StatusOK,
			set("UPDATE organizations SET suspended_at = NULL WHERE id = $1", org.ID), orgs("suspended_at IS NOT NULL")},
		{secure.EventAdminOrgUnsuspended, http.MethodPatch, orgPath, `{"suspend":false}`, http.StatusOK,
			set("UPDATE organizations SET suspended_at = now() WHERE id = $1", org.ID), orgs("suspended_at IS NULL")},
		{secure.EventAdminUserDisabled, http.MethodPost, userPath + "/disable", "", http.StatusOK,
			set("UPDATE users SET disabled_at = NULL WHERE id = $1", user.ID), users("disabled_at IS NOT NULL")},
		{secure.EventAdminUserEnabled, http.MethodPost, userPath + "/enable", "", http.StatusOK,
			set("UPDATE users SET disabled_at = now() WHERE id = $1", user.ID), users("disabled_at IS NULL")},
		{secure.EventAuthAccountUnlocked, http.MethodPost, userPath + "/unlock", "", http.StatusOK,
			set("UPDATE users SET locked_at = now() WHERE id = $1", user.ID), users("locked_at IS NULL")},
		{secure.EventAuthPasswordResetForced, http.MethodPost, userPath + "/reset-password", "", http.StatusOK,
			resetSignIn, users("force_password_reset AND token_version > 1")},
		{secure.EventAdminDeliveryRetried, http.MethodPost, "/api/v1/admin/deliveries/" + delivery.String() + "/retry", "", http.StatusOK,
			failDelivery, retried},
		{secure.EventAdminBulkRetryTriggered, http.MethodPost, "/api/v1/admin/deliveries/retry-failed", "", http.StatusOK,
			failDelivery, retried},
		{secure.EventAdminReindexStarted, http.MethodPost, "/api/v1/admin/reindex", "", http.StatusAccepted,
			set("DELETE FROM job_queue"), func() int {
				return f.count(t, "SELECT count(*) FROM job_queue WHERE queue = $1", merge.SearchReindexQueue)
			}},
		{secure.EventMFAAdminReset, http.MethodPost, memberPath + "/reset-mfa", "", http.StatusOK,
			resetSignIn, users("token_version > 1")},
		{secure.EventAuthPasswordResetForced, http.MethodPost, memberPath + "/force-password-reset", "", http.StatusOK,
			resetSignIn, users("force_password_reset AND token_version > 1")},
		{secure.EventAdminConfigReloaded, http.MethodPost, "/api/v1/admin/reload-config", "", http.StatusOK, func() {}, nil},
	}
}

// TestSiteAdminActions_CoverEveryAdminRoute has every /admin operation that is not a read among
// the actions the tests below send.
func TestSiteAdminActions_CoverEveryAdminRoute(t *testing.T) {
	t.Parallel()
	actions := siteAdminActions(t, newSiteAdminFixture(t))
	parameter := regexp.MustCompile(`\\\{[a-z_]+\\\}`)
	routes := 0
	for operation := range operationAccess {
		method, path, _ := strings.Cut(operation, " ")
		if method == http.MethodGet || !strings.HasPrefix(path, "/admin/") {
			continue
		}
		routes++
		pattern := regexp.MustCompile("^/api/v1" + parameter.ReplaceAllString(regexp.QuoteMeta(path), "[^/]+") + "$")
		if !slices.ContainsFunc(actions, func(a siteAdminAction) bool { return a.method == method && pattern.MatchString(a.path) }) {
			t.Errorf("no action of %s: record it as a security event and add it here", operation)
		}
	}
	if routes == 0 {
		t.Error("no /admin operation found")
	}
}

// TestSiteAdminActions_EveryOneIsRecorded repeats each action from one address more often than
// the event writer's limit allows, and reads the events without waiting for the writer: an
// answered action has its event.
func TestSiteAdminActions_EveryOneIsRecorded(t *testing.T) {
	t.Parallel()
	f := newSiteAdminFixture(t)
	const times = 13 // the limit is 10 a minute
	for _, a := range siteAdminActions(t, f) {
		before := f.count(t, "SELECT count(*) FROM security_events WHERE event_type = $1", a.event)
		for i := range times {
			a.prepare()
			if status, body := sendWithToken(t, context.Background(), f.ts, f.token, a.method, a.path, a.body); status != a.status {
				t.Fatalf("%s %s, request %d = %d %s, want %d", a.method, a.path, i+1, status, body, a.status)
			}
		}
		if got := f.count(t, "SELECT count(*) FROM security_events WHERE event_type = $1 AND user_id = $2 AND actor_ip <> ''", a.event, f.admin) - before; got != times {
			t.Errorf("%s %s: %d of %d actions recorded as %s", a.method, a.path, got, times, a.event)
		}
	}
}

// TestSiteAdminActions_EventCannotBeStored has the database refuse every security event. An
// action in the database is refused and changes nothing. A configuration reload has happened by
// then, so its answer says that the event is missing.
func TestSiteAdminActions_EventCannotBeStored(t *testing.T) {
	t.Parallel()
	f := newSiteAdminFixture(t)
	actions := siteAdminActions(t, f)
	f.exec(t, "ALTER TABLE security_events ADD CONSTRAINT refuse_events CHECK (false) NOT VALID")
	for _, a := range actions {
		a.prepare()
		status, body := sendWithToken(t, context.Background(), f.ts, f.token, a.method, a.path, a.body)
		if a.changed == nil {
			if status != http.StatusOK || !strings.Contains(body, "config reloaded, but the security event could not be stored") {
				t.Errorf("%s %s = %d %s, want 200 and a note on the missing event", a.method, a.path, status, body)
			}
			continue
		}
		if status != http.StatusInternalServerError {
			t.Errorf("%s %s = %d %s, want 500", a.method, a.path, status, body)
		}
		if n := a.changed(); n != 0 {
			t.Errorf("%s %s %s: the change was made without its event", a.method, a.path, a.body)
		}
	}
}

// TestSiteAdminActions_JobsAreNamed starts the two actions that enqueue a job, each twice: the
// event names the job of the first request, and the refused second one leaves none.
func TestSiteAdminActions_JobsAreNamed(t *testing.T) {
	t.Parallel()
	f := newSiteAdminFixture(t)
	for _, a := range []struct{ event, path, feed string }{
		{secure.EventAdminReindexStarted, "/api/v1/admin/reindex", ""},
		{secure.EventAdminFeedRunStarted, "/api/v1/admin/feeds/kev/run", "kev"},
	} {
		status, body := sendWithToken(t, t.Context(), f.ts, f.token, http.MethodPost, a.path, "")
		var answer struct {
			JobID string `json:"job_id"`
		}
		if err := json.Unmarshal([]byte(body), &answer); err != nil || status != http.StatusAccepted || answer.JobID == "" {
			t.Fatalf("POST %s = %d %s, want 202 and a job ID", a.path, status, body)
		}
		if status, body := sendWithToken(t, t.Context(), f.ts, f.token, http.MethodPost, a.path, ""); status != http.StatusConflict {
			t.Errorf("second POST %s = %d %s, want 409", a.path, status, body)
		}
		events := flushAndQueryEvents(t, f.events, f.db, a.event)
		if len(events) != 1 {
			t.Fatalf("%d events %s, want 1", len(events), a.event)
		}
		details, _ := events[0]["details"].(map[string]any)
		if feed, _ := details["feed"].(string); details["job_id"] != answer.JobID || feed != a.feed {
			t.Errorf("%s: details = %v, want job %s and feed %q", a.event, details, answer.JobID, a.feed)
		}
	}
}
