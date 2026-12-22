// ABOUTME: Integration tests for GET /api/v1/whoami, which describes the calling credential.
// ABOUTME: Covers API-key callers (key, org, effective role, tier, rate limit) and browser sessions.
package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/auth"
	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
)

const whoamiTestSecret = "test-jwt-secret-whoami"

// whoamiTestVersion is the build version the fixture's server is given.
const whoamiTestVersion = "v0.0.0-whoami-test"

// whoamiFixture is one org with an owner, and a server that issues sessions for that owner.
type whoamiFixture struct {
	server  *httptest.Server
	api     *Server
	db      *testutil.TestDB
	orgID   uuid.UUID
	ownerID uuid.UUID
}

func newWhoamiFixture(t *testing.T) *whoamiFixture {
	t.Helper()
	ctx := context.Background()
	db := testutil.NewTestDB(t)
	org, err := db.CreateOrg(ctx, "Whoami Org")
	if err != nil {
		t.Fatalf("create org: %v", err)
	}
	owner, err := db.CreateUser(ctx, "whoami-owner@example.test", "Owner", "fakehash", 1)
	if err != nil {
		t.Fatalf("create owner: %v", err)
	}
	if err := db.CreateOrgMember(ctx, org.ID, owner.ID, "owner"); err != nil {
		t.Fatalf("add owner: %v", err)
	}
	srv := newAuthTestServer(t, whoamiTestSecret, db)
	srv.versionInfo = VersionInfo{Version: whoamiTestVersion, Commit: "unknown", BuildTime: "unknown"}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return &whoamiFixture{server: ts, api: srv, db: db, orgID: org.ID, ownerID: owner.ID}
}

// createKey creates a key owned by the org's owner and returns the raw key and its ID.
func (f *whoamiFixture) createKey(t *testing.T, name, role string, expiresAt sql.NullTime) (string, uuid.UUID) {
	t.Helper()
	return f.createScopedKey(t, name, role, "full", expiresAt)
}

// createScopedKey creates a key with the given scope, owned by the org's owner, and returns
// the raw key and its ID.
func (f *whoamiFixture) createScopedKey(t *testing.T, name, role, scope string, expiresAt sql.NullTime) (string, uuid.UUID) {
	t.Helper()
	raw, hash, err := auth.GenerateAPIKey()
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	key, err := f.db.CreateAPIKey(context.Background(), f.orgID, f.ownerID, hash, name, role, scope, expiresAt)
	if err != nil {
		t.Fatalf("create key: %v", err)
	}
	return raw, key.ID
}

// whoamiBody is the response as a script would decode it.
type whoamiBody struct {
	Principal string `json:"principal"`
	UserID    string `json:"user_id"`
	APIKey    *struct {
		ID        string  `json:"id"`
		Name      string  `json:"name"`
		Role      string  `json:"role"`
		Scope     string  `json:"scope"`
		ExpiresAt *string `json:"expires_at"`
	} `json:"api_key"`
	Org    *whoamiOrgBody  `json:"org"`
	Orgs   []whoamiOrgBody `json:"orgs"`
	Server *struct {
		Version string `json:"version"`
	} `json:"server"`
}

type whoamiOrgBody struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Role      string `json:"role"`
	Tier      string `json:"tier"`
	RateLimit struct {
		Scope             string `json:"scope"`
		RequestsPerMinute int    `json:"requests_per_minute"`
		Burst             int    `json:"burst"`
	} `json:"rate_limit"`
}

// get calls GET /api/v1/whoami with a key or a session cookie and returns the status and raw body.
func (f *whoamiFixture) get(t *testing.T, key, session string) (int, []byte) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, f.server.URL+"/api/v1/whoami", nil)
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	if session != "" {
		req.AddCookie(requestCookie("access_token", session))
	}
	resp, err := f.server.Client().Do(req) //nolint:gosec // G704 false positive: ts.URL is httptest.Server
	if err != nil {
		t.Fatalf("whoami: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return resp.StatusCode, body
}

func decodeWhoami(t *testing.T, body []byte) whoamiBody {
	t.Helper()
	var out whoamiBody
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("decode whoami: %v (body %s)", err, body)
	}
	return out
}

// TestWhoami_APIKey is the acceptance test: given only a base URL and a key, one call
// returns the key, its org, the role it acts with, the tier and the rate limit.
func TestWhoami_APIKey(t *testing.T) {
	t.Parallel()
	f := newWhoamiFixture(t)
	expires := time.Now().Add(48 * time.Hour).UTC().Truncate(time.Second)
	raw, keyID := f.createKey(t, "patch-runner", "member", sql.NullTime{Time: expires, Valid: true})

	status, body := f.get(t, raw, "")
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body %s)", status, body)
	}
	got := decodeWhoami(t, body)

	if got.Principal != "api_key" {
		t.Errorf("principal = %q, want api_key", got.Principal)
	}
	if got.UserID != f.ownerID.String() {
		t.Errorf("user_id = %q, want %s", got.UserID, f.ownerID)
	}
	if got.APIKey == nil {
		t.Fatalf("api_key missing (body %s)", body)
	}
	if got.APIKey.ID != keyID.String() || got.APIKey.Name != "patch-runner" || got.APIKey.Role != "member" {
		t.Errorf("api_key = %+v, want id %s, name patch-runner, role member", *got.APIKey, keyID)
	}
	if got.APIKey.ExpiresAt == nil {
		t.Fatalf("api_key.expires_at = null, want %s", expires.Format(time.RFC3339))
	}
	if gotExp, err := time.Parse(time.RFC3339, *got.APIKey.ExpiresAt); err != nil || !gotExp.Equal(expires) {
		t.Errorf("api_key.expires_at = %q, want %s", *got.APIKey.ExpiresAt, expires.Format(time.RFC3339))
	}
	if got.Org == nil {
		t.Fatalf("org missing (body %s)", body)
	}
	// The owner's org role is capped by the key's member role.
	if got.Org.ID != f.orgID.String() || got.Org.Name != "Whoami Org" || got.Org.Role != "member" {
		t.Errorf("org = %+v, want id %s, name Whoami Org, role member", *got.Org, f.orgID)
	}
	if got.Org.Tier != "free" {
		t.Errorf("org.tier = %q, want free", got.Org.Tier)
	}
	if got.Org.RateLimit.Scope != "org" || got.Org.RateLimit.RequestsPerMinute != 60 || got.Org.RateLimit.Burst != 10 {
		t.Errorf("org.rate_limit = %+v, want scope org, 60/min, burst 10", got.Org.RateLimit)
	}
	if got.Orgs != nil {
		t.Errorf("orgs = %+v, want absent for a key caller", got.Orgs)
	}
	if got.Server == nil || got.Server.Version != whoamiTestVersion {
		t.Errorf("server = %+v, want version %s (body %s)", got.Server, whoamiTestVersion, body)
	}
}

// TestWhoami_APIKeyNoExpiryAndTierOverride checks a never-expiring key and a tier
// whose rate limit comes from an org override.
func TestWhoami_APIKeyNoExpiryAndTierOverride(t *testing.T) {
	t.Parallel()
	f := newWhoamiFixture(t)
	ctx := context.Background()
	if err := f.db.UpdateOrgTier(ctx, f.orgID, "pro"); err != nil {
		t.Fatalf("set tier: %v", err)
	}
	if _, err := f.db.DB().ExecContext(ctx,
		`UPDATE organizations SET tier_overrides = '{"api_rate_limit": 120}' WHERE id = $1`, f.orgID); err != nil {
		t.Fatalf("set override: %v", err)
	}
	raw, _ := f.createKey(t, "forever", "admin", sql.NullTime{})

	status, body := f.get(t, raw, "")
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body %s)", status, body)
	}
	got := decodeWhoami(t, body)
	if got.APIKey == nil || got.APIKey.ExpiresAt != nil {
		t.Errorf("api_key = %+v, want expires_at null", got.APIKey)
	}
	if got.Org == nil {
		t.Fatalf("org missing (body %s)", body)
	}
	if got.Org.Role != "admin" || got.Org.Tier != "pro" {
		t.Errorf("org = %+v, want role admin, tier pro", *got.Org)
	}
	if got.Org.RateLimit.RequestsPerMinute != 120 || got.Org.RateLimit.Burst != 20 {
		t.Errorf("org.rate_limit = %+v, want 120/min, burst 20", got.Org.RateLimit)
	}
}

// TestWhoami_UnlimitedRate reports an override of -1 as an unlimited rate, and does not
// refuse the key's calls.
func TestWhoami_UnlimitedRate(t *testing.T) {
	t.Parallel()
	f := newWhoamiFixture(t)
	if _, err := f.db.DB().ExecContext(context.Background(),
		`UPDATE organizations SET tier_overrides = '{"api_rate_limit": -1}' WHERE id = $1`, f.orgID); err != nil {
		t.Fatalf("set override: %v", err)
	}
	raw, _ := f.createKey(t, "unlimited", "viewer", sql.NullTime{})
	for i := range 3 {
		status, body := f.get(t, raw, "")
		if status != http.StatusOK {
			t.Fatalf("call %d: status = %d, want 200 (body %s)", i+1, status, body)
		}
		got := decodeWhoami(t, body)
		if got.Org == nil || got.Org.RateLimit.RequestsPerMinute != -1 || got.Org.RateLimit.Burst != -1 {
			t.Fatalf("call %d: org = %+v, want rate_limit -1/min, burst -1", i+1, got.Org)
		}
	}
}

// TestWhoami_APIKeyScope reports the scope stored for the calling key, which the
// API-key authentication path puts in the request context.
func TestWhoami_APIKeyScope(t *testing.T) {
	t.Parallel()
	f := newWhoamiFixture(t)
	for _, scope := range []string{"full", "watch"} {
		t.Run(scope, func(t *testing.T) {
			raw, _ := f.createScopedKey(t, scope+"-key", "member", scope, sql.NullTime{})
			status, body := f.get(t, raw, "")
			if status != http.StatusOK {
				t.Fatalf("status = %d, want 200 (body %s)", status, body)
			}
			got := decodeWhoami(t, body)
			if got.APIKey == nil || got.APIKey.Scope != scope {
				t.Errorf("api_key = %+v, want scope %s (body %s)", got.APIKey, scope, body)
			}
		})
	}
}

// TestWhoami_Session describes a browser session: the user and each org it may act in.
func TestWhoami_Session(t *testing.T) {
	t.Parallel()
	f := newWhoamiFixture(t)
	ctx := context.Background()
	// A second org where the membership is deactivated is left out.
	other, err := f.db.CreateOrg(ctx, "Left Org")
	if err != nil {
		t.Fatalf("create org: %v", err)
	}
	if err := f.db.CreateOrgMember(ctx, other.ID, f.ownerID, "viewer"); err != nil {
		t.Fatalf("add member: %v", err)
	}
	if _, err := f.db.DB().ExecContext(ctx,
		`UPDATE org_members SET deactivated_at = now() WHERE org_id = $1 AND user_id = $2`, other.ID, f.ownerID); err != nil {
		t.Fatalf("deactivate: %v", err)
	}
	session, err := auth.IssueAccessToken([]byte(whoamiTestSecret), f.ownerID, 1, uuid.Nil, 15*time.Minute)
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}

	status, body := f.get(t, "", session)
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body %s)", status, body)
	}
	got := decodeWhoami(t, body)
	if got.Principal != "session" || got.UserID != f.ownerID.String() {
		t.Errorf("principal, user_id = %q, %q; want session, %s", got.Principal, got.UserID, f.ownerID)
	}
	if got.APIKey != nil || got.Org != nil {
		t.Errorf("api_key, org = %+v, %+v; want both absent for a session", got.APIKey, got.Org)
	}
	if len(got.Orgs) != 1 {
		t.Fatalf("orgs = %+v, want only the active membership", got.Orgs)
	}
	o := got.Orgs[0]
	if o.ID != f.orgID.String() || o.Role != "owner" || o.Tier != "free" || o.RateLimit.RequestsPerMinute != 60 {
		t.Errorf("orgs[0] = %+v, want the owner's free org at 60/min", o)
	}
	if got.Server == nil || got.Server.Version != whoamiTestVersion {
		t.Errorf("server = %+v, want version %s (body %s)", got.Server, whoamiTestVersion, body)
	}
}

// TestServerVersion_DefaultsToDev reports dev for a server given no build version.
func TestServerVersion_DefaultsToDev(t *testing.T) {
	t.Parallel()
	if got := (&Server{}).serverVersion(); got != "dev" { //nolint:exhaustruct // unit test
		t.Errorf("serverVersion() with no version = %q, want dev", got)
	}
	srv := &Server{versionInfo: VersionInfo{Version: "v1.2.3"}} //nolint:exhaustruct // unit test
	if got := srv.serverVersion(); got != "v1.2.3" {
		t.Errorf("serverVersion() = %q, want v1.2.3", got)
	}
}

// TestWhoami_Unauthenticated refuses a caller with no credential or a bad key.
func TestWhoami_Unauthenticated(t *testing.T) {
	t.Parallel()
	f := newWhoamiFixture(t)
	if status, body := f.get(t, "", ""); status != http.StatusUnauthorized {
		t.Errorf("no credential: status = %d, want 401 (body %s)", status, body)
	}
	if status, body := f.get(t, "cvo_not-a-real-key", ""); status != http.StatusUnauthorized {
		t.Errorf("bad key: status = %d, want 401 (body %s)", status, body)
	}
}

// TestWhoami_APIKeyDeactivatedMembership refuses a key whose creator's membership in
// its org is deactivated, as every org route does.
func TestWhoami_APIKeyDeactivatedMembership(t *testing.T) {
	t.Parallel()
	f := newWhoamiFixture(t)
	raw, _ := f.createKey(t, "orphan", "viewer", sql.NullTime{})
	if _, err := f.db.DB().ExecContext(context.Background(),
		`UPDATE org_members SET deactivated_at = now() WHERE org_id = $1 AND user_id = $2`, f.orgID, f.ownerID); err != nil {
		t.Fatalf("deactivate: %v", err)
	}
	if status, body := f.get(t, raw, ""); status != http.StatusForbidden {
		t.Errorf("status = %d, want 403 (body %s)", status, body)
	}
}

// TestWhoami_APIKeyCountsAgainstOrgRateLimit spends from the org's bucket, so a key
// cannot use whoami to call past its org's limit.
func TestWhoami_APIKeyCountsAgainstOrgRateLimit(t *testing.T) {
	t.Parallel()
	f := newWhoamiFixture(t)
	// 6 requests a minute: a burst of 1, and the next token after 10 seconds, so the
	// second call is refused however slowly the test machine runs.
	if _, err := f.db.DB().ExecContext(context.Background(),
		`UPDATE organizations SET tier_overrides = '{"api_rate_limit": 6}' WHERE id = $1`, f.orgID); err != nil {
		t.Fatalf("set rate limit: %v", err)
	}
	raw, _ := f.createKey(t, "busy", "viewer", sql.NullTime{})
	if status, body := f.get(t, raw, ""); status != http.StatusOK {
		t.Fatalf("call 1: status = %d, want 200 (body %s)", status, body)
	}
	status, body := f.get(t, raw, "")
	if status != http.StatusTooManyRequests {
		t.Fatalf("call 2: status = %d, want 429 (body %s)", status, body)
	}
	var problem struct {
		Type string `json:"type"`
	}
	if err := json.Unmarshal(body, &problem); err != nil || problem.Type != "urn:cvert:error:rate_limited" {
		t.Errorf("call 2: problem type = %q (decode error %v), want urn:cvert:error:rate_limited (body %s)", problem.Type, err, body)
	}
}

// apiKeyContext returns ctx holding the five values tryAPIKeyAuth sets for an authenticated key.
func apiKeyContext(ctx context.Context, userID, keyID, orgID uuid.UUID, role, scope string) context.Context {
	ctx = context.WithValue(ctx, ctxUserID, userID)
	ctx = context.WithValue(ctx, ctxAPIKeyRole, role)
	ctx = context.WithValue(ctx, ctxAPIKeyOrgID, orgID)
	ctx = context.WithValue(ctx, ctxAPIKeyID, keyID)
	return context.WithValue(ctx, ctxAPIKeyScope, scope)
}

// TestLookupAPIKeyIdentity_NoKeyContext refuses a context that lacks one of the values API key
// authentication sets, holds one of another type, or holds a nil ID. The server has no store,
// so the test also proves the context is checked before any store read.
func TestLookupAPIKeyIdentity_NoKeyContext(t *testing.T) {
	t.Parallel()
	srv := newAuthTestServer(t, whoamiTestSecret, nil)
	complete := map[contextKey]any{
		ctxUserID:      uuid.New(),
		ctxAPIKeyID:    uuid.New(),
		ctxAPIKeyOrgID: uuid.New(),
		ctxAPIKeyRole:  "member",
		ctxAPIKeyScope: "full",
	}
	names := map[contextKey]string{
		ctxUserID:      "user ID",
		ctxAPIKeyID:    "key ID",
		ctxAPIKeyOrgID: "org ID",
		ctxAPIKeyRole:  "role",
		ctxAPIKeyScope: "scope",
	}
	type contextCase struct {
		name    string
		key     contextKey
		value   any
		present bool
	}
	var cases []contextCase
	for key, name := range names {
		cases = append(cases, contextCase{name: name + " absent", key: key})
		var wrongType any = name // a string where a UUID belongs
		if _, isString := complete[key].(string); isString {
			wrongType = []byte(name) // bytes where a string belongs
		}
		cases = append(cases, contextCase{name: name + " of another type", key: key, value: wrongType, present: true})
		if _, isUUID := complete[key].(uuid.UUID); isUUID {
			cases = append(cases, contextCase{name: name + " nil", key: key, value: uuid.Nil, present: true})
		}
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			for key, value := range complete {
				if key == tc.key {
					if !tc.present {
						continue
					}
					value = tc.value
				}
				ctx = context.WithValue(ctx, key, value)
			}
			id, err := srv.lookupAPIKeyIdentity(ctx)
			if !errors.Is(err, errNoAPIKeyContext) {
				t.Errorf("error = %v, want errNoAPIKeyContext", err)
			}
			if id != nil {
				t.Errorf("identity = %+v, want nil", id)
			}
		})
	}
}

// TestLookupAPIKeyIdentity covers each outcome of the API key identity lookup against the
// database: found (with the role capped either way, stored role strings the handlers would
// refuse, and a suspended org), identity unavailable, and lookup failed.
func TestLookupAPIKeyIdentity(t *testing.T) {
	t.Parallel()
	f := newWhoamiFixture(t)
	ctx := context.Background()

	// keyFixture is one org with one member and one key that member created.
	type keyFixture struct {
		ctx    context.Context // as tryAPIKeyAuth leaves it for the key
		orgID  uuid.UUID
		userID uuid.UUID
		keyID  uuid.UUID
	}
	// newKey creates an org named name whose member has memberRole (none when memberRole is
	// empty), and a key that member created with keyRole and keyScope.
	newKey := func(t *testing.T, name, memberRole, keyRole, keyScope string) keyFixture {
		t.Helper()
		org, err := f.db.CreateOrg(ctx, name)
		if err != nil {
			t.Fatalf("create org: %v", err)
		}
		user, err := f.db.CreateUser(ctx, uuid.NewString()+"@example.test", name, "fakehash", 1)
		if err != nil {
			t.Fatalf("create user: %v", err)
		}
		if memberRole != "" {
			if err := f.db.CreateOrgMember(ctx, org.ID, user.ID, memberRole); err != nil {
				t.Fatalf("add member: %v", err)
			}
		}
		_, hash, err := auth.GenerateAPIKey()
		if err != nil {
			t.Fatalf("generate key: %v", err)
		}
		key, err := f.db.CreateAPIKey(ctx, org.ID, user.ID, hash, name+" key", keyRole, keyScope, sql.NullTime{})
		if err != nil {
			t.Fatalf("create key: %v", err)
		}
		return keyFixture{
			ctx:    apiKeyContext(ctx, user.ID, key.ID, org.ID, key.Role, key.Scope),
			orgID:  org.ID,
			userID: user.ID,
			keyID:  key.ID,
		}
	}
	type wantFound struct {
		name                          string
		keyRole, keyScope, memberRole string
		role                          Role
		suspended                     bool
	}
	assertFound := func(t *testing.T, k keyFixture, want wantFound, id *apiKeyIdentity, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("error = %v, want found", err)
		}
		if id == nil {
			t.Fatal("identity = nil, want found")
		}
		if id.UserID != k.userID || id.KeyID != k.keyID || id.OrgID != k.orgID {
			t.Errorf("user, key, org = %s, %s, %s; want %s, %s, %s", id.UserID, id.KeyID, id.OrgID, k.userID, k.keyID, k.orgID)
		}
		if id.KeyRole != want.keyRole || id.KeyScope != want.keyScope || id.MemberRole != want.memberRole {
			t.Errorf("stored key role, scope, member role = %q, %q, %q; want %q, %q, %q",
				id.KeyRole, id.KeyScope, id.MemberRole, want.keyRole, want.keyScope, want.memberRole)
		}
		if id.Role != want.role {
			t.Errorf("role = %s, want %s", id.Role, want.role)
		}
		if id.Org.Role != id.Role.String() {
			t.Errorf("org.role = %q, role = %s; want them to agree", id.Org.Role, id.Role)
		}
		if id.Org.ID != k.orgID.String() || id.Org.Name != want.name || id.Org.Tier != "free" {
			t.Errorf("org = %+v, want id %s, name %s, tier free", id.Org, k.orgID, want.name)
		}
		if id.Org.Suspended != want.suspended {
			t.Errorf("org.suspended = %v, want %v", id.Org.Suspended, want.suspended)
		}
		if id.Org.RateLimit.Scope != "org" || id.Org.RateLimit.RequestsPerMinute != 60 || id.Org.RateLimit.Burst != 10 {
			t.Errorf("org.rate_limit = %+v, want scope org, 60/min, burst 10", id.Org.RateLimit)
		}
	}
	assertUnavailable := func(t *testing.T, id *apiKeyIdentity, err error) {
		t.Helper()
		if !errors.Is(err, errAPIKeyIdentityUnavailable) {
			t.Errorf("error = %v, want errAPIKeyIdentityUnavailable", err)
		}
		if id != nil {
			t.Errorf("identity = %+v, want nil", id)
		}
	}

	t.Run("found, key role below the creator's role", func(t *testing.T) {
		k := newKey(t, "Capped By Key", "owner", "member", "full")
		id, err := f.api.lookupAPIKeyIdentity(k.ctx)
		assertFound(t, k, wantFound{name: "Capped By Key", keyRole: "member", keyScope: "full", memberRole: "owner", role: RoleMember}, id, err)
	})
	t.Run("found, creator's role below the key role", func(t *testing.T) {
		k := newKey(t, "Capped By Member", "viewer", "admin", "watch")
		id, err := f.api.lookupAPIKeyIdentity(k.ctx)
		assertFound(t, k, wantFound{name: "Capped By Member", keyRole: "admin", keyScope: "watch", memberRole: "viewer", role: RoleViewer}, id, err)
	})
	t.Run("found, stored key role owner", func(t *testing.T) {
		k := newKey(t, "Owner Key", "owner", "owner", "full")
		id, err := f.api.lookupAPIKeyIdentity(k.ctx)
		assertFound(t, k, wantFound{name: "Owner Key", keyRole: "owner", keyScope: "full", memberRole: "owner", role: RoleOwner}, id, err)
	})
	t.Run("found, stored key role unknown", func(t *testing.T) {
		k := newKey(t, "Unknown Role Key", "admin", "superuser", "full")
		id, err := f.api.lookupAPIKeyIdentity(k.ctx)
		assertFound(t, k, wantFound{name: "Unknown Role Key", keyRole: "superuser", keyScope: "full", memberRole: "admin", role: RoleViewer}, id, err)
	})
	t.Run("found, stored key role empty", func(t *testing.T) {
		k := newKey(t, "Empty Role Key", "admin", "", "full")
		id, err := f.api.lookupAPIKeyIdentity(k.ctx)
		assertFound(t, k, wantFound{name: "Empty Role Key", keyRole: "", keyScope: "full", memberRole: "admin", role: RoleAdmin}, id, err)
	})
	t.Run("found, stored membership role unknown", func(t *testing.T) {
		k := newKey(t, "Unknown Member Role", "admin", "admin", "full")
		if _, err := f.db.DB().ExecContext(ctx,
			`UPDATE org_members SET role = 'superuser' WHERE org_id = $1 AND user_id = $2`, k.orgID, k.userID); err != nil {
			t.Fatalf("set member role: %v", err)
		}
		id, err := f.api.lookupAPIKeyIdentity(k.ctx)
		assertFound(t, k, wantFound{name: "Unknown Member Role", keyRole: "admin", keyScope: "full", memberRole: "superuser", role: RoleViewer}, id, err)
	})
	t.Run("found, org suspended", func(t *testing.T) {
		k := newKey(t, "Suspended Org", "admin", "member", "full")
		suspend := true
		if _, err := f.db.AdminPatchOrg(ctx, k.orgID, store.AdminPatchOrgParams{Suspend: &suspend}); err != nil {
			t.Fatalf("suspend: %v", err)
		}
		id, err := f.api.lookupAPIKeyIdentity(k.ctx)
		assertFound(t, k, wantFound{name: "Suspended Org", keyRole: "member", keyScope: "full", memberRole: "admin", role: RoleMember, suspended: true}, id, err)
	})
	t.Run("unavailable, membership missing", func(t *testing.T) {
		k := newKey(t, "No Membership", "", "member", "full")
		id, err := f.api.lookupAPIKeyIdentity(k.ctx)
		assertUnavailable(t, id, err)
	})
	t.Run("unavailable, membership deactivated", func(t *testing.T) {
		k := newKey(t, "Deactivated Membership", "member", "member", "full")
		if _, err := f.db.DB().ExecContext(ctx,
			`UPDATE org_members SET deactivated_at = now() WHERE org_id = $1 AND user_id = $2`, k.orgID, k.userID); err != nil {
			t.Fatalf("deactivate: %v", err)
		}
		id, err := f.api.lookupAPIKeyIdentity(k.ctx)
		assertUnavailable(t, id, err)
	})
	t.Run("unavailable, org deleted", func(t *testing.T) {
		k := newKey(t, "Deleted Org", "member", "member", "full")
		if _, err := f.db.DB().ExecContext(ctx, `UPDATE organizations SET deleted_at = now() WHERE id = $1`, k.orgID); err != nil {
			t.Fatalf("delete org: %v", err)
		}
		id, err := f.api.lookupAPIKeyIdentity(k.ctx)
		assertUnavailable(t, id, err)
	})
	t.Run("lookup failed", func(t *testing.T) {
		k := newKey(t, "Cancelled Lookup", "member", "member", "full")
		cancelled, cancel := context.WithCancel(k.ctx)
		cancel()
		id, err := f.api.lookupAPIKeyIdentity(cancelled)
		if err == nil || errors.Is(err, errNoAPIKeyContext) || errors.Is(err, errAPIKeyIdentityUnavailable) {
			t.Errorf("error = %v, want a lookup failure", err)
		}
		if !errors.Is(err, context.Canceled) {
			t.Errorf("error = %v, want it to wrap context.Canceled", err)
		}
		if id != nil {
			t.Errorf("identity = %+v, want nil", id)
		}
	})
}
