// ABOUTME: Checks that the firstUser and user test helpers create the same state as HTTP registration and login.
// ABOUTME: Sets up one database over HTTP and one with the helpers, then compares stored state and /auth/me.
package api

import (
	"context"
	"encoding/json"
	"net/http"
	"reflect"
	"testing"

	"github.com/google/uuid"
	generated "github.com/scarson/cvert-ops/internal/store/generated"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// driftPassword is the password the HTTP side registers with. Registration
// requires at least 16 characters.
const driftPassword = "test-password-1234"

// driftAlice and driftBob are the first and second user. Their domain is used by
// no other test, so the log records the guard selects by email are its own.
const (
	driftAlice = "alice@drift-guard.test"
	driftBob   = "bob@drift-guard.test"
)

// smtpSkippedWarning is the warning registration logs when SMTP is not configured.
const smtpSkippedWarning = "send-verification: SMTP not configured, skipping email"

// callerSetup is one side of the comparison: a server over its own database and
// the two callers created on it, with the IDs and tokens each path returned.
type callerSetup struct {
	side       string
	srv        *testServer
	aliceID    uuid.UUID
	bobID      uuid.UUID
	aliceOrgID string // org ID the path returned for Alice
	bobOrgID   string // org ID the path returned for Bob; registration returns none
	aliceToken string
	bobToken   string
}

// userSnapshot is the stored state of one user that registration decides,
// without IDs, hashes or timestamps.
type userSnapshot struct {
	Email              string
	DisplayName        string
	IsSiteAdmin        bool
	EmailVerified      bool
	Disabled           bool
	Locked             bool
	ForcePasswordReset bool
	TokenVersion       int32
	PasswordPresent    bool
	MembershipCount    int64
}

// orgSnapshot is the stored state of the first user's bootstrap org and its one
// membership, without IDs or timestamps.
type orgSnapshot struct {
	Name             string
	Tier             string
	Suspended        bool
	Deleted          bool
	MFARequiredAll   bool
	MemberRole       string
	MemberActive     bool
	MemberSCIMExempt bool
}

// registrationSnapshot is everything one side's setup stored.
type registrationSnapshot struct {
	Alice userSnapshot
	Bob   userSnapshot
	Org   orgSnapshot
}

// meOrgSnapshot is one /auth/me org entry without its ID.
type meOrgSnapshot struct {
	Name      string
	Role      string
	Suspended bool
}

// meSnapshot is a /auth/me response without IDs.
type meSnapshot struct {
	Email              string
	DisplayName        string
	IsSiteAdmin        bool
	ForcePasswordReset bool
	HasPassword        bool
	EmailVerified      bool
	Orgs               []meOrgSnapshot
}

// TestCallerHelpersMatchRegistration fails when firstUser and user stop creating
// the users, org and membership that registration and login create, so tests
// built on the helpers keep testing what production does. It is serial because
// it captures the default logger: registration logs a warning when SMTP is not
// configured, and the test checks that warning.
func TestCallerHelpersMatchRegistration(t *testing.T) {
	logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)
	ctx := context.Background()

	// Registration logs one warning per user; the helpers log none.
	viaHTTP := setupCallersOverHTTP(t, ctx)
	checkRegistrationWarnings(t, logs, 1)
	logs.Reset()
	viaHelpers := setupCallersWithHelpers(t)
	checkRegistrationWarnings(t, logs, 0)

	for _, s := range []callerSetup{viaHTTP, viaHelpers} {
		checkCallerIdentity(t, ctx, s)
	}
	checkHelperSignInSteps(t, ctx, viaHelpers)

	wantStored := registrationSnapshot{
		Alice: userSnapshot{
			Email: driftAlice, DisplayName: "alice", IsSiteAdmin: true,
			TokenVersion: 1, PasswordPresent: true, MembershipCount: 1,
		},
		Bob: userSnapshot{
			Email: driftBob, DisplayName: "bob",
			TokenVersion: 1, PasswordPresent: true, MembershipCount: 0,
		},
		Org: orgSnapshot{
			Name: "alice's Organization", Tier: "free",
			MemberRole: "owner", MemberActive: true,
		},
	}
	storedHTTP := storedSnapshot(t, ctx, viaHTTP)
	storedHelpers := storedSnapshot(t, ctx, viaHelpers)
	compareSnapshot(t, "stored Alice", storedHTTP.Alice, storedHelpers.Alice, wantStored.Alice)
	compareSnapshot(t, "stored Bob", storedHTTP.Bob, storedHelpers.Bob, wantStored.Bob)
	compareSnapshot(t, "stored org", storedHTTP.Org, storedHelpers.Org, wantStored.Org)

	wantAliceMe := meSnapshot{
		Email: driftAlice, DisplayName: "alice", IsSiteAdmin: true, HasPassword: true,
		Orgs: []meOrgSnapshot{{Name: "alice's Organization", Role: "owner"}},
	}
	wantBobMe := meSnapshot{
		Email: driftBob, DisplayName: "bob", HasPassword: true,
		Orgs: []meOrgSnapshot{},
	}
	compareSnapshot(t, "/auth/me Alice",
		fetchMe(t, ctx, viaHTTP, viaHTTP.aliceToken, viaHTTP.aliceID, viaHTTP.aliceOrgID),
		fetchMe(t, ctx, viaHelpers, viaHelpers.aliceToken, viaHelpers.aliceID, viaHelpers.aliceOrgID),
		wantAliceMe)
	compareSnapshot(t, "/auth/me Bob",
		fetchMe(t, ctx, viaHTTP, viaHTTP.bobToken, viaHTTP.bobID, ""),
		fetchMe(t, ctx, viaHelpers, viaHelpers.bobToken, viaHelpers.bobID, ""),
		wantBobMe)
}

// checkRegistrationWarnings requires each user's address to have exactly want
// log records, each the WARN that registration logs when SMTP is not configured.
func checkRegistrationWarnings(t *testing.T, logs *testutil.CapturedLog, want int) {
	t.Helper()
	for _, email := range []string{driftAlice, driftBob} {
		records := logs.JSONRecords(t, "email", email)
		ok := len(records) == want
		for _, r := range records {
			ok = ok && r["msg"] == smtpSkippedWarning && r["level"] == "WARN"
		}
		if !ok {
			t.Errorf("log records for %s = %v, want %d WARN %q", email, records, want, smtpSkippedWarning)
		}
	}
}

// setupCallersOverHTTP registers Alice and then Bob over HTTP on a fresh
// database and logs each in.
func setupCallersOverHTTP(t *testing.T, ctx context.Context) callerSetup {
	t.Helper()
	s := newTestServer(t, testutil.NewTestDB(t))
	alice := doRegister(t, ctx, s.ts, driftAlice, driftPassword)
	bob := doRegister(t, ctx, s.ts, driftBob, driftPassword)
	return callerSetup{
		side:       "HTTP",
		srv:        s,
		aliceID:    parseCallerID(t, "HTTP Alice", alice.UserID),
		bobID:      parseCallerID(t, "HTTP Bob", bob.UserID),
		aliceOrgID: alice.OrgID,
		bobOrgID:   bob.OrgID,
		aliceToken: loginWithoutPendingSteps(t, ctx, s, driftAlice, alice.UserID),
		bobToken:   loginWithoutPendingSteps(t, ctx, s, driftBob, bob.UserID),
	}
}

// setupCallersWithHelpers creates Alice with firstUser and Bob with user on a
// fresh database.
func setupCallersWithHelpers(t *testing.T) callerSetup {
	t.Helper()
	s := newTestServer(t, testutil.NewTestDB(t))
	alice := s.firstUser(t, driftAlice)
	bob := s.user(t, driftBob)
	for _, c := range []struct {
		got, want string
	}{{alice.Email, driftAlice}, {bob.Email, driftBob}} {
		if c.got != c.want {
			t.Errorf("helper caller email = %q, want %q", c.got, c.want)
		}
	}
	return callerSetup{
		side:       "helpers",
		srv:        s,
		aliceID:    parseCallerID(t, "helper Alice", alice.UserID),
		bobID:      parseCallerID(t, "helper Bob", bob.UserID),
		aliceOrgID: alice.OrgID,
		bobOrgID:   bob.OrgID,
		aliceToken: alice.Token,
		bobToken:   bob.Token,
	}
}

// parseCallerID parses a user ID a setup path returned.
func parseCallerID(t *testing.T, who, id string) uuid.UUID {
	t.Helper()
	parsed, err := uuid.Parse(id)
	if err != nil {
		t.Fatalf("%s: user ID %q: %v", who, id, err)
	}
	return parsed
}

// loginWithoutPendingSteps logs in over HTTP, requires a complete sign-in for
// userID (an empty pending list), and returns the access token.
func loginWithoutPendingSteps(t *testing.T, ctx context.Context, s *testServer, email, userID string) string {
	t.Helper()
	resp := doLogin(t, ctx, s.ts, email, driftPassword)
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login %s: got %d, want 200", email, resp.StatusCode)
	}
	var body struct {
		UserID  string    `json:"user_id"`
		Pending *[]string `json:"pending"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("login %s: decode: %v", email, err)
	}
	if body.UserID != userID {
		t.Fatalf("login %s: user_id %q, registration returned %q", email, body.UserID, userID)
	}
	if body.Pending == nil || len(*body.Pending) != 0 {
		t.Fatalf("login %s: pending = %v, want a present, empty list", email, body.Pending)
	}
	token := cookieValue(resp, "access_token")
	if token == "" {
		t.Fatalf("login %s: no access_token cookie", email)
	}
	return token
}

// checkCallerIdentity checks, within one database, that the IDs the setup path
// returned name the stored users and Alice's only membership.
func checkCallerIdentity(t *testing.T, ctx context.Context, s callerSetup) {
	t.Helper()
	if s.aliceID == s.bobID {
		t.Fatalf("%s: Alice and Bob have the same user ID %s", s.side, s.aliceID)
	}
	for _, u := range []struct {
		id    uuid.UUID
		email string
	}{{s.aliceID, driftAlice}, {s.bobID, driftBob}} {
		stored := getStoredUser(t, ctx, s, u.id)
		if stored.Email != u.email {
			t.Errorf("%s: user %s has email %q, want %q", s.side, u.id, stored.Email, u.email)
		}
	}
	if s.aliceOrgID == "" {
		t.Fatalf("%s: no org ID returned for Alice", s.side)
	}
	if s.bobOrgID != "" {
		t.Errorf("%s: org ID %q returned for Bob, want none", s.side, s.bobOrgID)
	}
	orgs, err := s.srv.db.ListUserOrgs(ctx, s.aliceID)
	if err != nil {
		t.Fatalf("%s: list Alice's orgs: %v", s.side, err)
	}
	if len(orgs) != 1 || orgs[0].OrgID.String() != s.aliceOrgID {
		t.Errorf("%s: Alice's orgs = %+v, want only the returned org %s", s.side, orgs, s.aliceOrgID)
	}
}

// checkHelperSignInSteps runs login's sign-in step decision on the helper users,
// which never log in, and requires that it leaves nothing pending.
func checkHelperSignInSteps(t *testing.T, ctx context.Context, s callerSetup) {
	t.Helper()
	for _, id := range []uuid.UUID{s.aliceID, s.bobID} {
		pending, _, err := s.srv.srv.signInSteps(ctx, getStoredUser(t, ctx, s, id), "")
		if err != nil {
			t.Fatalf("%s: sign-in steps for %s: %v", s.side, id, err)
		}
		if len(pending) != 0 {
			t.Errorf("%s: sign-in steps for %s = %v, want none", s.side, id, pending)
		}
	}
}

// storedSnapshot reads what one side's setup stored.
func storedSnapshot(t *testing.T, ctx context.Context, s callerSetup) registrationSnapshot {
	t.Helper()
	orgID, err := uuid.Parse(s.aliceOrgID)
	if err != nil {
		t.Fatalf("%s: Alice's returned org ID %q: %v", s.side, s.aliceOrgID, err)
	}
	org, err := s.srv.db.GetOrgByID(ctx, orgID)
	if err != nil {
		t.Fatalf("%s: get org %s: %v", s.side, orgID, err)
	}
	if org == nil {
		t.Fatalf("%s: org %s not found", s.side, orgID)
	}
	members, err := s.srv.db.ListOrgMembers(ctx, orgID)
	if err != nil {
		t.Fatalf("%s: list members of %s: %v", s.side, orgID, err)
	}
	if len(members) != 1 {
		t.Fatalf("%s: org %s has %d members, want 1: %+v", s.side, orgID, len(members), members)
	}
	if members[0].UserID != s.aliceID {
		t.Fatalf("%s: org %s member is %s, want Alice %s", s.side, orgID, members[0].UserID, s.aliceID)
	}
	return registrationSnapshot{
		Alice: storedUserSnapshot(t, ctx, s, s.aliceID),
		Bob:   storedUserSnapshot(t, ctx, s, s.bobID),
		Org: orgSnapshot{
			Name:             org.Name,
			Tier:             org.Tier,
			Suspended:        org.SuspendedAt.Valid,
			Deleted:          org.DeletedAt.Valid,
			MFARequiredAll:   org.MfaRequiredAll,
			MemberRole:       members[0].Role,
			MemberActive:     !members[0].DeactivatedAt.Valid,
			MemberSCIMExempt: members[0].ScimExempt,
		},
	}
}

// storedUserSnapshot reads one user's stored state and counts every membership
// row for the user, including deactivated ones, which ListUserOrgs leaves out.
func storedUserSnapshot(t *testing.T, ctx context.Context, s callerSetup, id uuid.UUID) userSnapshot {
	t.Helper()
	u := getStoredUser(t, ctx, s, id)
	var memberships int64
	if err := s.srv.db.Pool().QueryRow(ctx,
		"SELECT count(*) FROM org_members WHERE user_id = $1", id).Scan(&memberships); err != nil {
		t.Fatalf("%s: count memberships of %s: %v", s.side, id, err)
	}
	return userSnapshot{
		Email:              u.Email,
		DisplayName:        u.DisplayName,
		IsSiteAdmin:        u.IsSiteAdmin,
		EmailVerified:      u.EmailVerified,
		Disabled:           u.DisabledAt.Valid,
		Locked:             u.LockedAt.Valid,
		ForcePasswordReset: u.ForcePasswordReset,
		TokenVersion:       u.TokenVersion,
		PasswordPresent:    u.PasswordHash.Valid,
		MembershipCount:    memberships,
	}
}

// getStoredUser reads a user, failing the test if it is missing.
func getStoredUser(t *testing.T, ctx context.Context, s callerSetup, id uuid.UUID) *generated.User {
	t.Helper()
	u, err := s.srv.db.GetUserByID(ctx, id)
	if err != nil {
		t.Fatalf("%s: get user %s: %v", s.side, id, err)
	}
	if u == nil {
		t.Fatalf("%s: user %s not found", s.side, id)
	}
	return u
}

// fetchMe calls GET /auth/me with token, requires every field to be present, the
// user ID to be userID and the only org (if wantOrgID is set) to be wantOrgID,
// and returns the response without IDs.
func fetchMe(t *testing.T, ctx context.Context, s callerSetup, token string, userID uuid.UUID, wantOrgID string) meSnapshot {
	t.Helper()
	resp := doAuthed(t, ctx, s.srv.ts, token, http.MethodGet, "/api/v1/auth/me", "")
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("%s: /auth/me for %s: got %d, want 200", s.side, userID, resp.StatusCode)
	}
	var body struct {
		UserID             *string `json:"user_id"`
		Email              *string `json:"email"`
		DisplayName        *string `json:"display_name"`
		IsSiteAdmin        *bool   `json:"is_site_admin"`
		ForcePasswordReset *bool   `json:"force_password_reset"`
		HasPassword        *bool   `json:"has_password"`
		EmailVerified      *bool   `json:"email_verified"`
		Orgs               *[]struct {
			OrgID     *string `json:"org_id"`
			Name      *string `json:"name"`
			Role      *string `json:"role"`
			Suspended *bool   `json:"suspended"`
		} `json:"orgs"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("%s: /auth/me for %s: decode: %v", s.side, userID, err)
	}
	if body.UserID == nil || body.Email == nil || body.DisplayName == nil || body.IsSiteAdmin == nil ||
		body.ForcePasswordReset == nil || body.HasPassword == nil || body.EmailVerified == nil || body.Orgs == nil {
		t.Fatalf("%s: /auth/me for %s: a field is missing or null: %+v", s.side, userID, body)
	}
	if *body.UserID != userID.String() {
		t.Errorf("%s: /auth/me user_id = %s, want %s", s.side, *body.UserID, userID)
	}
	me := meSnapshot{
		Email:              *body.Email,
		DisplayName:        *body.DisplayName,
		IsSiteAdmin:        *body.IsSiteAdmin,
		ForcePasswordReset: *body.ForcePasswordReset,
		HasPassword:        *body.HasPassword,
		EmailVerified:      *body.EmailVerified,
		Orgs:               make([]meOrgSnapshot, 0, len(*body.Orgs)),
	}
	for i, o := range *body.Orgs {
		if o.OrgID == nil || o.Name == nil || o.Role == nil || o.Suspended == nil {
			t.Fatalf("%s: /auth/me for %s: org %d has a missing or null field", s.side, userID, i)
		}
		if *o.OrgID != wantOrgID {
			t.Errorf("%s: /auth/me for %s: org_id %s, want %q", s.side, userID, *o.OrgID, wantOrgID)
		}
		me.Orgs = append(me.Orgs, meOrgSnapshot{Name: *o.Name, Role: *o.Role, Suspended: *o.Suspended})
	}
	return me
}

// compareSnapshot reports a difference between the two sides, and between each
// side and the expected value, so drift on one side and drift on both are caught.
func compareSnapshot[T any](t *testing.T, what string, viaHTTP, viaHelpers, want T) {
	t.Helper()
	if !reflect.DeepEqual(viaHTTP, viaHelpers) {
		t.Errorf("%s differs:\n     HTTP: %+v\n  helpers: %+v", what, viaHTTP, viaHelpers)
	}
	if !reflect.DeepEqual(viaHTTP, want) {
		t.Errorf("%s over HTTP = %+v, want %+v", what, viaHTTP, want)
	}
	if !reflect.DeepEqual(viaHelpers, want) {
		t.Errorf("%s with helpers = %+v, want %+v", what, viaHelpers, want)
	}
}
