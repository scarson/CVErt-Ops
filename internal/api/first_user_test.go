// ABOUTME: Integration tests of what sign-up gives the installation's first user: the site admin role and an org.
// ABOUTME: Covers password registration, sign-up through GitHub and Google, sign-ups that fail part-way, and invite-only mode.
package api

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"

	generated "github.com/scarson/cvert-ops/internal/store/generated"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// signUpProviders lists the providers whose callback creates accounts, with the message each
// logs when it cannot.
var signUpProviders = []struct {
	name        string
	setup       func(t *testing.T) *providerSignIn
	signUpError string
}{
	{"github", newGitHubSignIn, "github oauth: sign up user"},
	{"google", newGoogleSignIn, "google oidc: sign up user"},
}

// siteAdmins returns the IDs of the users who hold the site admin role.
func siteAdmins(t *testing.T, ctx context.Context, db *testutil.TestDB) []uuid.UUID {
	t.Helper()
	rows, err := db.Pool().Query(ctx, "SELECT id FROM users WHERE is_site_admin")
	if err != nil {
		t.Fatalf("query site admins: %v", err)
	}
	defer rows.Close()
	var ids []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			t.Fatalf("scan site admin: %v", err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("read site admins: %v", err)
	}
	return ids
}

// TestRegister_AfterProviderFirstUser covers an installation whose first user signed up
// through GitHub or Google: that user owns the first org and is not site admin, and a
// person who registers with a password afterwards gets neither.
func TestRegister_AfterProviderFirstUser(t *testing.T) {
	t.Parallel()
	for _, provider := range signUpProviders {
		t.Run(provider.name, func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
			p := provider.setup(t)
			p.signIn(t, newSignInClient(t)).Body.Close() //nolint:errcheck,gosec // G104

			first, err := p.db.GetUserByProviderID(ctx, p.providerKey, p.providerUserID)
			if err != nil || first == nil {
				t.Fatalf("GetUserByProviderID = %v, %v; want the first user", first, err)
			}
			orgs, err := p.db.ListUserOrgs(ctx, first.ID)
			if err != nil {
				t.Fatalf("ListUserOrgs: %v", err)
			}
			if len(orgs) != 1 || orgs[0].Role != "owner" {
				t.Errorf("orgs of the first user = %+v, want one, as owner", orgs)
			}
			if ids := siteAdmins(t, ctx, p.db); len(ids) != 0 {
				t.Errorf("site admins after the first user signed up = %v, want none", ids)
			}

			later := doRegister(t, ctx, p.ts, "later@example.com", "test-password-1234")
			if later.OrgID != "" {
				t.Errorf("org_id of a later registration = %q, want none", later.OrgID)
			}
			if ids := siteAdmins(t, ctx, p.db); len(ids) != 0 {
				t.Errorf("site admins after the later registration of %s = %v, want none", later.UserID, ids)
			}
		})
	}
}

// TestRegister_FirstRegistrationFails covers a first registration whose org cannot be
// written: it answers 500 and leaves no user, so in invite-only mode the installation
// still accepts its first registration, which gets the site admin role and the org. Not
// parallel: it replaces the default logger to check the error the handler logs.
func TestRegister_FirstRegistrationFails(t *testing.T) {
	logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)
	ctx := t.Context()
	db := testutil.NewTestDB(t)
	_, ts := newRegisterServer(t, db, "invite-only")
	if _, err := db.Pool().Exec(ctx,
		"ALTER TABLE organizations ADD CONSTRAINT test_refuse_org CHECK (false)"); err != nil {
		t.Fatalf("add refusing constraint: %v", err)
	}

	const email, password = "founder@first-user.test", "test-password-1234"
	resp := doAuthed(t, ctx, ts, "", http.MethodPost, "/api/v1/auth/register",
		fmt.Sprintf(`{"email":%q,"password":%q}`, email, password))
	resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusInternalServerError {
		t.Errorf("registration without its org: status = %d, want 500", resp.StatusCode)
	}
	records := logs.JSONRecords(t, "msg", "register: sign up user")
	if len(records) != 1 || records[0]["level"] != "ERROR" ||
		!strings.Contains(fmt.Sprint(records[0]["error"]), "test_refuse_org") {
		t.Errorf("sign-up log records = %v, want one ERROR naming test_refuse_org", records)
	}
	if n, err := db.CountUsers(ctx); err != nil || n != 0 {
		t.Errorf("CountUsers = %d, %v; want 0", n, err)
	}

	if _, err := db.Pool().Exec(ctx, "ALTER TABLE organizations DROP CONSTRAINT test_refuse_org"); err != nil {
		t.Fatalf("drop refusing constraint: %v", err)
	}
	founder := doRegister(t, ctx, ts, email, password)
	if founder.OrgID == "" {
		t.Error("org_id missing from the first registration that succeeded")
	}
	if ids := siteAdmins(t, ctx, db); len(ids) != 1 || ids[0].String() != founder.UserID {
		t.Errorf("site admins = %v, want only %s", ids, founder.UserID)
	}
}

// registrationRefusal is the detail of the 403 that answers a registration in invite-only
// mode once a user exists.
const registrationRefusal = "registration is disabled — use an invitation link"

// refusalDetail closes resp and returns the detail of its problem body.
func refusalDetail(t *testing.T, resp *http.Response) string {
	t.Helper()
	defer resp.Body.Close() //nolint:errcheck // read-only body
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read refusal: %v", err)
	}
	_, detail := problemDetail(t, body)
	return detail
}

// TestRegister_TwoServers starts one registration on each of two servers that share an empty
// database. The test holds the sign-up lock until both have found nothing against them and wait
// for the lock, so the database alone decides. Postgres grants the lock in the order the two
// asked for it: the earlier registration is accepted, and the later one is refused as one that
// arrives after it. In invite-only mode that answer is the same whatever the address; in open
// mode only a taken address is refused.
func TestRegister_TwoServers(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, mode string
		emails     [2]string
		wantStatus int
		wantDetail string
	}{
		{"invite-only, two addresses", "invite-only", [2]string{"early@two-servers.test", "late@two-servers.test"},
			http.StatusForbidden, registrationRefusal},
		{"invite-only, one address", "invite-only", [2]string{"same@two-servers.test", "Same@two-servers.test"},
			http.StatusForbidden, registrationRefusal},
		{"open, one address", "open", [2]string{"same@two-servers.test", "Same@two-servers.test"},
			http.StatusConflict, "email already registered"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
			db := testutil.NewTestDB(t)

			holder, err := db.DB().BeginTx(ctx, nil)
			if err != nil {
				t.Fatalf("begin lock holder: %v", err)
			}
			defer holder.Rollback() //nolint:errcheck // ends the holder when the test stops early
			if err := generated.New(holder).LockSignUp(ctx); err != nil {
				t.Fatalf("LockSignUp: %v", err)
			}

			var (
				resps    [2]*http.Response
				errs     [2]error
				finished [2]chan struct{}
			)
			for i, email := range tc.emails {
				_, ts := newRegisterServer(t, db, tc.mode)
				finished[i] = make(chan struct{})
				go func() {
					defer close(finished[i])
					resps[i], errs[i] = sendAuthed(ctx, ts, "", http.MethodPost, "/api/v1/auth/register", //nolint:bodyclose // closed below
						fmt.Sprintf(`{"email":%q,"password":"test-password-1234"}`, email))
				}()
				db.WaitForLockWaiters(t, ctx, "name: LockSignUp", i+1, finished[i])
			}
			if err := holder.Rollback(); err != nil {
				t.Fatalf("release the sign-up lock: %v", err)
			}
			for i := range finished {
				<-finished[i]
				if errs[i] != nil {
					t.Fatalf("registration %d: %v", i, errs[i])
				}
				defer resps[i].Body.Close() //nolint:errcheck // read-only body
			}

			if resps[0].StatusCode != http.StatusCreated {
				t.Errorf("earlier registration: status = %d, want 201", resps[0].StatusCode)
			}
			if resps[1].StatusCode != tc.wantStatus {
				t.Errorf("later registration: status = %d, want %d", resps[1].StatusCode, tc.wantStatus)
			} else if detail := refusalDetail(t, resps[1]); detail != tc.wantDetail {
				t.Errorf("later registration: detail = %q, want %q", detail, tc.wantDetail)
			}
			if n, err := db.CountUsers(ctx); err != nil || n != 1 {
				t.Errorf("CountUsers = %d, %v; want 1", n, err)
			}
		})
	}
}

// TestRegister_InviteOnlyRefusedBeforeHashing takes every Argon2 slot, so a registration that
// tries to hash a password answers 503. In invite-only mode with a user present, registration
// must refuse earlier, and in the same way whether or not the address has an account.
func TestRegister_InviteOnlyRefusedBeforeHashing(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	db := testutil.NewTestDB(t)
	srv, ts := newRegisterServer(t, db, "invite-only")
	const member = "member@before-hashing.test"
	db.MustCreateUser(t, ctx, member, "Member", "", 0)
	for srv.acquireArgon2() {
		defer srv.releaseArgon2()
	}

	for _, email := range []string{member, "stranger@before-hashing.test"} {
		resp := doAuthed(t, ctx, ts, "", http.MethodPost, "/api/v1/auth/register",
			fmt.Sprintf(`{"email":%q,"password":"test-password-1234"}`, email))
		detail := refusalDetail(t, resp)
		if resp.StatusCode != http.StatusForbidden || detail != registrationRefusal {
			t.Errorf("registration of %s: %d %q, want 403 %q", email, resp.StatusCode, detail, registrationRefusal)
		}
	}
}

// TestProviderSignUp_IdentityFails covers a sign-up through GitHub or Google whose provider
// identity cannot be written: it answers 500 and leaves no user and no org, so the person can
// try again and is still the installation's first user. Not parallel: it replaces the default
// logger to check the error the callback logs.
func TestProviderSignUp_IdentityFails(t *testing.T) {
	for _, provider := range signUpProviders {
		t.Run(provider.name, func(t *testing.T) {
			logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)
			ctx := t.Context()
			p := provider.setup(t)
			if _, err := p.db.Pool().Exec(ctx,
				"ALTER TABLE user_identities ADD CONSTRAINT test_refuse_identity CHECK (false)"); err != nil {
				t.Fatalf("add refusing constraint: %v", err)
			}

			resp := p.runFlow(t, newSignInClient(t))
			resp.Body.Close() //nolint:errcheck,gosec // G104
			if resp.StatusCode != http.StatusInternalServerError {
				t.Errorf("callback without its identity: status = %d, want 500", resp.StatusCode)
			}
			records := logs.JSONRecords(t, "level", "ERROR")
			if len(records) != 1 || records[0]["msg"] != provider.signUpError ||
				!strings.Contains(fmt.Sprint(records[0]["error"]), "test_refuse_identity") {
				t.Errorf("ERROR log records = %v, want one %q naming test_refuse_identity", records, provider.signUpError)
			}
			var users, orgs int
			if err := p.db.Pool().QueryRow(ctx,
				"SELECT (SELECT count(*) FROM users), (SELECT count(*) FROM organizations)").Scan(&users, &orgs); err != nil {
				t.Fatalf("count rows: %v", err)
			}
			if users != 0 || orgs != 0 {
				t.Errorf("rows left = %d users and %d orgs, want none", users, orgs)
			}

			if _, err := p.db.Pool().Exec(ctx, "ALTER TABLE user_identities DROP CONSTRAINT test_refuse_identity"); err != nil {
				t.Fatalf("drop refusing constraint: %v", err)
			}
			p.signIn(t, newSignInClient(t)).Body.Close() //nolint:errcheck,gosec // G104
			user, err := p.db.GetUserByProviderID(ctx, p.providerKey, p.providerUserID)
			if err != nil || user == nil {
				t.Fatalf("GetUserByProviderID = %v, %v; want the user of the second attempt", user, err)
			}
			if userOrgs, err := p.db.ListUserOrgs(ctx, user.ID); err != nil || len(userOrgs) != 1 {
				t.Errorf("ListUserOrgs = %+v, %v; want the first user's org", userOrgs, err)
			}
		})
	}
}

// TestProviderSignUp_IdentityTakenMeanwhile covers a callback that found no account for its
// provider identity while another transaction links that identity to a user with another
// address. The sign-up answers 409 and creates no second account, and the link stays.
func TestProviderSignUp_IdentityTakenMeanwhile(t *testing.T) {
	t.Parallel()
	for _, provider := range signUpProviders {
		t.Run(provider.name, func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
			p := provider.setup(t)
			holder, err := p.db.DB().BeginTx(ctx, nil)
			if err != nil {
				t.Fatalf("begin lock holder: %v", err)
			}
			defer holder.Rollback() //nolint:errcheck // ends the holder when the test stops early
			if err := generated.New(holder).LockSignUp(ctx); err != nil {
				t.Fatalf("LockSignUp: %v", err)
			}

			client := newSignInClient(t)
			req := p.callbackRequest(t, client)
			var (
				resp     *http.Response
				sendErr  error
				finished = make(chan struct{})
			)
			go func() {
				defer close(finished)
				resp, sendErr = client.Do(req) //nolint:bodyclose,gosec // closed below; G704 false positive: ts.URL is httptest.Server
			}()
			p.db.WaitForLockWait(t, ctx, "name: LockSignUp", finished)
			owner := p.newLinkedUser(t, "owner@identity-taken.test", "")
			if err := holder.Rollback(); err != nil {
				t.Fatalf("release the sign-up lock: %v", err)
			}

			<-finished
			if sendErr != nil {
				t.Fatalf("callback: %v", sendErr)
			}
			resp.Body.Close() //nolint:errcheck,gosec // G104
			if resp.StatusCode != http.StatusConflict {
				t.Errorf("callback: status = %d, want 409", resp.StatusCode)
			}
			if n, err := p.db.CountUsers(ctx); err != nil || n != 1 {
				t.Errorf("CountUsers = %d, %v; want 1", n, err)
			}
			linked, err := p.db.GetUserByProviderID(ctx, p.providerKey, p.providerUserID)
			if err != nil || linked == nil || linked.ID != owner.ID {
				t.Errorf("GetUserByProviderID = %+v, %v; want the user linked meanwhile, %s", linked, err, owner.ID)
			}
			var email string
			if err := p.db.Pool().QueryRow(ctx, "SELECT email FROM user_identities").Scan(&email); err != nil || email != owner.Email {
				t.Errorf("email of the identity = %q, %v; want %q", email, err, owner.Email)
			}
		})
	}
}

// TestProviderSignIn_UpdatesIdentityEmail signs in a user whose address at GitHub or Google
// has changed since the identity was linked. The identity gets the address the provider sends,
// and the account keeps its own.
func TestProviderSignIn_UpdatesIdentityEmail(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, providerEmail string
		setup               func(t *testing.T) *providerSignIn
	}{
		{"github", "ghuser@example.com", newGitHubSignIn},
		{"google", "guser@example.com", newGoogleSignIn},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p := tc.setup(t)
			user := p.newLinkedUser(t, "earlier@identity-email.test", "")
			p.signIn(t, newSignInClient(t)).Body.Close() //nolint:errcheck,gosec // G104

			var accountEmail, identityEmail string
			if err := p.db.Pool().QueryRow(t.Context(),
				"SELECT u.email, i.email FROM users u JOIN user_identities i ON i.user_id = u.id WHERE u.id = $1", user.ID).
				Scan(&accountEmail, &identityEmail); err != nil {
				t.Fatalf("read emails: %v", err)
			}
			if accountEmail != user.Email || identityEmail != tc.providerEmail {
				t.Errorf("email of the account = %q and of the identity = %q, want %q and %q",
					accountEmail, identityEmail, user.Email, tc.providerEmail)
			}
		})
	}
}
