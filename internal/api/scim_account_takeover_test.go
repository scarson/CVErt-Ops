// ABOUTME: End-to-end tests that an org's SCIM configuration cannot take over an account the org
// ABOUTME: does not wholly own, through the create, rename and password-reset path.
package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/scarson/cvert-ops/internal/auth"
	"github.com/scarson/cvert-ops/internal/config"
	"github.com/scarson/cvert-ops/internal/secure"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// takeoverEnv is a full server (SCIM, auth and mail) with an org whose SCIM configuration is
// enabled, used to drive the create, rename and reset path.
type takeoverEnv struct {
	db    *testutil.TestDB
	srv   *Server
	ts    *httptest.Server
	orgID uuid.UUID
	token string
}

func newTakeoverEnv(t *testing.T) *takeoverEnv {
	t.Helper()
	db := testutil.NewTestDB(t)
	smtp := testutil.SharedSMTP(t)
	cfg := &config.Config{ //nolint:exhaustruct // test: only the fields the path needs
		JWTSecret:               "takeover-secret-key-at-least-32-bytes",
		RegistrationMode:        "open",
		Argon2MaxConcurrent:     5,
		PasswordResetTokenTTL:   time.Hour,
		PasswordResetMaxPerHour: 5,
		MFAEmailOTPTTL:          10 * time.Minute,
		MFAEmailOTPMaxPerHour:   5,
		MFAChallengeMaxAttempts: 3,
		MFAPendingTokenTTL:      5 * time.Minute,
		SSOEncryptionKey:        testSSOEncryptionKey,
		SMTPHost:                smtp.Host,
		SMTPPort:                smtp.Port,
		SMTPFrom:                "test@example.com",
		ExternalURL:             "http://localhost:8080",
	}
	srv, err := NewServer(db.Store, cfg, ServerDeps{EventWriter: secure.NewEventWriter(db.Store)}) //nolint:exhaustruct
	require.NoError(t, err)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	t.Cleanup(srv.Close)

	ctx := context.Background()
	owner := db.MustCreateUser(t, ctx, "owner@provisioning-org.example.com", "Owner", "owner-hash", 1)
	org, err := db.CreateOrgWithOwner(ctx, "Provisioning Org", owner.ID)
	require.NoError(t, err)
	require.NoError(t, db.UpdateOrgTier(ctx, org.ID, "enterprise"))
	conn, err := db.CreateSSOConnection(ctx, org.ID, "IdP", "https://idp.example.com", "cid", []byte("enc"), nil, true)
	require.NoError(t, err)
	raw, hash, prefix, err := auth.GenerateSCIMToken()
	require.NoError(t, err)
	_, err = db.CreateSCIMConfig(ctx, org.ID, conn.ID, true, hash, prefix, "viewer")
	require.NoError(t, err)
	return &takeoverEnv{db: db, srv: srv, ts: ts, orgID: org.ID, token: raw}
}

func (e *takeoverEnv) scim(t *testing.T, method, path string, body any) *http.Response {
	t.Helper()
	var r *bytes.Reader
	if body != nil {
		b, err := json.Marshal(body)
		require.NoError(t, err)
		r = bytes.NewReader(b)
	} else {
		r = bytes.NewReader(nil)
	}
	url := fmt.Sprintf("%s/api/v1/orgs/%s/scim/v2%s", e.ts.URL, e.orgID, path)
	req, err := http.NewRequestWithContext(context.Background(), method, url, r)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+e.token)
	req.Header.Set("Content-Type", "application/scim+json")
	resp, err := e.ts.Client().Do(req) //nolint:gosec // G704: httptest URL
	require.NoError(t, err)
	return resp
}

// forgotPassword asks for a reset of the account with the email and waits for the mail, if one is
// sent. The server sends no mail for a later request.
func (e *takeoverEnv) forgotPassword(t *testing.T, email string) {
	t.Helper()
	body := fmt.Sprintf(`{"email":%q}`, email)
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, e.ts.URL+"/api/v1/auth/forgot-password", bytes.NewBufferString(body))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	resp, err := e.ts.Client().Do(req) //nolint:gosec // G704: httptest URL
	require.NoError(t, err)
	resp.Body.Close() //nolint:errcheck,gosec // G104
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.True(t, e.srv.background.stop(30*time.Second), "the mail is not sent in time")
}

// TestSCIMCannotTakeOverForeignAccount verifies that an org's SCIM configuration cannot reach an
// account the org does not own. A create that names the email of an account which is not a member
// is refused, nothing is linked or created, and the account keeps its address, so no SCIM request
// can point it at an address the identity provider controls and reset its password.
func TestSCIMCannotTakeOverForeignAccount(t *testing.T) {
	t.Parallel()
	for _, victimRole := range []string{"plain", "site-admin", "mfa"} {
		t.Run(victimRole, func(t *testing.T) {
			t.Parallel()
			env := newTakeoverEnv(t)
			ctx := context.Background()
			victimMbx := newMailbox(t)
			attackerMbx := newMailbox(t) // the address the provider would try to redirect the account to

			// A real person outside the org, with a password of their own. The first such account
			// on the instance is its site admin.
			if victimRole != "site-admin" {
				env.db.MustCreateUser(t, ctx, "someone-first@example.com", "First", "first-hash", 1)
				require.NoError(t, env.db.SetFirstSiteAdmin(ctx, mustUserID(t, env.db, ctx, "someone-first@example.com")))
			}
			victim := env.db.MustCreateUser(t, ctx, victimMbx.Address, "Victim", "victim-hash", 1)
			require.NoError(t, env.db.SetEmailVerified(ctx, victim.ID, victim.Email))
			if victimRole == "site-admin" {
				require.NoError(t, env.db.SetFirstSiteAdmin(ctx, victim.ID))
			}
			if victimRole == "mfa" {
				enrollTOTP(t, ctx, env.srv, victim.ID)
			}

			// Step 1: the provider tries to provision the outside account by its email.
			create := env.scim(t, http.MethodPost, "/Users", map[string]any{
				"schemas":    []string{"urn:ietf:params:scim:schemas:core:2.0:User"},
				"externalId": "ext-victim", "userName": victimMbx.Address, "active": true,
			})
			requireSCIMError(t, create, http.StatusConflict, "uniqueness", "invitation")
			_ = create.Body.Close()

			// The account joined no org and gained no identity link.
			member, err := env.db.GetOrgMemberFull(ctx, env.orgID, victim.ID)
			require.NoError(t, err)
			assert.Nil(t, member, "the foreign account must not become a member")
			identity, err := env.db.GetIdentityByProviderAndUser(ctx, scimProvider(scimConfigIDOf(t, env)), victim.ID)
			require.NoError(t, err)
			assert.Nil(t, identity, "no identity link is made")

			// Step 2: with no SCIM user for the account, no rename of it is possible. A PUT and a
			// PATCH addressed to its own user ID answer 404: it is not a member of this org.
			for _, m := range []string{http.MethodPut, http.MethodPatch} {
				body := map[string]any{"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:User"}, "userName": attackerMbx.Address, "active": true}
				if m == http.MethodPatch {
					body = map[string]any{"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:PatchOp"},
						"Operations": []map[string]any{{"op": "replace", "path": "userName", "value": attackerMbx.Address}}}
				}
				resp := env.scim(t, m, "/Users/"+victim.ID.String(), body)
				requireSCIMError(t, resp, http.StatusNotFound, "", "not found")
				_ = resp.Body.Close()
			}

			// The account still answers only to its own address.
			stored, err := env.db.GetUserByID(ctx, victim.ID)
			require.NoError(t, err)
			assert.Equal(t, victimMbx.Address, stored.Email)
			byAttacker, err := env.db.GetUserByEmail(ctx, attackerMbx.Address)
			require.NoError(t, err)
			assert.Nil(t, byAttacker, "the account is not reachable by the provider-chosen address")

			// Step 3: a reset for the provider-chosen address reaches no account, so it mails nothing.
			env.forgotPassword(t, attackerMbx.Address)
			assertNoMail(t, attackerMbx)
		})
	}
}

// TestSCIMCannotRenameOnceAccountGainsOwnCredentials verifies the wholly-managed boundary: an
// account the org's SCIM configuration created (passwordless, member of only this org) can have
// its email changed, but once the person gains a password of their own, the provider can no longer
// change the email, so it cannot be redirected to an address the provider controls.
func TestSCIMCannotRenameOnceAccountGainsOwnCredentials(t *testing.T) {
	t.Parallel()
	env := newTakeoverEnv(t)
	ctx := context.Background()
	managedMbx := newMailbox(t)
	attackerMbx := newMailbox(t)

	create := env.scim(t, http.MethodPost, "/Users", map[string]any{
		"schemas":    []string{"urn:ietf:params:scim:schemas:core:2.0:User"},
		"externalId": "ext-managed", "userName": managedMbx.Address, "displayName": "Managed", "active": true,
	})
	require.Equal(t, http.StatusCreated, create.StatusCode)
	var created SCIMUser
	require.NoError(t, json.NewDecoder(create.Body).Decode(&created))
	_ = create.Body.Close()
	userID := uuid.MustParse(created.ID)

	// While wholly managed, a rename within the provider's own addresses is allowed.
	rename := env.scim(t, http.MethodPut, "/Users/"+created.ID, map[string]any{
		"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:User"}, "userName": "renamed@managed.example.com", "active": true,
	})
	require.Equal(t, http.StatusOK, rename.StatusCode)
	_ = rename.Body.Close()

	// The person completes a sign-up and now holds a password of their own.
	_, err := env.db.UpdatePasswordHash(ctx, userID, 1, "self-chosen-hash", 1)
	require.NoError(t, err)

	// The provider can no longer change the email: a change is refused and the address held.
	for _, m := range []string{http.MethodPut, http.MethodPatch} {
		body := map[string]any{"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:User"}, "userName": attackerMbx.Address, "active": true}
		if m == http.MethodPatch {
			body = map[string]any{"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:PatchOp"},
				"Operations": []map[string]any{{"op": "replace", "path": "userName", "value": attackerMbx.Address}}}
		}
		resp := env.scim(t, m, "/Users/"+created.ID, body)
		requireSCIMError(t, resp, http.StatusBadRequest, "mutability", "managed")
		_ = resp.Body.Close()
	}
	stored, err := env.db.GetUserByID(ctx, userID)
	require.NoError(t, err)
	assert.Equal(t, "renamed@managed.example.com", stored.Email)
	byAttacker, err := env.db.GetUserByEmail(ctx, attackerMbx.Address)
	require.NoError(t, err)
	assert.Nil(t, byAttacker)
}

func mustUserID(t *testing.T, db *testutil.TestDB, ctx context.Context, email string) uuid.UUID {
	t.Helper()
	u, err := db.GetUserByEmail(ctx, email)
	require.NoError(t, err)
	require.NotNil(t, u)
	return u.ID
}

// scimConfigIDOf returns the SCIM configuration ID of the env's org.
func scimConfigIDOf(t *testing.T, env *takeoverEnv) uuid.UUID {
	t.Helper()
	cfg, err := env.db.GetSCIMConfig(context.Background(), env.orgID)
	require.NoError(t, err)
	require.NotNil(t, cfg)
	return cfg.ID
}

// assertNoMail requires that the mailbox holds no message.
func assertNoMail(t *testing.T, mbx testutil.Mailbox) {
	t.Helper()
	wantMail(t, mbx)
}
