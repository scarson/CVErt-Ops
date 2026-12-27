// ABOUTME: Tests of which provider user IDs the store links to users and looks users up by.
// ABOUTME: Covers every store method that takes one, against a real database.
package store_test

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// refusedProviderUserIDs are the IDs that identify no one at the provider "github".
var refusedProviderUserIDs = map[string]string{
	"empty":           "",
	"spaces":          " \t\n",
	"no-break spaces": "\u00a0",
	"too long":        strings.Repeat("é", 256),
	"NUL":             "12\x0034",
	"not UTF-8":       "12\xff34",
	"GitHub's zero":   "0",
}

func TestCheckProviderUserID(t *testing.T) {
	t.Parallel()
	for name, id := range refusedProviderUserIDs {
		if err := store.CheckProviderUserID("github", id); !errors.Is(err, store.ErrProviderUserIDInvalid) {
			t.Errorf("%s: CheckProviderUserID = %v, want ErrProviderUserIDInvalid", name, err)
		}
	}
	for _, c := range []struct{ provider, id string }{
		{"github", "1"},
		{"github", "9223372036854775807"},
		{"google", "109876543210987654321"},
		// Zero is GitHub's only: another provider may number its users from it.
		{"oidc:0b6a3a37-6c39-4c2e-8f2b-0d2f2f7e8a10", "0"},
		{"scim:0b6a3a37-6c39-4c2e-8f2b-0d2f2f7e8a10", strings.Repeat("é", 255)},
		{"google", " a b "},
	} {
		if err := store.CheckProviderUserID(c.provider, c.id); err != nil {
			t.Errorf("CheckProviderUserID(%q, %q) = %v, want nil", c.provider, c.id, err)
		}
	}
}

// TestProviderUserID_RefusedEverywhere calls each store method that links an identity or looks
// a user up by one with an ID that identifies no one. Rows with such IDs are in the database,
// so a method that only searches would find them.
func TestProviderUserID_RefusedEverywhere(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := t.Context()
	const issuer = "https://idp.example.com"
	orgID, connID, userID := newLinkTarget(t, ctx, db, issuer)
	db.MustCreateOrgMember(t, ctx, orgID, userID, "member")
	ssoProvider := store.SSOIdentityProvider(connID)
	for _, row := range []struct{ provider, id string }{{"github", ""}, {"github", "0"}, {ssoProvider, ""}, {testSCIMProvider, ""}} {
		if _, err := db.Pool().Exec(ctx,
			"INSERT INTO user_identities (user_id, provider, provider_user_id, email) VALUES ($1, $2, $3, 'kept@example.com')",
			userID, row.provider, row.id); err != nil {
			t.Fatalf("insert identity: %v", err)
		}
	}

	refused := func(t *testing.T, method string, err error) {
		t.Helper()
		if !errors.Is(err, store.ErrProviderUserIDInvalid) {
			t.Errorf("%s = %v, want ErrProviderUserIDInvalid", method, err)
		}
	}
	for name, id := range refusedProviderUserIDs {
		t.Run(name, func(t *testing.T) {
			refused(t, "UpsertUserIdentity", db.AppStore.UpsertUserIdentity(ctx, userID, "github", id, "changed@example.com"))
			user, err := db.AppStore.GetUserByProviderID(ctx, "github", id)
			refused(t, "GetUserByProviderID", err)
			if user != nil {
				t.Errorf("GetUserByProviderID found %s", user.Email)
			}
			_, _, err = db.AppStore.SignUpUser(ctx, store.SignUp{Email: "sign-up@example.com", DisplayName: "Sign-up", Provider: "github", ProviderUserID: id})
			refused(t, "SignUpUser", err)
			if id == "0" {
				return // an SSO subject may be 0
			}
			refused(t, "LinkSSOIdentity", db.AppStore.LinkSSOIdentity(ctx, connID, issuer, userID, id, "changed@example.com"))
			_, err = db.AppStore.LinkSCIMUser(ctx, orgID, testSCIMProvider, id, "sso-link@example.com", true)
			refused(t, "LinkSCIMUser", err)
			_, err = db.AppStore.CreateSCIMUser(ctx, orgID, -1, testSCIMProvider, id, "created@example.com", "Created", "viewer", true)
			refused(t, "CreateSCIMUser", err)
			_, err = db.AppStore.UpdateSCIMUser(ctx, orgID, testSCIMProvider, userID, store.SCIMUserUpdate{ExternalID: &id})
			refused(t, "UpdateSCIMUser", err)
			user, err = db.AppStore.GetUserBySSOIdentity(ctx, connID, issuer, id)
			refused(t, "GetUserBySSOIdentity", err)
			if user != nil {
				t.Errorf("GetUserBySSOIdentity found %s", user.Email)
			}
		})
	}

	var identities, kept, users int
	if err := db.Pool().QueryRow(ctx,
		"SELECT count(*), count(*) FILTER (WHERE email = 'kept@example.com'), (SELECT count(*) FROM users) FROM user_identities",
	).Scan(&identities, &kept, &users); err != nil {
		t.Fatalf("count rows: %v", err)
	}
	if identities != 4 || kept != 4 || users != 1 {
		t.Errorf("rows = %d identities, %d unchanged, %d users; want 4, 4, 1", identities, kept, users)
	}
}

// TestProviderUserID_ComparedExactly links one user to each of several IDs that look alike. Every
// ID finds its own user, through each method that looks one up.
func TestProviderUserID_ComparedExactly(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := t.Context()
	const issuer = "https://idp.example.com"
	orgID, connID, _ := newLinkTarget(t, ctx, db, issuer)
	// The last two are the same letter, composed and decomposed.
	ids := []string{"abc7", "ABC7", " abc7", "abc7 ", "abc7\n", "abc07", "+7", "7", "07", "\u00e9", "e\u0301"}
	users := make(map[string]uuid.UUID)
	for i, id := range ids {
		user, _, err := db.AppStore.SignUpUser(ctx, store.SignUp{Email: fmt.Sprintf("user%d@example.com", i), DisplayName: "User", Provider: "google", ProviderUserID: id})
		if err != nil {
			t.Fatalf("SignUpUser(%q): %v", id, err)
		}
		users[id] = user.ID
		db.MustCreateOrgMember(t, ctx, orgID, user.ID, "member")
		if err := db.AppStore.UpsertUserIdentity(ctx, user.ID, "scim:x", id, "user@example.com"); err != nil {
			t.Fatalf("UpsertUserIdentity(%q): %v", id, err)
		}
		if err := db.AppStore.LinkSSOIdentity(ctx, connID, issuer, user.ID, id, "user@example.com"); err != nil {
			t.Fatalf("LinkSSOIdentity(%q): %v", id, err)
		}
	}
	for _, id := range ids {
		for _, provider := range []string{"google", "scim:x"} {
			if user, err := db.AppStore.GetUserByProviderID(ctx, provider, id); err != nil || user == nil || user.ID != users[id] {
				t.Errorf("GetUserByProviderID(%q, %q) = %+v, %v; want its own user", provider, id, user, err)
			}
		}
		if user, err := db.AppStore.GetUserBySSOIdentity(ctx, connID, issuer, id); err != nil || user == nil || user.ID != users[id] {
			t.Errorf("GetUserBySSOIdentity(%q) = %+v, %v; want its own user", id, user, err)
		}
	}
}

// TestSignUpUser_OrgNameLength covers the first user's organization, named after the user: its
// name keeps to the limit of a name when the display name has the full length.
func TestSignUpUser_OrgNameLength(t *testing.T) {
	t.Parallel()
	const suffix = "'s Organization"
	for name, c := range map[string]struct{ displayName, want string }{
		"fits exactly": {strings.Repeat("é", 240), strings.Repeat("é", 240) + suffix},
		"cut":          {strings.Repeat("é", 255), strings.Repeat("é", 240) + suffix},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			db := testutil.NewTestDB(t)
			user, org, err := db.AppStore.SignUpUser(t.Context(), store.SignUp{Email: "a@example.com", DisplayName: c.displayName})
			if err != nil {
				t.Fatalf("SignUpUser: %v", err)
			}
			if user.DisplayName != c.displayName || org.Name != c.want {
				t.Errorf("user name of %d bytes, org name of %d; want %d and %d", len(user.DisplayName), len(org.Name), len(c.displayName), len(c.want))
			}
		})
	}
}

func TestTruncateName(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct{ in, want string }{
		"empty":        {"", ""},
		"at the limit": {strings.Repeat("x", 255), strings.Repeat("x", 255)},
		"over it":      {strings.Repeat("x", 256), strings.Repeat("x", 255)},
		"wide":         {strings.Repeat("🙂", 300), strings.Repeat("🙂", 255)},
		"mixed":        {"a" + strings.Repeat("é", 300), "a" + strings.Repeat("é", 254)},
	} {
		if got := store.TruncateName(c.in); got != c.want {
			t.Errorf("%s: TruncateName gives %d bytes, want %d", name, len(got), len(c.want))
		}
	}
}
