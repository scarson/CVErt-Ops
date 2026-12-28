// ABOUTME: Integration tests of SignUpUser: which account is the installation's first, and what it gets.
// ABOUTME: Covers earlier users of every kind, concurrent sign-ups, and a sign-up that fails part-way.
package store_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/store"
	generated "github.com/scarson/cvert-ops/internal/store/generated"
	"github.com/scarson/cvert-ops/internal/testutil"
)

const signUpHash = "$argon2id$stub"

// signUp describes a sign-up with the password hash, or one without a password if hash is "".
func signUp(email, displayName, hash string) store.SignUp {
	version := 0
	if hash != "" {
		version = 1
	}
	return store.SignUp{Email: email, DisplayName: displayName, PasswordHash: hash, PasswordHashVersion: version}
}

// throughProvider returns s with the GitHub account providerUserID as its identity. GitHub has
// verified the address.
func throughProvider(s store.SignUp, providerUserID string) store.SignUp {
	s.Provider, s.ProviderUserID, s.EmailVerified = "github", providerUserID, true
	return s
}

// forFirstUserOnly returns s as invite-only mode signs a person up.
func forFirstUserOnly(s store.SignUp) store.SignUp {
	s.FirstUserOnly = true
	return s
}

// requireSiteAdmin requires want to be the only site admin, or nobody to be one if want
// is uuid.Nil.
func requireSiteAdmin(t *testing.T, ctx context.Context, s *testutil.TestDB, want uuid.UUID) {
	t.Helper()
	got := uuid.Nil
	if err := s.Pool().QueryRow(ctx,
		"SELECT COALESCE((SELECT id FROM users WHERE is_site_admin), $1)", uuid.Nil).Scan(&got); err != nil {
		t.Fatalf("read site admin: %v", err)
	}
	if got != want {
		t.Errorf("site admin = %v, want %v", got, want)
	}
}

// requireFirstUserOrg requires org to be named name and to have the user as its only
// member, as owner.
func requireFirstUserOrg(t *testing.T, ctx context.Context, s *testutil.TestDB, org *generated.Organization, name string, userID uuid.UUID) {
	t.Helper()
	if org == nil {
		t.Fatalf("org of the first user = nil, want %q", name)
	}
	if org.Name != name {
		t.Errorf("org name = %q, want %q", org.Name, name)
	}
	var members string
	if err := s.Pool().QueryRow(ctx,
		"SELECT COALESCE(string_agg(user_id::text || ' ' || role, ', '), '') FROM org_members WHERE org_id = $1", org.ID).Scan(&members); err != nil {
		t.Fatalf("read org members: %v", err)
	}
	if want := userID.String() + " owner"; members != want {
		t.Errorf("org members = %q, want %q", members, want)
	}
}

// requireIdentities requires want to be the "user provider account email" of the only provider
// identity, or no identity to exist if want is "".
func requireIdentities(t *testing.T, ctx context.Context, s *testutil.TestDB, want string) {
	t.Helper()
	var got string
	if err := s.Pool().QueryRow(ctx,
		"SELECT COALESCE(string_agg(concat_ws(' ', user_id, provider, provider_user_id, email), ', '), '') FROM user_identities").Scan(&got); err != nil {
		t.Fatalf("read provider identities: %v", err)
	}
	if got != want {
		t.Errorf("provider identities = %q, want %q", got, want)
	}
}

// TestSignUpUser_FirstUser covers the first two sign-ups of an installation, as the
// application's database role: the first owns an org and is site admin if it has a
// password, the second gets neither. A sign-up through a provider links its identity.
func TestSignUpUser_FirstUser(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, hash    string
		hashVersion   int
		firstUserOnly bool
		wantSiteAdmin bool
	}{
		{"with a password", signUpHash, 1, false, true},
		{"with a password, for the first user only", signUpHash, 1, true, true},
		{"through a provider", "", 0, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := testutil.NewTestDB(t)
			ctx := t.Context()

			params := signUp(" Alice@example.com ", "Alice", tc.hash)
			params.FirstUserOnly = tc.firstUserOnly
			if tc.hash == "" {
				params = throughProvider(params, "101")
			}
			first, org, err := s.AppStore.SignUpUser(ctx, params)
			if err != nil {
				t.Fatalf("SignUpUser(first): %v", err)
			}
			if first.Email != "Alice@example.com" || first.DisplayName != "Alice" ||
				first.PasswordHash.String != tc.hash || first.PasswordHash.Valid != (tc.hash != "") ||
				int(first.PasswordHashVersion) != tc.hashVersion {
				t.Errorf("first user = %+v, want the fields it signed up with", first)
			}
			// Only a provider says whether it verified the address.
			if wantVerified := tc.hash == ""; first.EmailVerified != wantVerified {
				t.Errorf("first user EmailVerified = %v, want %v", first.EmailVerified, wantVerified)
			}
			if first.IsSiteAdmin != tc.wantSiteAdmin {
				t.Errorf("first user IsSiteAdmin = %v, want %v", first.IsSiteAdmin, tc.wantSiteAdmin)
			}
			requireFirstUserOrg(t, ctx, s, org, "Alice's Organization", first.ID)
			wantIdentities := ""
			if tc.hash == "" {
				wantIdentities = first.ID.String() + " github 101 Alice@example.com"
			}
			requireIdentities(t, ctx, s, wantIdentities)
			wantAdmin := uuid.Nil
			if tc.wantSiteAdmin {
				wantAdmin = first.ID
			}
			requireSiteAdmin(t, ctx, s, wantAdmin)

			second, org, err := s.AppStore.SignUpUser(ctx, signUp("bob@example.com", "Bob", signUpHash))
			if err != nil {
				t.Fatalf("SignUpUser(second): %v", err)
			}
			if second.IsSiteAdmin || org != nil {
				t.Errorf("second user: IsSiteAdmin = %v, org = %+v; want false and none", second.IsSiteAdmin, org)
			}
			requireSiteAdmin(t, ctx, s, wantAdmin)
		})
	}
}

// TestSignUpUser_EarlierUserInAnyState covers what makes a sign-up not the first: any
// earlier user, however created and whatever has happened to it since, also when nobody
// holds the site admin role. A sign-up for the first user only is refused in all of them.
func TestSignUpUser_EarlierUserInAnyState(t *testing.T) {
	t.Parallel()
	signUpFirst := func(t *testing.T, s *testutil.TestDB) *generated.User {
		t.Helper()
		first, _, err := s.SignUpUser(t.Context(), signUp("first@example.com", "First", signUpHash))
		if err != nil {
			t.Fatalf("SignUpUser(first): %v", err)
		}
		if !first.IsSiteAdmin {
			t.Fatal("the first user is not site admin")
		}
		return first
	}
	exec := func(t *testing.T, s *testutil.TestDB, query string, args ...any) {
		t.Helper()
		if _, err := s.Pool().Exec(t.Context(), query, args...); err != nil {
			t.Fatalf("%s: %v", query, err)
		}
	}
	for _, tc := range []struct {
		name string
		// arrange prepares the installation and returns its site admin, or uuid.Nil.
		arrange func(t *testing.T, s *testutil.TestDB) uuid.UUID
	}{
		{"created by provisioning", func(t *testing.T, s *testutil.TestDB) uuid.UUID {
			// SCIM creates its users with CreateUser.
			s.MustCreateUser(t, t.Context(), "provisioned@example.com", "Provisioned", "", 0)
			return uuid.Nil
		}},
		{"disabled", func(t *testing.T, s *testutil.TestDB) uuid.UUID {
			first := signUpFirst(t, s)
			exec(t, s, "UPDATE users SET disabled_at = now() WHERE id = $1", first.ID)
			return first.ID
		}},
		{"site admin role cleared", func(t *testing.T, s *testutil.TestDB) uuid.UUID {
			signUpFirst(t, s)
			exec(t, s, "UPDATE users SET is_site_admin = false WHERE is_site_admin")
			return uuid.Nil
		}},
		{"site admin role moved", func(t *testing.T, s *testutil.TestDB) uuid.UUID {
			signUpFirst(t, s)
			other := s.MustCreateUser(t, t.Context(), "other@example.com", "Other", "", 0)
			exec(t, s, "UPDATE users SET is_site_admin = false WHERE is_site_admin")
			exec(t, s, "UPDATE users SET is_site_admin = true WHERE id = $1", other.ID)
			return other.ID
		}},
		{"first user deleted, another left", func(t *testing.T, s *testutil.TestDB) uuid.UUID {
			first := signUpFirst(t, s)
			s.MustCreateUser(t, t.Context(), "other@example.com", "Other", "", 0)
			exec(t, s, "DELETE FROM organizations")
			exec(t, s, "DELETE FROM users WHERE id = $1", first.ID)
			return uuid.Nil
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := testutil.NewTestDB(t)
			ctx := t.Context()
			siteAdmin := tc.arrange(t, s)
			requireSiteAdmin(t, ctx, s, siteAdmin)
			before, err := s.CountUsers(ctx)
			if err != nil {
				t.Fatalf("CountUsers: %v", err)
			}

			user, org, err := s.SignUpUser(ctx, forFirstUserOnly(signUp("refused@example.com", "Refused", signUpHash)))
			if !errors.Is(err, store.ErrUserExists) || user != nil || org != nil {
				t.Errorf("SignUpUser(first user only) = %+v, %+v, %v; want ErrUserExists alone", user, org, err)
			}
			if n, err := s.CountUsers(ctx); err != nil || n != before {
				t.Errorf("CountUsers after the refusal = %d, %v; want %d", n, err, before)
			}

			later, org, err := s.SignUpUser(ctx, signUp("later@example.com", "Later", signUpHash))
			if err != nil {
				t.Fatalf("SignUpUser(later): %v", err)
			}
			if later.IsSiteAdmin || org != nil {
				t.Errorf("later user: IsSiteAdmin = %v, org = %+v; want false and none", later.IsSiteAdmin, org)
			}
			requireSiteAdmin(t, ctx, s, siteAdmin)
		})
	}
}

// TestSignUpUser_ConcurrentFirst starts two sign-ups on an empty installation while the
// test holds the sign-up lock, so both are under way before either creates its user.
// Postgres grants the lock in the order the two asked for it: the earlier one is the
// first user and gets what a first user gets. The other succeeds as a later user, or is
// refused if both are for the first user only.
func TestSignUpUser_ConcurrentFirst(t *testing.T) {
	t.Parallel()
	const provider = ""
	for _, tc := range []struct {
		name          string
		hashes        [2]string
		firstUserOnly bool
		wantSiteAdmin bool
	}{
		{"two passwords", [2]string{signUpHash, signUpHash}, false, true},
		{"password then provider", [2]string{signUpHash, provider}, false, true},
		{"provider then password", [2]string{provider, signUpHash}, false, false},
		{"for the first user only", [2]string{signUpHash, signUpHash}, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := testutil.NewTestDB(t)
			ctx := t.Context()

			holder, err := s.DB().BeginTx(ctx, nil)
			if err != nil {
				t.Fatalf("begin lock holder: %v", err)
			}
			defer holder.Rollback() //nolint:errcheck // ends the holder when the test stops early
			if err := generated.New(holder).LockSignUp(ctx); err != nil {
				t.Fatalf("LockSignUp: %v", err)
			}

			var (
				users    [2]*generated.User
				orgs     [2]*generated.Organization
				errs     [2]error
				finished [2]chan struct{}
			)
			names := [2]string{"Early", "Late"}
			for i, hash := range tc.hashes {
				params := signUp(strings.ToLower(names[i])+"@example.com", names[i], hash)
				params.FirstUserOnly = tc.firstUserOnly
				finished[i] = make(chan struct{})
				go func() {
					defer close(finished[i])
					users[i], orgs[i], errs[i] = s.SignUpUser(ctx, params)
				}()
				s.WaitForLockWaiters(t, ctx, "name: LockSignUp", i+1, finished[i])
			}
			if err := holder.Rollback(); err != nil {
				t.Fatalf("release the sign-up lock: %v", err)
			}
			for i := range finished {
				<-finished[i]
			}
			if errs[0] != nil {
				t.Fatalf("SignUpUser(Early): %v", errs[0])
			}
			var wantLate error
			wantUsers := int64(2)
			if tc.firstUserOnly {
				wantLate, wantUsers = store.ErrUserExists, 1
			}
			if !errors.Is(errs[1], wantLate) {
				t.Fatalf("SignUpUser(Late) error = %v, want %v", errs[1], wantLate)
			}
			if n, err := s.CountUsers(ctx); err != nil || n != wantUsers {
				t.Errorf("CountUsers = %d, %v; want %d", n, err, wantUsers)
			}

			requireFirstUserOrg(t, ctx, s, orgs[0], "Early's Organization", users[0].ID)
			if orgs[1] != nil {
				t.Errorf("org of the second user = %+v, want none", orgs[1])
			}
			wantAdmin := uuid.Nil
			if tc.wantSiteAdmin {
				wantAdmin = users[0].ID
			}
			requireSiteAdmin(t, ctx, s, wantAdmin)
		})
	}
}

// TestSignUpUser_FailureLeavesNothing fails the first sign-up at its last write, the
// owner's membership. No user and no org may remain, so the next attempt, with the same
// address, is again the installation's first.
func TestSignUpUser_FailureLeavesNothing(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := t.Context()
	if _, err := s.Pool().Exec(ctx,
		"ALTER TABLE org_members ADD CONSTRAINT test_refuse_owner CHECK (role <> 'owner')"); err != nil {
		t.Fatalf("add refusing constraint: %v", err)
	}

	user, org, err := s.SignUpUser(ctx, signUp("first@example.com", "First", signUpHash))
	if err == nil || !strings.Contains(err.Error(), "test_refuse_owner") {
		t.Fatalf("SignUpUser error = %v, want one naming test_refuse_owner", err)
	}
	if user != nil || org != nil {
		t.Errorf("SignUpUser = %+v, %+v; want no user and no org", user, org)
	}
	var users, orgs int
	if err := s.Pool().QueryRow(ctx,
		"SELECT (SELECT count(*) FROM users), (SELECT count(*) FROM organizations)").Scan(&users, &orgs); err != nil {
		t.Fatalf("count rows: %v", err)
	}
	if users != 0 || orgs != 0 {
		t.Errorf("rows left = %d users and %d orgs, want none", users, orgs)
	}

	if _, err := s.Pool().Exec(ctx, "ALTER TABLE org_members DROP CONSTRAINT test_refuse_owner"); err != nil {
		t.Fatalf("drop refusing constraint: %v", err)
	}
	user, org, err = s.SignUpUser(ctx, signUp("first@example.com", "First", signUpHash))
	if err != nil {
		t.Fatalf("SignUpUser(again): %v", err)
	}
	requireFirstUserOrg(t, ctx, s, org, "First's Organization", user.ID)
	requireSiteAdmin(t, ctx, s, user.ID)
}

// TestSignUpUser_AddressTaken signs up with an address that another account has in another
// letter case. The error is the unique violation of the address, which callers answer as a
// conflict, and nothing is written. A sign-up for the first user only is refused because a
// user exists, so its error does not depend on the address.
func TestSignUpUser_AddressTaken(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := t.Context()
	first, _, err := s.SignUpUser(ctx, signUp("first@example.com", "First", signUpHash))
	if err != nil {
		t.Fatalf("SignUpUser(first): %v", err)
	}

	for _, tc := range []struct{ name, hash string }{{"with a password", signUpHash}, {"through a provider", ""}} {
		taken := signUp(" FIRST@Example.com", "Second", tc.hash)
		user, org, err := s.SignUpUser(ctx, taken)
		if err == nil || !strings.Contains(err.Error(), "users_email_lower_uq") || user != nil || org != nil {
			t.Errorf("%s: SignUpUser = %+v, %+v, %v; want only the violation of users_email_lower_uq", tc.name, user, org, err)
		}
		if _, _, err := s.SignUpUser(ctx, forFirstUserOnly(taken)); !errors.Is(err, store.ErrUserExists) {
			t.Errorf("%s: SignUpUser(first user only) error = %v, want ErrUserExists", tc.name, err)
		}
	}
	if n, err := s.CountUsers(ctx); err != nil || n != 1 {
		t.Errorf("CountUsers = %d, %v; want 1", n, err)
	}
	requireSiteAdmin(t, ctx, s, first.ID)
}

// TestSignUpUser_ProviderIdentityTaken signs up with a provider identity that is linked to
// another user. No account is created, and the link stays as it was.
func TestSignUpUser_ProviderIdentityTaken(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := t.Context()
	first, _, err := s.SignUpUser(ctx, throughProvider(signUp("first@example.com", "First", ""), "101"))
	if err != nil {
		t.Fatalf("SignUpUser(first): %v", err)
	}

	user, org, err := s.SignUpUser(ctx, throughProvider(signUp("second@example.com", "Second", ""), "101"))
	if !errors.Is(err, store.ErrProviderIdentityTaken) || user != nil || org != nil {
		t.Errorf("SignUpUser(second) = %+v, %+v, %v; want ErrProviderIdentityTaken alone", user, org, err)
	}
	if n, err := s.CountUsers(ctx); err != nil || n != 1 {
		t.Errorf("CountUsers = %d, %v; want 1", n, err)
	}
	requireIdentities(t, ctx, s, first.ID.String()+" github 101 first@example.com")
}
