// ABOUTME: Integration tests of SignUpUser: which account is the installation's first, and what it gets.
// ABOUTME: Covers earlier users of every kind, concurrent sign-ups, and a sign-up that fails part-way.
package store_test

import (
	"context"
	"strings"
	"testing"

	"github.com/google/uuid"

	generated "github.com/scarson/cvert-ops/internal/store/generated"
	"github.com/scarson/cvert-ops/internal/testutil"
)

const signUpHash = "$argon2id$stub"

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

// TestSignUpUser_FirstUser covers the first two sign-ups of an installation, as the
// application's database role: the first owns an org and is site admin if it has a
// password, the second gets neither.
func TestSignUpUser_FirstUser(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, hash    string
		hashVersion   int
		wantSiteAdmin bool
	}{
		{"with a password", signUpHash, 1, true},
		{"through a provider", "", 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := testutil.NewTestDB(t)
			ctx := t.Context()

			first, org, err := s.AppStore.SignUpUser(ctx, " Alice@example.com ", "Alice", tc.hash, tc.hashVersion)
			if err != nil {
				t.Fatalf("SignUpUser(first): %v", err)
			}
			if first.Email != "Alice@example.com" || first.DisplayName != "Alice" ||
				first.PasswordHash.String != tc.hash || first.PasswordHash.Valid != (tc.hash != "") ||
				int(first.PasswordHashVersion) != tc.hashVersion {
				t.Errorf("first user = %+v, want the fields it signed up with", first)
			}
			if first.IsSiteAdmin != tc.wantSiteAdmin {
				t.Errorf("first user IsSiteAdmin = %v, want %v", first.IsSiteAdmin, tc.wantSiteAdmin)
			}
			requireFirstUserOrg(t, ctx, s, org, "Alice's Organization", first.ID)
			wantAdmin := uuid.Nil
			if tc.wantSiteAdmin {
				wantAdmin = first.ID
			}
			requireSiteAdmin(t, ctx, s, wantAdmin)

			second, org, err := s.AppStore.SignUpUser(ctx, "bob@example.com", "Bob", signUpHash, 1)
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
// holds the site admin role.
func TestSignUpUser_EarlierUserInAnyState(t *testing.T) {
	t.Parallel()
	signUpFirst := func(t *testing.T, s *testutil.TestDB) *generated.User {
		t.Helper()
		first, _, err := s.SignUpUser(t.Context(), "first@example.com", "First", signUpHash, 1)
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

			later, org, err := s.SignUpUser(ctx, "later@example.com", "Later", signUpHash, 1)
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
// first user and gets what a first user gets, and the other succeeds as a later user.
func TestSignUpUser_ConcurrentFirst(t *testing.T) {
	t.Parallel()
	const provider = ""
	for _, tc := range []struct {
		name          string
		hashes        [2]string
		wantSiteAdmin bool
	}{
		{"two passwords", [2]string{signUpHash, signUpHash}, true},
		{"password then provider", [2]string{signUpHash, provider}, true},
		{"provider then password", [2]string{provider, signUpHash}, false},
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
				finished[i] = make(chan struct{})
				go func() {
					defer close(finished[i])
					users[i], orgs[i], errs[i] = s.SignUpUser(ctx, strings.ToLower(names[i])+"@example.com", names[i], hash, 1)
				}()
				s.WaitForLockWaiters(t, ctx, "name: LockSignUp", i+1, finished[i])
			}
			if err := holder.Rollback(); err != nil {
				t.Fatalf("release the sign-up lock: %v", err)
			}
			for i := range finished {
				<-finished[i]
				if errs[i] != nil {
					t.Fatalf("SignUpUser(%s): %v", names[i], errs[i])
				}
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

	user, org, err := s.SignUpUser(ctx, "first@example.com", "First", signUpHash, 1)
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
	user, org, err = s.SignUpUser(ctx, "first@example.com", "First", signUpHash, 1)
	if err != nil {
		t.Fatalf("SignUpUser(again): %v", err)
	}
	requireFirstUserOrg(t, ctx, s, org, "First's Organization", user.ID)
	requireSiteAdmin(t, ctx, s, user.ID)
}
