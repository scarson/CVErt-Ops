// ABOUTME: Integration tests that an org keeps an active owner when memberships are removed or deactivated.
// ABOUTME: Covers which owners count, changes that wait for one another, and many changes at once.
package store_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"sync"
	"testing"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// takeAway is a store method that ends a member's access to the org.
type takeAway struct {
	name string
	run  func(ctx context.Context, s *store.Store, orgID, userID uuid.UUID) error
}

// ownerTakeAways are the methods that may take an owner away.
var ownerTakeAways = []takeAway{
	{"remove", func(ctx context.Context, s *store.Store, orgID, userID uuid.UUID) error {
		return s.RemoveOrgMember(ctx, orgID, userID)
	}},
	{"deactivate", func(ctx context.Context, s *store.Store, orgID, userID uuid.UUID) error {
		return s.DeactivateOrgMember(ctx, orgID, userID)
	}},
}

// belowOwnerTakeAways are the methods for a caller who may not take an owner away.
var belowOwnerTakeAways = []takeAway{
	{"remove", func(ctx context.Context, s *store.Store, orgID, userID uuid.UUID) error {
		return s.RemoveOrgMemberBelowOwner(ctx, orgID, userID)
	}},
	{"deactivate", func(ctx context.Context, s *store.Store, orgID, userID uuid.UUID) error {
		return s.DeactivateOrgMemberBelowOwner(ctx, orgID, userID)
	}},
}

// ownerOrg creates an org with n active owners and returns their user IDs, in ID order.
func ownerOrg(t *testing.T, s *testutil.TestDB, n int) (orgID uuid.UUID, owners []uuid.UUID) {
	t.Helper()
	return ownerOrgOf(t, s, "owners", n)
}

// ownerOrgOf is ownerOrg for a test with several orgs, whose names differ.
func ownerOrgOf(t *testing.T, s *testutil.TestDB, name string, n int) (orgID uuid.UUID, owners []uuid.UUID) {
	t.Helper()
	ctx := context.Background()
	org := s.MustCreateOrg(t, ctx, name)
	for i := range n {
		user := s.MustCreateUser(t, ctx, fmt.Sprintf("%s-%d@example.com", name, i), "Owner", "", 0)
		s.MustCreateOrgMember(t, ctx, org.ID, user.ID, "owner")
		owners = append(owners, user.ID)
	}
	slices.SortFunc(owners, func(a, b uuid.UUID) int { return bytes.Compare(a[:], b[:]) })
	return org.ID, owners
}

// membership returns the member's role and whether the membership is active, or "" if the
// user is not a member.
func membership(t *testing.T, s *testutil.TestDB, orgID, userID uuid.UUID) (role string, active bool) {
	t.Helper()
	member, err := s.GetOrgMemberFull(context.Background(), orgID, userID)
	if err != nil {
		t.Fatalf("GetOrgMemberFull: %v", err)
	}
	if member == nil {
		return "", false
	}
	return member.Role, !member.DeactivatedAt.Valid
}

func requireActiveOwner(t *testing.T, s *testutil.TestDB, orgID, userID uuid.UUID) {
	t.Helper()
	if role, active := membership(t, s, orgID, userID); role != "owner" || !active {
		t.Errorf("membership = role %q, active %v, want an active owner", role, active)
	}
}

// TestTakeAwayOwner_NeedsAnotherActiveOwner checks which other owners let an owner go: only
// one whose membership is active and whose account is enabled.
func TestTakeAwayOwner_NeedsAnotherActiveOwner(t *testing.T) {
	t.Parallel()
	others := []struct {
		name  string
		setUp func(t *testing.T, s *testutil.TestDB, orgID, other uuid.UUID)
		want  error
	}{
		{"active", func(*testing.T, *testutil.TestDB, uuid.UUID, uuid.UUID) {}, nil},
		{"admin", func(t *testing.T, s *testutil.TestDB, orgID, other uuid.UUID) {
			mustExecDB(t, s, `UPDATE org_members SET role = 'admin' WHERE org_id = $1 AND user_id = $2`, orgID, other)
		}, store.ErrSoleOwner},
		{"deactivated", func(t *testing.T, s *testutil.TestDB, orgID, other uuid.UUID) {
			if err := s.DeactivateOrgMember(context.Background(), orgID, other); err != nil {
				t.Fatalf("deactivate the other owner: %v", err)
			}
		}, store.ErrSoleOwner},
		{"reactivated", func(t *testing.T, s *testutil.TestDB, orgID, other uuid.UUID) {
			if err := s.DeactivateOrgMember(context.Background(), orgID, other); err != nil {
				t.Fatalf("deactivate the other owner: %v", err)
			}
			if err := s.ReactivateOrgMember(context.Background(), orgID, other); err != nil {
				t.Fatalf("reactivate the other owner: %v", err)
			}
		}, nil},
		{"disabled account", func(t *testing.T, s *testutil.TestDB, _, other uuid.UUID) {
			if _, err := s.AdminDisableUser(context.Background(), other); err != nil {
				t.Fatalf("disable the other owner: %v", err)
			}
		}, store.ErrSoleOwner},
		{"enabled again", func(t *testing.T, s *testutil.TestDB, _, other uuid.UUID) {
			if _, err := s.AdminDisableUser(context.Background(), other); err != nil {
				t.Fatalf("disable the other owner: %v", err)
			}
			if _, err := s.AdminEnableUser(context.Background(), other); err != nil {
				t.Fatalf("enable the other owner: %v", err)
			}
		}, nil},
		{"of another org", func(t *testing.T, s *testutil.TestDB, orgID, other uuid.UUID) {
			mustExecDB(t, s, `DELETE FROM org_members WHERE org_id = $1 AND user_id = $2`, orgID, other)
			s.MustCreateOrgMember(t, context.Background(), s.MustCreateOrg(t, context.Background(), "Other").ID, other, "owner")
		}, store.ErrSoleOwner},
	}
	for _, change := range ownerTakeAways {
		for _, other := range others {
			t.Run(change.name+"/"+other.name, func(t *testing.T) {
				t.Parallel()
				s := testutil.NewTestDB(t)
				ctx := context.Background()
				orgID, owners := ownerOrg(t, s, 2)
				group := s.MustCreateGroup(t, ctx, orgID, "Team", "")
				if _, _, err := s.AddGroupMember(ctx, orgID, group.ID, owners[0]); err != nil {
					t.Fatalf("AddGroupMember: %v", err)
				}
				other.setUp(t, s, orgID, owners[1])

				err := change.run(ctx, s.AppStore, orgID, owners[0])
				if !errors.Is(err, other.want) {
					t.Fatalf("%s an owner = %v, want %v", change.name, err, other.want)
				}
				if other.want == nil {
					if _, active := membership(t, s, orgID, owners[0]); active {
						t.Error("the owner is still an active member")
					}
					return
				}
				requireActiveOwner(t, s, orgID, owners[0])
				if got := countUserRows(t, s, countGroupRowsSQL, orgID, owners[0]); got != 1 {
					t.Errorf("group rows after a refusal = %d, want 1", got)
				}
			})
		}
	}
}

// TestTakeAwayOwner_WhoDoesNotCount lets an owner go who is not an active owner themselves,
// as long as another one is.
func TestTakeAwayOwner_WhoDoesNotCount(t *testing.T) {
	t.Parallel()
	for _, change := range ownerTakeAways {
		t.Run(change.name, func(t *testing.T) {
			t.Parallel()
			s := testutil.NewTestDB(t)
			ctx := context.Background()
			orgID, owners := ownerOrg(t, s, 2)
			if _, err := s.AdminDisableUser(ctx, owners[0]); err != nil {
				t.Fatalf("AdminDisableUser: %v", err)
			}
			if err := change.run(ctx, s.AppStore, orgID, owners[0]); err != nil {
				t.Errorf("%s an owner whose account is disabled: %v", change.name, err)
			}
			requireActiveOwner(t, s, orgID, owners[1])
		})
	}
}

// TestTakeAwayOwner_CountsOwnersOfTheOrg refuses to take an org's only owner away beside another
// org's owner on a connection that row level security does not apply to.
func TestTakeAwayOwner_CountsOwnersOfTheOrg(t *testing.T) {
	t.Parallel()
	for _, change := range ownerTakeAways {
		t.Run(change.name, func(t *testing.T) {
			t.Parallel()
			s := testutil.NewTestDB(t)
			orgID, owners := ownerOrgOf(t, s, "one", 1)
			ownerOrgOf(t, s, "other", 1)
			if err := change.run(context.Background(), s.Store, orgID, owners[0]); !errors.Is(err, store.ErrSoleOwner) {
				t.Errorf("%s the only owner = %v, want ErrSoleOwner", change.name, err)
			}
			requireActiveOwner(t, s, orgID, owners[0])
		})
	}
}

// TestTakeAwayBelowOwner refuses an owner, also one of several, and takes anyone else away.
func TestTakeAwayBelowOwner(t *testing.T) {
	t.Parallel()
	for _, change := range belowOwnerTakeAways {
		t.Run(change.name, func(t *testing.T) {
			t.Parallel()
			s := testutil.NewTestDB(t)
			ctx := context.Background()
			orgID, owners := ownerOrg(t, s, 2)
			admin := s.MustCreateUser(t, ctx, "admin@example.com", "Admin", "", 0)
			s.MustCreateOrgMember(t, ctx, orgID, admin.ID, "admin")

			if err := change.run(ctx, s.AppStore, orgID, owners[0]); !errors.Is(err, store.ErrMemberIsOwner) {
				t.Errorf("%s an owner = %v, want ErrMemberIsOwner", change.name, err)
			}
			requireActiveOwner(t, s, orgID, owners[0])
			if err := change.run(ctx, s.AppStore, orgID, admin.ID); err != nil {
				t.Errorf("%s an admin: %v", change.name, err)
			}
			if _, active := membership(t, s, orgID, admin.ID); active {
				t.Error("the admin is still an active member")
			}
		})
	}
}

// TestUpdateOrgMemberRole_KeepsOwner refuses to change the role of an owner, also of one who
// becomes an owner while the change waits.
func TestUpdateOrgMemberRole_KeepsOwner(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	orgID, owners := ownerOrg(t, s, 2)
	if err := s.AppStore.UpdateOrgMemberRole(ctx, orgID, owners[0], "viewer"); !errors.Is(err, store.ErrMemberIsOwner) {
		t.Errorf("change an owner's role = %v, want ErrMemberIsOwner", err)
	}
	requireActiveOwner(t, s, orgID, owners[0])

	admin := s.MustCreateUser(t, ctx, "admin@example.com", "Admin", "", 0)
	s.MustCreateOrgMember(t, ctx, orgID, admin.ID, "admin")
	err := runWhilePromoting(t, s, orgID, admin.ID, "GetOrgMemberForSCIMRole", func() error {
		return s.AppStore.UpdateOrgMemberRole(ctx, orgID, admin.ID, "viewer")
	})
	if !errors.Is(err, store.ErrMemberIsOwner) {
		t.Errorf("change the role of a member who becomes an owner = %v, want ErrMemberIsOwner", err)
	}
	requireActiveOwner(t, s, orgID, admin.ID)
}

// runWhilePromoting runs change while a transaction makes the member an owner, commits that
// once change waits for it in the named query, and returns what change returns.
func runWhilePromoting(t *testing.T, s *testutil.TestDB, orgID, userID uuid.UUID, query string, change func() error) error {
	t.Helper()
	promotion := mustBegin(t, s.DB())
	mustExec(t, promotion, `UPDATE org_members SET role = 'owner' WHERE org_id = $1 AND user_id = $2`, orgID, userID)
	finished := make(chan struct{})
	result := make(chan error, 1)
	go func() {
		defer close(finished)
		result <- change()
	}()
	s.WaitForLockWait(t, context.Background(), query, finished)
	mustCommit(t, promotion)
	return <-result
}

// TestTakeAway_MemberPromotedMeanwhile treats a member who becomes an owner while the change
// waits as the owner they are when it goes on.
func TestTakeAway_MemberPromotedMeanwhile(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		changes []takeAway
		want    error
	}{
		{"by an owner", ownerTakeAways, store.ErrSoleOwner},
		{"by someone below owner", belowOwnerTakeAways, store.ErrMemberIsOwner},
	}
	for _, tc := range cases {
		for _, change := range tc.changes {
			t.Run(tc.name+"/"+change.name, func(t *testing.T) {
				t.Parallel()
				s := testutil.NewTestDB(t)
				ctx := context.Background()
				org := s.MustCreateOrg(t, ctx, "Promotion")
				admin := s.MustCreateUser(t, ctx, "admin@example.com", "Admin", "", 0)
				s.MustCreateOrgMember(t, ctx, org.ID, admin.ID, "admin")
				err := runWhilePromoting(t, s, org.ID, admin.ID, "LockMemberAndActiveOwners", func() error {
					return change.run(ctx, s.AppStore, org.ID, admin.ID)
				})
				if !errors.Is(err, tc.want) {
					t.Errorf("%s = %v, want %v", change.name, err, tc.want)
				}
				requireActiveOwner(t, s, org.ID, admin.ID)
			})
		}
	}
}

// TestTakeAwayOwner_WaitsForOther makes one owner's change wait while the other's is in
// progress, whichever of the two has the smaller ID, and decide by how that one ended.
func TestTakeAwayOwner_WaitsForOther(t *testing.T) {
	t.Parallel()
	inProgress := map[string]string{
		"removal":        `DELETE FROM org_members WHERE org_id = $1 AND user_id = $2`,
		"deactivation":   `UPDATE org_members SET deactivated_at = now() WHERE org_id = $1 AND user_id = $2`,
		"change of role": `UPDATE org_members SET role = 'admin' WHERE org_id = $1 AND user_id = $2`,
	}
	for _, change := range ownerTakeAways {
		for name, statement := range inProgress {
			for _, commits := range []bool{true, false} {
				t.Run(fmt.Sprintf("%s/%s/commits=%v", change.name, name, commits), func(t *testing.T) {
					t.Parallel()
					s := testutil.NewTestDB(t)
					ctx := context.Background()
					for first := range 2 {
						orgID, owners := ownerOrgOf(t, s, fmt.Sprintf("order-%d", first), 2)
						leaving, staying := owners[first], owners[1-first]
						other := mustBegin(t, s.DB())
						mustExec(t, other, statement, orgID, leaving)
						finished := make(chan struct{})
						result := make(chan error, 1)
						go func() {
							defer close(finished)
							result <- change.run(ctx, s.AppStore, orgID, staying)
						}()
						s.WaitForLockWait(t, ctx, "LockMemberAndActiveOwners", finished)
						if commits {
							mustCommit(t, other)
							if err := <-result; !errors.Is(err, store.ErrSoleOwner) {
								t.Errorf("order %d: %s = %v, want ErrSoleOwner", first, change.name, err)
							}
							requireActiveOwner(t, s, orgID, staying)
							continue
						}
						if err := other.Rollback(); err != nil {
							t.Fatalf("rollback: %v", err)
						}
						if err := <-result; err != nil {
							t.Errorf("order %d: %s after the other ended without a change: %v", first, change.name, err)
						}
						requireActiveOwner(t, s, orgID, leaving)
					}
				})
			}
		}
	}
}

// TestTakeAwayOwner_ReliesOnHeldOwner does not count an owner who is reactivated while the
// change waits: it does not hold that membership, so another change could take it away as well.
func TestTakeAwayOwner_ReliesOnHeldOwner(t *testing.T) {
	t.Parallel()
	for _, change := range ownerTakeAways {
		t.Run(change.name, func(t *testing.T) {
			t.Parallel()
			s := testutil.NewTestDB(t)
			ctx := context.Background()
			orgID, owners := ownerOrg(t, s, 2)
			if err := s.DeactivateOrgMember(ctx, orgID, owners[1]); err != nil {
				t.Fatalf("DeactivateOrgMember: %v", err)
			}
			holder := mustBegin(t, s.DB())
			mustExec(t, holder, `SELECT 1 FROM org_members WHERE org_id = $1 AND user_id = $2 FOR UPDATE`, orgID, owners[0])
			finished := make(chan struct{})
			result := make(chan error, 1)
			go func() {
				defer close(finished)
				result <- change.run(ctx, s.AppStore, orgID, owners[0])
			}()
			s.WaitForLockWait(t, ctx, "LockMemberAndActiveOwners", finished)
			if err := s.ReactivateOrgMember(ctx, orgID, owners[1]); err != nil {
				t.Fatalf("ReactivateOrgMember: %v", err)
			}
			mustCommit(t, holder)
			if err := <-result; !errors.Is(err, store.ErrSoleOwner) {
				t.Errorf("%s = %v, want ErrSoleOwner", change.name, err)
			}
			if err := change.run(ctx, s.AppStore, orgID, owners[0]); err != nil {
				t.Errorf("%s again: %v", change.name, err)
			}
		})
	}
}

// TestTakeAwayOwner_LocksInUserIDOrder checks that a change which waits for the membership of
// the owner with the smallest ID holds none of the others, whichever was created first. Every
// transaction that locks several memberships takes them in this order (scim_roles.go).
func TestTakeAwayOwner_LocksInUserIDOrder(t *testing.T) {
	t.Parallel()
	for _, change := range ownerTakeAways {
		t.Run(change.name, func(t *testing.T) {
			t.Parallel()
			s := testutil.NewTestDB(t)
			ctx := context.Background()
			org := s.MustCreateOrg(t, ctx, "Order")
			users := make([]uuid.UUID, 0, 3)
			for i := range 3 {
				users = append(users, s.MustCreateUser(t, ctx, fmt.Sprintf("order-%d@example.com", i), "Owner", "", 0).ID)
			}
			slices.SortFunc(users, func(a, b uuid.UUID) int { return bytes.Compare(b[:], a[:]) })
			for _, user := range users {
				s.MustCreateOrgMember(t, ctx, org.ID, user, "owner")
			}
			largest, smallest := users[0], users[2]

			holder := mustBegin(t, s.DB())
			mustExec(t, holder, `SELECT 1 FROM org_members WHERE org_id = $1 AND user_id = $2 FOR UPDATE`, org.ID, smallest)
			finished := make(chan struct{})
			result := make(chan error, 1)
			go func() {
				defer close(finished)
				result <- change.run(ctx, s.AppStore, org.ID, largest)
			}()
			s.WaitForLockWait(t, ctx, "LockMemberAndActiveOwners", finished)
			probe := mustBegin(t, s.DB())
			mustExec(t, probe, `SELECT 1 FROM org_members WHERE org_id = $1 AND user_id <> $2 FOR UPDATE NOWAIT`, org.ID, smallest)
			mustCommit(t, probe)
			mustCommit(t, holder)
			if err := <-result; err != nil {
				t.Errorf("%s: %v", change.name, err)
			}
		})
	}
}

// TestTakeAwayOwner_AllAtOnce takes every owner of an org away at the same time, over many
// rounds, each by removal or deactivation, while another member leaves too: one owner stays,
// and nothing fails for another reason.
func TestTakeAwayOwner_AllAtOnce(t *testing.T) {
	t.Parallel()
	const rounds = 40
	for _, n := range []int{2, 4} {
		t.Run(fmt.Sprintf("%d owners", n), func(t *testing.T) {
			t.Parallel()
			s := testutil.NewTestDB(t)
			ctx := context.Background()
			for round := range rounds {
				orgID, owners := ownerOrgOf(t, s, fmt.Sprintf("round-%d", round), n)
				viewer := s.MustCreateUser(t, ctx, fmt.Sprintf("viewer-%d@example.com", round), "Viewer", "", 0)
				s.MustCreateOrgMember(t, ctx, orgID, viewer.ID, "viewer")
				order := rand.Perm(n + 1) //nolint:gosec // G404: varies which change starts first
				people := append(append([]uuid.UUID{}, owners...), viewer.ID)
				results := make([]error, n+1)
				start := make(chan struct{})
				var wg sync.WaitGroup
				for _, i := range order {
					change := ownerTakeAways[(i+round)%len(ownerTakeAways)]
					wg.Go(func() {
						<-start
						results[i] = change.run(ctx, s.AppStore, orgID, people[i])
					})
				}
				close(start)
				wg.Wait()

				stayed := 0
				for i, owner := range owners {
					role, active := membership(t, s, orgID, owner)
					switch err := results[i]; {
					case errors.Is(err, store.ErrSoleOwner):
						if role != "owner" || !active {
							t.Errorf("round %d: refused, but the owner is role %q, active %v", round, role, active)
						}
						stayed++
					case err != nil:
						t.Errorf("round %d: %v", round, err)
					case active:
						t.Errorf("round %d: the owner is still active", round)
					}
				}
				if stayed != 1 {
					t.Errorf("round %d: %d owners stayed, want 1", round, stayed)
				}
				if results[n] != nil {
					t.Errorf("round %d: take a viewer away: %v", round, results[n])
				}
			}
		})
	}
}

// TestCountActiveOrgOwners_DisabledAccount leaves an owner out whose account is disabled.
func TestCountActiveOrgOwners_DisabledAccount(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	orgID, owners := ownerOrg(t, s, 2)
	requireCount := func(want int) {
		t.Helper()
		got, err := s.AppStore.CountActiveOrgOwners(ctx, orgID)
		if err != nil || got != want {
			t.Errorf("CountActiveOrgOwners = (%d, %v), want %d", got, err, want)
		}
	}
	requireCount(2)
	if _, err := s.AdminDisableUser(ctx, owners[0]); err != nil {
		t.Fatalf("AdminDisableUser: %v", err)
	}
	requireCount(1)
	if _, err := s.AdminEnableUser(ctx, owners[0]); err != nil {
		t.Fatalf("AdminEnableUser: %v", err)
	}
	requireCount(2)
}

// mustExecDB runs one statement as the superuser.
func mustExecDB(t *testing.T, s *testutil.TestDB, query string, args ...any) {
	t.Helper()
	if _, err := s.DB().ExecContext(context.Background(), query, args...); err != nil {
		t.Fatalf("exec %q: %v", query, err)
	}
}

// TestTakeAwayOwner_WithSCIMGroupChanges takes owners away while SCIM changes of a group they
// are in lock the memberships of all its members, over many rounds: no change waits for another
// in a cycle, and one owner stays.
func TestTakeAwayOwner_WithSCIMGroupChanges(t *testing.T) {
	t.Parallel()
	const rounds = 40
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	for round := range rounds {
		orgID, owners := ownerOrgOf(t, s, fmt.Sprintf("scim-%d", round), 3)
		viewer := mustCreateOrgMemberUser(t, s, orgID, fmt.Sprintf("scim-viewer-%d@example.com", round), "viewer")
		remapped := mustCreateSCIMGroup(t, s, orgID, "Remapped")
		deleted := mustCreateSCIMGroup(t, s, orgID, "Deleted")
		for _, user := range append(slices.Clone(owners), viewer) {
			mustAddSCIMGroupMember(t, s, orgID, remapped, user)
			mustAddSCIMGroupMember(t, s, orgID, deleted, user)
		}
		role := "member"
		changes := []func() error{
			func() error {
				_, err := s.AppStore.UpdateSCIMGroupMappingAndSetRoles(ctx, orgID, remapped, store.SCIMMappingUpdate{RoleSet: true, Role: &role}, "viewer")
				return err
			},
			func() error {
				_, err := s.AppStore.DeleteSCIMGroupAndSetRoles(ctx, orgID, deleted, "viewer")
				return err
			},
			func() error {
				_, err := s.AppStore.AddSCIMGroupMemberAndSetRole(ctx, orgID, remapped, viewer, "viewer")
				return err
			},
			func() error { return s.AppStore.RemoveOrgMember(ctx, orgID, viewer) },
		}
		for _, user := range []uuid.UUID{owners[round%len(owners)], viewer} {
			changes = append(changes, func() error {
				_, err := s.AppStore.EndSCIMExemption(ctx, orgID, user)
				return err
			})
		}
		for i, owner := range owners {
			change := ownerTakeAways[(i+round)%len(ownerTakeAways)]
			changes = append(changes, func() error {
				if err := change.run(ctx, s.AppStore, orgID, owner); !errors.Is(err, store.ErrSoleOwner) {
					return err
				}
				return nil
			})
		}
		errs := make([]error, len(changes))
		start := make(chan struct{})
		var wg sync.WaitGroup
		for _, i := range rand.Perm(len(changes)) { //nolint:gosec // G404: varies which change starts first
			wg.Go(func() {
				<-start
				errs[i] = changes[i]()
			})
		}
		close(start)
		wg.Wait()
		if err := errors.Join(errs...); err != nil {
			t.Fatalf("round %d: %v", round, err)
		}
		if got, err := s.CountActiveOrgOwners(ctx, orgID); err != nil || got != 1 {
			t.Fatalf("round %d: active owners = (%d, %v), want 1", round, got, err)
		}
	}
}
