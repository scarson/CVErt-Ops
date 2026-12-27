// ABOUTME: Integration tests that an org keeps an active owner, through the member, SCIM and site admin routes.
// ABOUTME: Covers the answers of a refusal and requests of several people at once.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/auth"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// orgOwners is an org with several owners on a test server.
type orgOwners struct {
	s         *testServer
	orgID     uuid.UUID
	owners    []testCaller
	scimToken string
}

// newOrgOwners creates an org with n owners, the first of them the site admin, and a SCIM
// configuration.
func newOrgOwners(t *testing.T, n int) *orgOwners {
	t.Helper()
	ctx := context.Background()
	db := testutil.NewTestDB(t)
	s := newTestServer(t, db)
	first := s.firstUser(t, "owner-0@example.com")
	o := &orgOwners{s: s, orgID: uuid.MustParse(first.OrgID), owners: []testCaller{first}}
	for i := 1; i < n; i++ {
		owner := s.user(t, fmt.Sprintf("owner-%d@example.com", i))
		db.MustCreateOrgMember(t, ctx, o.orgID, uuid.MustParse(owner.UserID), "owner")
		o.owners = append(o.owners, owner)
	}
	if err := db.UpdateOrgTier(ctx, o.orgID, "enterprise"); err != nil {
		t.Fatalf("UpdateOrgTier: %v", err)
	}
	conn, err := db.CreateSSOConnection(ctx, o.orgID, "IdP", "https://idp.example.com", "client", []byte("encrypted"), nil, true)
	if err != nil {
		t.Fatalf("CreateSSOConnection: %v", err)
	}
	token, hash, prefix, err := auth.GenerateSCIMToken()
	if err != nil {
		t.Fatalf("GenerateSCIMToken: %v", err)
	}
	if _, err := db.CreateSCIMConfig(ctx, o.orgID, conn.ID, true, hash, prefix, "viewer"); err != nil {
		t.Fatalf("CreateSCIMConfig: %v", err)
	}
	o.scimToken = token
	return o
}

// ownerChange takes the member away with a request of caller, or of the identity provider.
type ownerChange struct {
	name string
	run  func(ctx context.Context, o *orgOwners, caller testCaller, userID string) (*http.Response, error)
}

var ownerChanges = []ownerChange{
	{"remove", func(ctx context.Context, o *orgOwners, caller testCaller, userID string) (*http.Response, error) {
		return sendAuthed(ctx, o.s.ts, caller.Token, http.MethodDelete, "/api/v1/orgs/"+o.orgID.String()+"/members/"+userID, "")
	}},
	{"deactivate", func(ctx context.Context, o *orgOwners, caller testCaller, userID string) (*http.Response, error) {
		return sendAuthed(ctx, o.s.ts, caller.Token, http.MethodPatch, "/api/v1/orgs/"+o.orgID.String()+"/members/"+userID, `{"active":false}`)
	}},
	{"SCIM delete", func(ctx context.Context, o *orgOwners, _ testCaller, userID string) (*http.Response, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodDelete,
			o.s.ts.URL+"/api/v1/orgs/"+o.orgID.String()+"/scim/v2/Users/"+userID, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+o.scimToken)
		return o.s.ts.Client().Do(req) //nolint:gosec // G704: httptest URL
	}},
}

// send runs one change and returns the status and the detail of a problem answer.
func (o *orgOwners) send(change ownerChange, caller testCaller, userID string) (status int, detail string, err error) {
	resp, err := change.run(context.Background(), o, caller, userID)
	if err != nil {
		return 0, "", err
	}
	body, err := io.ReadAll(resp.Body)
	if err := errors.Join(err, resp.Body.Close()); err != nil {
		return 0, "", err
	}
	var problem struct {
		Detail string `json:"detail"`
	}
	if len(body) > 0 {
		if err := json.Unmarshal(body, &problem); err != nil {
			return 0, "", fmt.Errorf("decode %q: %w", body, err)
		}
	}
	return resp.StatusCode, problem.Detail, nil
}

// activeOwners returns the user IDs of the org's active owners.
func (o *orgOwners) activeOwners(t *testing.T) []string {
	t.Helper()
	rows, err := o.s.db.DB().QueryContext(context.Background(), `
		SELECT m.user_id FROM org_members m JOIN users u ON u.id = m.user_id
		WHERE m.org_id = $1 AND m.role = 'owner' AND m.deactivated_at IS NULL AND u.disabled_at IS NULL`, o.orgID)
	if err != nil {
		t.Fatalf("read active owners: %v", err)
	}
	defer rows.Close() //nolint:errcheck
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			t.Fatalf("scan: %v", err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("read active owners: %v", err)
	}
	return ids
}

// TestTakeOwnerAway_Refusal gives the status and text of a refusal when the other owner's
// membership is deactivated or their account is disabled, and lets the change through when the
// other owner is active again.
func TestTakeOwnerAway_Refusal(t *testing.T) {
	t.Parallel()
	want := map[string]struct {
		status int
		detail string
	}{
		"remove":      {http.StatusForbidden, "Cannot remove this owner: the organization must keep at least one active owner."},
		"deactivate":  {http.StatusBadRequest, "Cannot deactivate this owner: the organization must keep at least one active owner."},
		"SCIM delete": {http.StatusBadRequest, "cannot deactivate the sole owner"},
	}
	others := []struct {
		name       string
		away, undo string
	}{
		{"deactivated", `UPDATE org_members SET deactivated_at = now() WHERE user_id = $1`, `UPDATE org_members SET deactivated_at = NULL WHERE user_id = $1`},
		{"account disabled", `UPDATE users SET disabled_at = now() WHERE id = $1`, `UPDATE users SET disabled_at = NULL WHERE id = $1`},
	}
	for _, change := range ownerChanges {
		for _, other := range others {
			t.Run(change.name+"/"+other.name, func(t *testing.T) {
				t.Parallel()
				ctx := context.Background()
				o := newOrgOwners(t, 2)
				stays, away := o.owners[0], o.owners[1]
				if _, err := o.s.db.DB().ExecContext(ctx, other.away, away.UserID); err != nil {
					t.Fatalf("%s: %v", other.name, err)
				}
				status, detail, err := o.send(change, stays, stays.UserID)
				if w := want[change.name]; err != nil || status != w.status || detail != w.detail {
					t.Errorf("%s the active owner = %d %q (%v), want %d %q", change.name, status, detail, err, w.status, w.detail)
				}
				if got := o.activeOwners(t); len(got) != 1 || got[0] != stays.UserID {
					t.Errorf("active owners = %v, want only %s", got, stays.UserID)
				}

				if _, err := o.s.db.DB().ExecContext(ctx, other.undo, away.UserID); err != nil {
					t.Fatalf("%s undone: %v", other.name, err)
				}
				if status, detail, err := o.send(change, stays, stays.UserID); err != nil || status/100 != 2 {
					t.Errorf("%s with another active owner = %d %q (%v), want 2xx", change.name, status, detail, err)
				}
				if got := o.activeOwners(t); len(got) != 1 || got[0] != away.UserID {
					t.Errorf("active owners = %v, want only %s", got, away.UserID)
				}
			})
		}
	}
}

// TestRemoveOwner_Inactive lets an owner remove another whose membership is deactivated or
// whose account is disabled.
func TestRemoveOwner_Inactive(t *testing.T) {
	t.Parallel()
	o := newOrgOwners(t, 3)
	ctx := context.Background()
	if err := o.s.db.DeactivateOrgMember(ctx, o.orgID, uuid.MustParse(o.owners[1].UserID)); err != nil {
		t.Fatalf("DeactivateOrgMember: %v", err)
	}
	if _, err := o.s.db.AdminDisableUser(ctx, uuid.MustParse(o.owners[2].UserID)); err != nil {
		t.Fatalf("AdminDisableUser: %v", err)
	}
	for _, target := range o.owners[1:] {
		if status, detail, err := o.send(ownerChanges[0], o.owners[0], target.UserID); err != nil || status != http.StatusNoContent {
			t.Errorf("remove = %d %q (%v), want 204", status, detail, err)
		}
	}
}

// TestChangeMember_PromotedMeanwhile answers an admin's change as one of an owner when the
// member becomes an owner while the request waits.
func TestChangeMember_PromotedMeanwhile(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name, method, body, query, detail string
	}{
		{"remove", http.MethodDelete, "", "LockMemberAndActiveOwners", "only owners can remove other owners"},
		{"deactivate", http.MethodPatch, `{"active":false}`, "LockMemberAndActiveOwners", "only owners can change another owner's membership"},
		{"change role", http.MethodPatch, `{"role":"viewer"}`, "GetOrgMemberForSCIMRole", "cannot change role of an org owner"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			o := newOrgOwners(t, 1)
			caller, target := o.s.user(t, "caller@example.com"), o.s.user(t, "target@example.com")
			for _, admin := range []testCaller{caller, target} {
				o.s.db.MustCreateOrgMember(t, ctx, o.orgID, uuid.MustParse(admin.UserID), "admin")
			}
			promotion, err := o.s.db.DB().BeginTx(ctx, nil)
			if err != nil {
				t.Fatalf("begin: %v", err)
			}
			defer promotion.Rollback() //nolint:errcheck // a no-op after the commit
			if _, err := promotion.ExecContext(ctx, `UPDATE org_members SET role = 'owner' WHERE org_id = $1 AND user_id = $2`, o.orgID, target.UserID); err != nil {
				t.Fatalf("promote: %v", err)
			}

			change := ownerChange{tc.name, func(ctx context.Context, o *orgOwners, caller testCaller, userID string) (*http.Response, error) {
				return sendAuthed(ctx, o.s.ts, caller.Token, tc.method, "/api/v1/orgs/"+o.orgID.String()+"/members/"+userID, tc.body)
			}}
			var status int
			var detail string
			var sendErr error
			finished := make(chan struct{})
			go func() {
				defer close(finished)
				status, detail, sendErr = o.send(change, caller, target.UserID)
			}()
			o.s.db.WaitForLockWait(t, ctx, tc.query, finished)
			if err := promotion.Commit(); err != nil {
				t.Fatalf("commit: %v", err)
			}
			<-finished
			if sendErr != nil || status != http.StatusForbidden || detail != tc.detail {
				t.Errorf("answer = %d %q (%v), want 403 %q", status, detail, sendErr, tc.detail)
			}
			if got := o.activeOwners(t); len(got) != 2 {
				t.Errorf("active owners = %v, want the first owner and the promoted member", got)
			}
		})
	}
}

// TestTakeOwnersAway_AtOnce sends requests that take every owner of an org away at the same
// time, over many rounds: owners remove or deactivate each other, with an identity provider's
// deactivation in the mix. One owner stays active.
func TestTakeOwnersAway_AtOnce(t *testing.T) {
	t.Parallel()
	const rounds = 30
	for _, n := range []int{2, 3} {
		t.Run(fmt.Sprintf("%d owners", n), func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			o := newOrgOwners(t, n)
			for round := range rounds {
				statuses := make([]int, n)
				errs := make([]error, n)
				start := make(chan struct{})
				var wg sync.WaitGroup
				for i := range n {
					// Each owner's request names the next one; the changes and their order vary by round.
					change := ownerChanges[(i+round)%len(ownerChanges)]
					target := o.owners[(i+1)%n]
					wg.Go(func() {
						<-start
						statuses[i], _, errs[i] = o.send(change, o.owners[i], target.UserID)
					})
				}
				close(start)
				wg.Wait()
				if err := errors.Join(errs...); err != nil {
					t.Fatalf("round %d: %v", round, err)
				}
				succeeded := 0
				for _, status := range statuses {
					if status/100 == 2 {
						succeeded++
					}
				}
				if got := o.activeOwners(t); len(got) != n-succeeded || len(got) == 0 {
					t.Fatalf("round %d: active owners = %v after answers %v", round, got, statuses)
				}
				for _, owner := range o.owners {
					if _, err := o.s.db.DB().ExecContext(ctx, `
						INSERT INTO org_members (org_id, user_id, role) VALUES ($1, $2, 'owner')
						ON CONFLICT (org_id, user_id) DO UPDATE SET deactivated_at = NULL`, o.orgID, owner.UserID); err != nil {
						t.Fatalf("round %d: restore the owners: %v", round, err)
					}
				}
			}
		})
	}
}

// TestDisableOwnerAccount lets the site admin disable the account of an org's only owner. The
// org then has no active owner and its admins keep their access; enabling the account makes
// the person the active owner again.
func TestDisableOwnerAccount(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	o := newOrgOwners(t, 1)
	siteAdmin, owner, admin := o.owners[0], o.s.user(t, "only-owner@example.com"), o.s.user(t, "org-admin@example.com")
	org := o.s.db.MustCreateOrg(t, ctx, "Second")
	o.s.db.MustCreateOrgMember(t, ctx, org.ID, uuid.MustParse(owner.UserID), "owner")
	o.s.db.MustCreateOrgMember(t, ctx, org.ID, uuid.MustParse(admin.UserID), "admin")
	o.orgID = org.ID

	post := func(action string) {
		t.Helper()
		resp := doAuthed(t, ctx, o.s.ts, siteAdmin.Token, http.MethodPost, "/api/v1/admin/users/"+owner.UserID+"/"+action, "")
		defer resp.Body.Close() //nolint:errcheck,gosec // G104
		if resp.StatusCode != http.StatusOK {
			body, _ := io.ReadAll(resp.Body)
			t.Fatalf("%s = %d %s, want 200", action, resp.StatusCode, body)
		}
	}
	post("disable")
	if got := o.activeOwners(t); len(got) != 0 {
		t.Errorf("active owners = %v, want none", got)
	}
	resp := doAuthed(t, ctx, o.s.ts, admin.Token, http.MethodGet, "/api/v1/orgs/"+org.ID.String()+"/members", "")
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusOK {
		t.Errorf("the admin lists the members = %d, want 200", resp.StatusCode)
	}
	if status, detail, err := o.send(ownerChanges[0], admin, owner.UserID); err != nil || status != http.StatusForbidden {
		t.Errorf("the admin removes the owner = %d %q (%v), want 403", status, detail, err)
	}
	post("enable")
	if got := o.activeOwners(t); len(got) != 1 || got[0] != owner.UserID {
		t.Errorf("active owners = %v, want only %s", got, owner.UserID)
	}
}

// scimDeactivations are the SCIM requests that deactivate a member.
var scimDeactivations = []struct{ name, method, body string }{
	{"delete", http.MethodDelete, ""},
	{"replace", http.MethodPut, `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"owner@example.com","active":false}`},
	{"patch", http.MethodPatch, `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"active","value":false}]}`},
	{"patch without a path", http.MethodPatch, `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","value":{"active":false}}]}`},
}

// sendSCIM sends a request of the identity provider about the user and returns the status and body.
func (o *orgOwners) sendSCIM(method, userID, body string) (int, string, error) {
	req, err := http.NewRequestWithContext(context.Background(), method,
		o.s.ts.URL+"/api/v1/orgs/"+o.orgID.String()+"/scim/v2/Users/"+userID, strings.NewReader(body))
	if err != nil {
		return 0, "", err
	}
	req.Header.Set("Authorization", "Bearer "+o.scimToken)
	req.Header.Set("Content-Type", "application/scim+json")
	resp, err := o.s.ts.Client().Do(req) //nolint:gosec // G704: httptest URL
	if err != nil {
		return 0, "", err
	}
	answer, err := io.ReadAll(resp.Body)
	return resp.StatusCode, string(answer), errors.Join(err, resp.Body.Close())
}

// TestSCIMDeactivateOwner_DisabledAccount lets the identity provider deactivate an owner whose
// account is disabled while another owner is active: the membership must not become usable again
// when the account is enabled.
func TestSCIMDeactivateOwner_DisabledAccount(t *testing.T) {
	t.Parallel()
	for _, tc := range scimDeactivations {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			o := newOrgOwners(t, 2)
			target := o.owners[1]
			if _, err := o.s.db.AdminDisableUser(ctx, uuid.MustParse(target.UserID)); err != nil {
				t.Fatalf("AdminDisableUser: %v", err)
			}
			if status, body, err := o.sendSCIM(tc.method, target.UserID, tc.body); err != nil || status/100 != 2 {
				t.Errorf("answer = %d %s (%v), want 2xx", status, body, err)
			}
			member, err := o.s.db.GetOrgMemberFull(ctx, o.orgID, uuid.MustParse(target.UserID))
			if err != nil || member == nil || !member.DeactivatedAt.Valid {
				t.Errorf("membership = %+v (%v), want deactivated", member, err)
			}
		})
	}
}

// TestSCIMDeactivateOwner_OtherLeavesMeanwhile answers 400 when the other owner is taken away
// while the identity provider's request waits.
func TestSCIMDeactivateOwner_OtherLeavesMeanwhile(t *testing.T) {
	t.Parallel()
	for _, tc := range scimDeactivations {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			o := newOrgOwners(t, 2)
			target := o.owners[0]
			removal, err := o.s.db.DB().BeginTx(ctx, nil)
			if err != nil {
				t.Fatalf("begin: %v", err)
			}
			defer removal.Rollback() //nolint:errcheck // a no-op after the commit
			if _, err := removal.ExecContext(ctx, `DELETE FROM org_members WHERE org_id = $1 AND user_id = $2`, o.orgID, o.owners[1].UserID); err != nil {
				t.Fatalf("remove the other owner: %v", err)
			}
			var status int
			var body string
			var sendErr error
			finished := make(chan struct{})
			go func() {
				defer close(finished)
				status, body, sendErr = o.sendSCIM(tc.method, target.UserID, tc.body)
			}()
			o.s.db.WaitForLockWait(t, ctx, "LockMemberAndActiveOwners", finished)
			if err := removal.Commit(); err != nil {
				t.Fatalf("commit: %v", err)
			}
			<-finished
			if sendErr != nil || status != http.StatusBadRequest || !strings.Contains(body, "cannot deactivate the sole owner") {
				t.Errorf("answer = %d %s (%v), want 400 for the sole owner", status, body, sendErr)
			}
			if got := o.activeOwners(t); len(got) != 1 || got[0] != target.UserID {
				t.Errorf("active owners = %v, want only %s", got, target.UserID)
			}
		})
	}
}
