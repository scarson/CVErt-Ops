// ABOUTME: Tests of the hourly limits on invitation mails at the API, and of the addresses it invites.
// ABOUTME: A refusal answers 429 with Retry-After, the same for each limit, and sends and stores nothing.
package api

import (
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/config"
	"github.com/scarson/cvert-ops/internal/notify"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// invitationMailServer is a server that sends mail to the test binary's SMTP sink.
func invitationMailServer(t *testing.T, perAddress, perOrg int) *testServer {
	t.Helper()
	smtp := testutil.SharedSMTP(t)
	return newTestServer(t, testutil.NewTestDB(t), func(c *config.Config) {
		c.SMTPHost, c.SMTPPort, c.SMTPFrom = smtp.Host, smtp.Port, "test@cvert-ops.test"
		c.ExternalURL = "https://app.cvert-ops.test"
		c.InvitationMaxPerAddressPerHour, c.InvitationMaxPerOrgPerHour = perAddress, perOrg
	})
}

// invitationAnswer is a response of an invitation route, read to its end.
type invitationAnswer struct {
	status     int
	retryAfter string
	body       string
}

// sendInvitationRequest sends a request to a path below the org's invitations.
func sendInvitationRequest(t *testing.T, s *testServer, caller testCaller, orgID, method, path, body string) invitationAnswer {
	t.Helper()
	resp := doAuthed(t, t.Context(), s.ts, caller.Token, method, "/api/v1/orgs/"+orgID+"/invitations"+path, body)
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	read, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return invitationAnswer{resp.StatusCode, resp.Header.Get("Retry-After"), string(read)}
}

// invite sends a request that invites email to the org.
func invite(t *testing.T, s *testServer, caller testCaller, orgID, email string) invitationAnswer {
	t.Helper()
	body, err := json.Marshal(map[string]string{"email": email, "role": "member"})
	if err != nil {
		t.Fatalf("marshal body: %v", err)
	}
	return sendInvitationRequest(t, s, caller, orgID, http.MethodPost, "", string(body))
}

// requireStatus requires the answer to have a status.
func (a invitationAnswer) requireStatus(t *testing.T, want int) {
	t.Helper()
	if a.status != want {
		t.Fatalf("got %d, want %d; body: %s", a.status, want, a.body)
	}
}

// invitationID requires the answer to be the 202 of a created invitation and returns its ID.
func (a invitationAnswer) invitationID(t *testing.T) string {
	t.Helper()
	a.requireStatus(t, http.StatusAccepted)
	var inv InvitationEntry
	if err := json.Unmarshal([]byte(a.body), &inv); err != nil {
		t.Fatalf("decode invitation: %v", err)
	}
	return inv.ID
}

// mailLimitRefusal requires the answer to be a 429 whose Retry-After is an hour, less at most
// a minute for a slow run, and returns its body.
func (a invitationAnswer) mailLimitRefusal(t *testing.T) string {
	t.Helper()
	a.requireStatus(t, http.StatusTooManyRequests)
	if s, err := strconv.Atoi(a.retryAfter); err != nil || s < 3540 || s > 3600 {
		t.Errorf("Retry-After = %q, want 3540 to 3600", a.retryAfter)
	}
	return a.body
}

func TestInvitationMailLimit_CreateAndResend(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s := invitationMailServer(t, 3, 5)
	alice, bob := s.firstUser(t, "alice@example.com"), s.user(t, "bob@example.com")
	bobOrg, err := s.db.CreateOrgWithOwner(ctx, "Bob's", uuid.MustParse(bob.UserID))
	if err != nil {
		t.Fatalf("create org: %v", err)
	}
	mbx := newMailbox(t)
	resend := func(id string) invitationAnswer {
		return sendInvitationRequest(t, s, alice, alice.OrgID, http.MethodPost, "/"+id+"/resend", "")
	}
	cancel := func(id string) {
		t.Helper()
		sendInvitationRequest(t, s, alice, alice.OrgID, http.MethodDelete, "/"+id, "").requireStatus(t, http.StatusNoContent)
	}

	first := invite(t, s, alice, alice.OrgID, mbx.Address).invitationID(t)
	cancel(first)
	second := invite(t, s, alice, alice.OrgID, strings.ToUpper(mbx.Address)).invitationID(t)
	resend(second).requireStatus(t, http.StatusOK)

	refusals := map[string]string{"resend": resend(second).mailLimitRefusal(t)}
	cancel(second)
	refusals["create"] = invite(t, s, alice, alice.OrgID, mbx.Address).mailLimitRefusal(t)
	refusals["create in another org"] = invite(t, s, bob, bobOrg.ID.String(), mbx.Address).mailLimitRefusal(t)
	for _, orgID := range []uuid.UUID{uuid.MustParse(alice.OrgID), bobOrg.ID} {
		if left, err := s.db.ListOrgInvitations(ctx, orgID); err != nil || len(left) != 0 {
			t.Errorf("invitations after a refused create = %v, %v, want none", left, err)
		}
	}
	// A mail is sent before its request is answered, so none is still on its way.
	wantMail(t, mbx, slices.Repeat([]string{"You've been invited to join alice's Organization on CVErt Ops"}, 3)...)

	// Two more mails make five from the org. Its limit answers as the one of the address does.
	invite(t, s, alice, alice.OrgID, newMailbox(t).Address).invitationID(t)
	invite(t, s, alice, alice.OrgID, newMailbox(t).Address).invitationID(t)
	orgRefusal := invite(t, s, alice, alice.OrgID, newMailbox(t).Address).mailLimitRefusal(t)
	for name, body := range refusals {
		if body != orgRefusal {
			t.Errorf("refusal of a %s = %s, want the body of the org's limit: %s", name, body, orgRefusal)
		}
	}
	if !strings.Contains(orgRefusal, `"hourly limit on invitation emails reached, try again later"`) {
		t.Errorf("refusal = %s", orgRefusal)
	}
}

// The answers to a create and a resend say when no email went out, and why, in words that name
// nothing of the mail server.
func TestInvitation_EmailError(t *testing.T) {
	t.Parallel()
	refuses := testutil.NewScriptedSMTP(t, testutil.SMTPScript{
		Rcpt: func(string, int) string { return "550 5.1.1 no such user at mx.internal" },
	})
	accepts := testutil.NewScriptedSMTP(t, testutil.SMTPScript{})
	for _, tc := range []struct {
		name, host string
		port       int
		want       string
	}{
		{"no mail server", "", 0, notify.ErrNoMailServer.Error()},
		{"unreachable", "unreachable.invalid", 25, notify.ErrCauseWithheld.Error()},
		{"address refused", refuses.Host, refuses.Port, "the mail server refused 1 of 1 recipients: guest@example.com"},
		{"sent", accepts.Host, accepts.Port, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := newTestServer(t, testutil.NewTestDB(t), func(c *config.Config) {
				c.SMTPHost, c.SMTPPort, c.SMTPFrom = tc.host, tc.port, "test@cvert-ops.test"
				c.InvitationMaxPerAddressPerHour, c.InvitationMaxPerOrgPerHour = 5, 5
			})
			alice := s.firstUser(t, "alice@example.com")

			created := invite(t, s, alice, alice.OrgID, "guest@example.com")
			id := created.invitationID(t)
			resent := sendInvitationRequest(t, s, alice, alice.OrgID, http.MethodPost, "/"+id+"/resend", "")
			resent.requireStatus(t, http.StatusOK)

			for name, answer := range map[string]invitationAnswer{"create": created, "resend": resent} {
				var body map[string]any
				if err := json.Unmarshal([]byte(answer.body), &body); err != nil {
					t.Fatalf("decode %s: %v", name, err)
				}
				got, present := body["email_error"]
				if present != (tc.want != "") || (present && got != tc.want) {
					t.Errorf("%s: email_error = %v, want %q", name, got, tc.want)
				}
				if body["id"] != id || body["email"] != "guest@example.com" {
					t.Errorf("%s = %s, want the invitation", name, answer.body)
				}
			}
		})
	}
}

// An invitation goes to one bare address, as an account has: another way to write the same
// mailbox would be counted as another address.
func TestCreateInvitation_InvalidEmail(t *testing.T) {
	t.Parallel()
	s := newTestServer(t, testutil.NewTestDB(t))
	alice := s.firstUser(t, "alice@example.com")

	for name, email := range map[string]string{
		"display name":      "Guest <guest@example.com>",
		"angle brackets":    "<guest@example.com>",
		"comment":           "guest@example.com (Guest)",
		"quoted local part": `"guest"@example.com`,
		"two addresses":     "guest@example.com, other@example.com",
		"no address":        "guest",
		"IPv4 address":      "guest@[192.0.2.1]",
		"IPv6 address":      "guest@[IPv6:2001:db8::1]",
		"255 characters":    strings.Repeat("a", 243) + "@example.com",
	} {
		answer := invite(t, s, alice, alice.OrgID, email)
		if answer.status != http.StatusUnprocessableEntity || !strings.Contains(answer.body, `"body.email"`) {
			t.Errorf("%s: got %d %s, want 422 at body.email", name, answer.status, answer.body)
		}
	}
	invite(t, s, alice, alice.OrgID, " "+strings.Repeat("a", 242)+"@example.com ").requireStatus(t, http.StatusAccepted)
}
