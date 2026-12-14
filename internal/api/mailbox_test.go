// ABOUTME: Mail assertions for API tests that send to the test binary's shared SMTP sink.
// ABOUTME: Each test reads its own random mailbox and requires an exact set of subjects.
package api

import (
	"slices"
	"testing"

	"github.com/scarson/cvert-ops/internal/testutil"
)

// The subjects of the mail the auth handlers send (internal/notify/templates).
const (
	verifySubject = "Verify your CVErt Ops email address"
	resetSubject  = "Reset your CVErt Ops password"
)

// newMailbox returns a new private mailbox on the test binary's shared SMTP sink.
// Its address is random, so no other test, and no other run, reads its mail.
func newMailbox(t *testing.T) testutil.Mailbox {
	t.Helper()
	return testutil.SharedSMTP(t).NewMailbox(t)
}

// wantMail requires mbx to hold exactly len(subjects) messages, whose subjects
// are subjects in any order, each with a non-empty ID, and returns them. With
// subjects it first waits for that many messages; with none it takes one
// snapshot, which shows that nothing has arrived by then.
func wantMail(t *testing.T, mbx testutil.Mailbox, subjects ...string) []testutil.InboxMessage {
	t.Helper()
	var msgs []testutil.InboxMessage
	if len(subjects) == 0 {
		msgs = mbx.ListMessages(t)
	} else {
		msgs = mbx.WaitForMessages(t, len(subjects))
	}
	got := make([]string, 0, len(msgs))
	for _, m := range msgs {
		if m.ID == "" {
			t.Fatalf("mailbox %s: a message has no ID: %+v", mbx.Name, msgs)
		}
		got = append(got, m.Subject)
	}
	want := slices.Clone(subjects)
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("mailbox %s subjects = %q, want %q", mbx.Name, got, want)
	}
	return msgs
}

// requireSameIDs requires after to hold exactly the messages of before, by ID.
func requireSameIDs(t *testing.T, before, after []testutil.InboxMessage) {
	t.Helper()
	ids := func(msgs []testutil.InboxMessage) []string {
		out := make([]string, 0, len(msgs))
		for _, m := range msgs {
			out = append(out, m.ID)
		}
		slices.Sort(out)
		return out
	}
	if b, a := ids(before), ids(after); !slices.Equal(b, a) {
		t.Fatalf("message IDs = %v, want the same as before, %v", a, b)
	}
}

// requireNewID requires after to hold every message of before and exactly one
// message more, with an ID none of them has, and returns that ID.
func requireNewID(t *testing.T, before, after []testutil.InboxMessage) string {
	t.Helper()
	seen := make(map[string]bool, len(before))
	for _, m := range before {
		seen[m.ID] = true
	}
	var added []string
	kept := 0
	for _, m := range after {
		if seen[m.ID] {
			kept++
			continue
		}
		added = append(added, m.ID)
	}
	if kept != len(seen) || len(added) != 1 {
		t.Fatalf("messages after = %+v, want the %d earlier ones and one new one", after, len(seen))
	}
	return added[0]
}
