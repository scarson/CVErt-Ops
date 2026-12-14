// ABOUTME: Mail assertions for API tests that send to the test binary's shared SMTP sink.
// ABOUTME: Each test reads its own random mailbox: exact subjects, message IDs and the links the mail carries.
package api

import (
	"encoding/hex"
	"slices"
	"strings"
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
// are subjects in any order, each with a non-empty ID that no other message
// has, and returns them. With subjects it first waits for that many messages;
// with none it takes one snapshot, which shows that nothing has arrived by then.
func wantMail(t *testing.T, mbx testutil.Mailbox, subjects ...string) []testutil.InboxMessage {
	t.Helper()
	var msgs []testutil.InboxMessage
	if len(subjects) == 0 {
		msgs = mbx.ListMessages(t)
	} else {
		msgs = mbx.WaitForMessages(t, len(subjects))
	}
	got := make([]string, 0, len(msgs))
	ids := make(map[string]bool, len(msgs))
	for _, m := range msgs {
		if m.ID == "" || ids[m.ID] {
			t.Fatalf("mailbox %s: a message has no ID or a repeated one: %+v", mbx.Name, msgs)
		}
		ids[m.ID] = true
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

// mailedToken reads message id of mbx and returns the token of the one link its
// text body carries to linkPrefix (for example
// "http://localhost:8080/reset-password?token="). The link must be a whole
// whitespace-separated word that starts with linkPrefix, the only one, and its
// token 64 hex digits (32 bytes, as the handlers make). It never prints the
// token.
func mailedToken(t *testing.T, mbx testutil.Mailbox, id, linkPrefix string) string {
	t.Helper()
	text := mbx.Message(t, id).Body.Text
	if n := strings.Count(text, linkPrefix); n != 1 {
		t.Fatalf("mailbox %s message %s: %d occurrences of %s in the text body, want 1", mbx.Name, id, n, linkPrefix)
	}
	var links []string
	for _, word := range strings.Fields(text) {
		if strings.HasPrefix(word, linkPrefix) {
			links = append(links, word)
		}
	}
	if len(links) != 1 {
		t.Fatalf("mailbox %s message %s: %d words start with %s, want 1 (the link must stand on its own)", mbx.Name, id, len(links), linkPrefix)
	}
	token := strings.TrimPrefix(links[0], linkPrefix)
	if decoded, err := hex.DecodeString(token); err != nil || len(decoded) != 32 {
		t.Fatalf("mailbox %s message %s: the link's token is not 32 hex-encoded bytes (length %d)", mbx.Name, id, len(token))
	}
	return token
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
