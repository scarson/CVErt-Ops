// ABOUTME: Tests of the SMTP sink helpers: per-test mailboxes, the Inbucket readers and their polling.
// ABOUTME: Container tests send real mail with net/smtp; the polling tests use an httptest server.
package testutil

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/smtp"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// sendTestMail sends one message to the address to through the sink, with the given subject
// and extra header lines.
func sendTestMail(t *testing.T, s *TestSMTP, to, subject string, headers ...string) {
	t.Helper()
	var b strings.Builder
	fmt.Fprintf(&b, "From: sender@cvert-ops.test\r\nTo: %s\r\nSubject: %s\r\n", to, subject)
	for _, h := range headers {
		b.WriteString(h + "\r\n")
	}
	b.WriteString("\r\nbody\r\n")
	sendRawMail(t, s, to, b.String())
}

// sendRawMail sends msg, a complete message with headers, to the address to.
func sendRawMail(t *testing.T, s *TestSMTP, to, msg string) {
	t.Helper()
	addr := net.JoinHostPort(s.Host, strconv.Itoa(s.Port))
	if err := smtp.SendMail(addr, nil, "sender@cvert-ops.test", []string{to}, []byte(msg)); err != nil {
		t.Fatalf("send mail to %s: %v", to, err)
	}
}

// TestMailbox_MessageHasTextAndHTMLBodies sends a message whose text and HTML
// parts differ, so a reader that returns one part as both, or neither, fails.
// The text part is quoted-printable UTF-8, as the application's mail library
// sends it, so the body must come back decoded: "=3D" as "=", "=C3=A9" as "é".
func TestMailbox_MessageHasTextAndHTMLBodies(t *testing.T) {
	t.Parallel()
	sink := SharedSMTP(t)
	a := sink.NewMailbox(t)
	msg := "From: sender@cvert-ops.test\r\nTo: " + a.Address + "\r\nSubject: two parts\r\n" +
		"Date: Mon, 14 Dec 2026 10:00:00 +0000\r\n" +
		"MIME-Version: 1.0\r\nContent-Type: multipart/alternative; boundary=part\r\n\r\n" +
		"--part\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n" +
		"Reset your caf=C3=A9 password: https://cvert-ops.test/reset?token=3Dtext-part\r\n" +
		"--part\r\nContent-Type: text/html; charset=utf-8\r\n\r\n" +
		"<p><a href=\"https://cvert-ops.test/reset?token=html-part\">Reset</a></p>\r\n" +
		"--part--\r\n"
	sendRawMail(t, sink, a.Address, msg)

	listed := a.WaitForMessages(t, 1)
	got := a.Message(t, listed[0].ID)

	if !strings.Contains(got.Body.Text, "token=text-part") || strings.Contains(got.Body.Text, "token=html-part") {
		t.Errorf("Body.Text = %q, want the text part only, decoded", got.Body.Text)
	}
	if !strings.Contains(got.Body.Text, "café") {
		t.Errorf("Body.Text = %q, want its quoted-printable UTF-8 decoded to café", got.Body.Text)
	}
	if !strings.Contains(got.Body.HTML, "token=html-part") || strings.Contains(got.Body.HTML, "token=text-part") {
		t.Errorf("Body.HTML = %q, want the HTML part only", got.Body.HTML)
	}
}

func TestNewMailbox_UniqueLowerCaseLocalParts(t *testing.T) {
	t.Parallel()
	sink := &TestSMTP{}
	name := regexp.MustCompile(`^mbx[0-9a-f]{16}$`)
	seen := map[string]bool{}
	for range 200 {
		mb := sink.NewMailbox(t)
		if !name.MatchString(mb.Name) {
			t.Fatalf("mailbox name %q, want mbx and 16 lower-case hex digits", mb.Name)
		}
		if mb.Address != mb.Name+"@cvert-ops.test" {
			t.Fatalf("mailbox address %q, want %s@cvert-ops.test", mb.Address, mb.Name)
		}
		if seen[mb.Name] {
			t.Fatalf("mailbox name %q returned twice", mb.Name)
		}
		seen[mb.Name] = true
	}
}

func TestMailbox_ReceivesOnlyItsOwnMail(t *testing.T) {
	t.Parallel()
	sink := SharedSMTP(t)
	a, b := sink.NewMailbox(t), sink.NewMailbox(t)

	sendTestMail(t, sink, a.Address, "only for a")

	got := a.WaitForMessages(t, 1)
	if len(got) != 1 || got[0].Subject != "only for a" || got[0].ID == "" {
		t.Fatalf("mailbox a holds %+v, want one message with subject %q", got, "only for a")
	}
	if listed := a.ListMessages(t); len(listed) != 1 || listed[0].ID != got[0].ID || listed[0].Subject != got[0].Subject {
		t.Errorf("ListMessages on a = %+v, want the received message %+v", listed, got[0])
	}
	if other := b.ListMessages(t); len(other) != 0 {
		t.Errorf("mailbox b holds %+v, want none", other)
	}
}

// TestMailbox_NamedByLocalPart pins what the isolation rests on: Inbucket names
// a mailbox by the address's local part, lower-cased, whatever the domain.
func TestMailbox_NamedByLocalPart(t *testing.T) {
	t.Parallel()
	sink := SharedSMTP(t)
	a := sink.NewMailbox(t)

	sendTestMail(t, sink, strings.ToUpper(a.Name)+"@other.test", "another domain")

	if got := a.WaitForMessages(t, 1); len(got) != 1 || got[0].Subject != "another domain" {
		t.Fatalf("mailbox %s holds %+v, want the message sent to its upper-cased local part at another domain", a.Name, got)
	}
}

func TestMailbox_MessageHasHeaders(t *testing.T) {
	t.Parallel()
	sink := SharedSMTP(t)
	a := sink.NewMailbox(t)
	want := map[string]string{"first": "one", "second": "two"}
	sendTestMail(t, sink, a.Address, "first", "X-Cvert-Test: one")
	sendTestMail(t, sink, a.Address, "second", "X-Cvert-Test: two")

	listed := a.WaitForMessages(t, 2)
	if len(listed) != 2 || listed[0].ID == "" || listed[1].ID == "" || listed[0].ID == listed[1].ID {
		t.Fatalf("mailbox lists %+v, want two messages with distinct IDs", listed)
	}
	for _, summary := range listed {
		msg := a.Message(t, summary.ID)
		if msg.ID != summary.ID || msg.Subject != summary.Subject {
			t.Errorf("Message(%s) = ID %s subject %q, want the listed ID and subject %q", summary.ID, msg.ID, msg.Subject, summary.Subject)
		}
		var values []string
		for key, v := range msg.Headers {
			if strings.EqualFold(key, "X-Cvert-Test") {
				values = v
			}
		}
		if len(values) != 1 || values[0] != want[summary.Subject] {
			t.Errorf("message %q has X-Cvert-Test %v, want [%s]", summary.Subject, values, want[summary.Subject])
		}
	}
}

func TestWaitForMessages_PollsUntilCountReached(t *testing.T) {
	t.Parallel()
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if requests.Add(1) <= 2 {
			_, _ = w.Write([]byte(`[{"id":"1","subject":"s1"}]`))
			return
		}
		_, _ = w.Write([]byte(`[{"id":"1","subject":"s1"},{"id":"2","subject":"s2"}]`))
	}))
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	got, err := waitForMessages(ctx, srv.URL, "mbxpoll", 2)

	if err != nil {
		t.Fatalf("waitForMessages: %v", err)
	}
	if len(got) != 2 {
		t.Errorf("waitForMessages returned %d messages, want 2", len(got))
	}
	if n := requests.Load(); n < 3 {
		t.Errorf("server saw %d list requests, want at least 3 (one message for the first two)", n)
	}
}

func TestWaitForMessages_ReportsTimeout(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`[]`))
	}))
	defer srv.Close()
	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()

	_, err := waitForMessages(ctx, srv.URL, "mbxempty", 1)

	if !errors.Is(err, context.DeadlineExceeded) || err == nil || !strings.Contains(err.Error(), "want 1 messages, saw 0") {
		t.Fatalf("waitForMessages error = %v, want a deadline error with want 1 messages, saw 0", err)
	}
	if elapsed := time.Since(start); elapsed < 300*time.Millisecond {
		t.Errorf("waitForMessages gave up after %s, before its 300 ms deadline", elapsed)
	}
}
