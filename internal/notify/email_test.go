// ABOUTME: Integration tests for SMTP email delivery via go-mail.
// ABOUTME: Uses the test binary's shared Inbucket sink with private mailboxes; includes header injection verification.
package notify_test

import (
	"context"
	"strconv"
	"strings"
	"testing"

	"github.com/scarson/cvert-ops/internal/notify"
	"github.com/scarson/cvert-ops/internal/testutil"
	"github.com/stretchr/testify/require"
)

func TestEmailSend_BasicDelivery(t *testing.T) {
	t.Parallel()
	smtp := testutil.SharedSMTP(t)
	recipient := smtp.NewMailbox(t)
	cfg := notify.SmtpConfig{
		Host: smtp.Host,
		Port: smtp.Port,
		From: "test@cvert-ops.local",
	}
	err := notify.EmailSend(context.Background(), cfg,
		[]string{recipient.Address},
		"Test Subject",
		"<h1>HTML Body</h1>",
		"Text Body",
	)
	require.NoError(t, err)

	msgs := recipient.WaitForMessages(t, 1)
	require.Len(t, msgs, 1)
	require.Equal(t, "Test Subject", msgs[0].Subject)
}

// smtpConfig returns the settings that send to smtp from the tests' sender address.
func smtpConfig(smtp *testutil.TestSMTP) notify.SmtpConfig {
	return notify.SmtpConfig{Host: smtp.Host, Port: smtp.Port, From: "test@cvert-ops.local"}
}

// receivedMessage waits for the one message in mbx and returns it with its headers.
func receivedMessage(t *testing.T, mbx testutil.Mailbox) testutil.InboxMessageDetail {
	t.Helper()
	msgs := mbx.WaitForMessages(t, 1)
	require.Len(t, msgs, 1)
	msg := mbx.Message(t, msgs[0].ID)
	// Checks for an absent header would pass on headers that were not decoded.
	require.Lenf(t, msg.Headers["Subject"], 1, "Subject header in %v", msg.Headers)
	return msg
}

// requireNoHeader fails if msg has a header called name, in any case.
func requireNoHeader(t *testing.T, msg testutil.InboxMessageDetail, name string) {
	t.Helper()
	for header, values := range msg.Headers {
		require.Falsef(t, strings.EqualFold(header, name), "message has the header %s: %q", header, values)
	}
}

func TestEmailSend_SingleRecipientInTo(t *testing.T) {
	t.Parallel()
	smtp := testutil.SharedSMTP(t)
	recipient := smtp.NewMailbox(t)

	require.NoError(t, notify.EmailSend(context.Background(), smtpConfig(smtp),
		[]string{recipient.Address}, "One recipient", "<p>html</p>", "text"))

	msg := receivedMessage(t, recipient)
	require.Equal(t, []string{"<" + recipient.Address + ">"}, msg.Headers["To"])
	requireNoHeader(t, msg, "Bcc")
}

func TestEmailSend_SingleRecipientWithName(t *testing.T) {
	t.Parallel()
	smtp := testutil.SharedSMTP(t)
	recipient := smtp.NewMailbox(t)

	require.NoError(t, notify.EmailSend(context.Background(), smtpConfig(smtp),
		[]string{"Ana <" + recipient.Address + ">"}, "Named recipient", "<p>html</p>", "text"))

	msg := receivedMessage(t, recipient)
	require.Equal(t, []string{`"Ana" <` + recipient.Address + ">"}, msg.Headers["To"])
	requireNoHeader(t, msg, "Bcc")
}

func TestEmailSend_SeveralRecipientsHidden(t *testing.T) {
	t.Parallel()
	smtp := testutil.SharedSMTP(t)
	recipients := []testutil.Mailbox{smtp.NewMailbox(t), smtp.NewMailbox(t), smtp.NewMailbox(t)}
	addresses := make([]string, len(recipients))
	for i, r := range recipients {
		addresses[i] = r.Address
	}

	require.NoError(t, notify.EmailSend(context.Background(), smtpConfig(smtp),
		addresses, "Several recipients", "<p>html</p>", "text"))

	for _, r := range recipients {
		msg := receivedMessage(t, r)
		require.Equal(t, []string{"undisclosed-recipients:;"}, msg.Headers["To"])
		requireNoHeader(t, msg, "Bcc")
		requireNoHeader(t, msg, "Cc")
		require.Contains(t, msg.Body.Text, "text", "the body must have been decoded")
		require.Contains(t, msg.Body.HTML, "html", "the body must have been decoded")
		for _, address := range addresses {
			for header, values := range msg.Headers {
				for _, value := range values {
					require.NotContainsf(t, value, address, "header %s names a recipient", header)
				}
			}
			require.NotContains(t, msg.Body.Text, address)
			require.NotContains(t, msg.Body.HTML, address)
		}
	}
}

// A recipient's name is written in the To header, and an RFC 2047 encoded word in it can
// decode to CR and LF.
func TestEmailSend_RecipientNameHeaderInjection(t *testing.T) {
	t.Parallel()
	smtp := testutil.SharedSMTP(t)
	recipient := smtp.NewMailbox(t)
	attacker := smtp.NewMailbox(t)
	injected := "=?utf-8?q?Ana=0D=0ABcc=3A_" + strings.Replace(attacker.Address, "@", "=40", 1) + "?="

	require.NoError(t, notify.EmailSend(context.Background(), smtpConfig(smtp),
		[]string{injected + " <" + recipient.Address + ">"}, "Injected name", "<p>html</p>", "text"))

	msg := receivedMessage(t, recipient)
	require.Lenf(t, msg.Headers["To"], 1, "To header in %v", msg.Headers)
	require.Contains(t, msg.Headers["To"][0], "<"+recipient.Address+">")
	requireNoHeader(t, msg, "Bcc")
	require.Empty(t, attacker.ListMessages(t), "the injected address must receive nothing")
}

func TestEmailSend_EmptyRecipients(t *testing.T) {
	cfg := notify.SmtpConfig{
		Host: "localhost",
		Port: 19999,
		From: "test@cvert-ops.local",
	}
	err := notify.EmailSend(context.Background(), cfg,
		nil,
		"Subject",
		"<p>html</p>",
		"text",
	)
	require.Error(t, err)
}

func TestEmailSend_InvalidHost(t *testing.T) {
	port := closedPort(t)
	portNum, err := strconv.Atoi(port)
	require.NoError(t, err)
	cfg := notify.SmtpConfig{
		Host: "127.0.0.1",
		Port: portNum, // nothing listens on it
		From: "test@cvert-ops.local",
	}
	err = notify.EmailSend(context.Background(), cfg,
		[]string{"recipient@example.com"},
		"Subject",
		"<p>html</p>",
		"text",
	)
	require.Error(t, err)
	require.Contains(t, err.Error(), "dial tcp 127.0.0.1:"+port+":", "want the failed dial to the SMTP address")
}

func TestEmailSend_SubjectHeaderInjection(t *testing.T) {
	t.Parallel()
	smtp := testutil.SharedSMTP(t)
	victim := smtp.NewMailbox(t)
	attacker := smtp.NewMailbox(t)
	cfg := notify.SmtpConfig{
		Host: smtp.Host,
		Port: smtp.Port,
		From: "test@cvert-ops.local",
	}
	// A subject carrying an injected header line: EmailSend strips its CR and LF, so the
	// injected text stays in the subject instead of becoming a header, and it is no error.
	err := notify.EmailSend(context.Background(), cfg,
		[]string{victim.Address},
		"Normal Subject\r\nBcc: "+attacker.Address,
		"<p>html</p>",
		"text",
	)
	require.NoError(t, err)

	// Verify the message arrived at the intended recipient.
	msgs := victim.WaitForMessages(t, 1)
	require.Len(t, msgs, 1)

	// Fetch the full message and verify no Bcc header was injected.
	msg := victim.Message(t, msgs[0].ID)
	// The headers must have been decoded, or the Bcc check below passes on an empty map.
	require.NotEmptyf(t, msg.Headers, "no headers decoded from the message")
	require.Lenf(t, msg.Headers["Subject"], 1, "Subject header in %v", msg.Headers)
	// The sanitiser removes CR and LF, so the injected line stays inside the subject.
	require.Equal(t, "Normal SubjectBcc: "+attacker.Address, msg.Headers["Subject"][0])
	for headerName := range msg.Headers {
		require.NotEqualf(t, "bcc", strings.ToLower(headerName),
			"Bcc header must not appear — header injection should be prevented")
	}
	// The sanitizer strips CR/LF characters, collapsing the injected line
	// into the subject rather than creating a separate header.
	require.NotContains(t, msg.Subject, "\r",
		"subject must not contain CR")
	require.NotContains(t, msg.Subject, "\n",
		"subject must not contain LF")

	// Verify the attacker mailbox is empty — no message was delivered there.
	attackerMsgs := attacker.ListMessages(t)
	require.Empty(t, attackerMsgs,
		"attacker mailbox must be empty — header injection must not create a Bcc delivery")
}
