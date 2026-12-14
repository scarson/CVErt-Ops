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
