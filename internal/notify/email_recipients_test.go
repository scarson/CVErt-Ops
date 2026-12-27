// ABOUTME: Tests email deliveries against a mail server that refuses, defers or hangs up on some recipients.
// ABOUTME: Each recipient the server accepts gets the message once, over retries too, and the org reads who did not.
package notify_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"

	"github.com/scarson/cvert-ops/internal/notify"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// emailDelivery is the part of an email's delivery row the tests check.
type emailDelivery struct {
	id                         uuid.UUID
	status                     string
	attemptCount               int
	delivered                  bool
	lastError, lastErrorForOrg sql.NullString
	accepted, refused          []string
	orgID, channelID           uuid.UUID
}

// readEmailDelivery returns the channel's only delivery.
func readEmailDelivery(t *testing.T, s *testutil.TestDB, ctx context.Context, chanID uuid.UUID) emailDelivery {
	t.Helper()
	d := emailDelivery{channelID: chanID}
	if err := s.DB().QueryRowContext(ctx,
		`SELECT id, org_id, status, attempt_count, delivered_at IS NOT NULL, last_error, last_error_for_org,
		        recipients_accepted, recipients_refused
		 FROM notification_deliveries WHERE channel_id = $1`, chanID).
		Scan(&d.id, &d.orgID, &d.status, &d.attemptCount, &d.delivered, &d.lastError, &d.lastErrorForOrg,
			pq.Array(&d.accepted), pq.Array(&d.refused)); err != nil {
		t.Fatalf("read delivery: %v", err)
	}
	return d
}

// queueEmail queues an alert to an email channel with these recipients and returns the
// channel's ID.
func queueEmail(t *testing.T, s *testutil.TestDB, ctx context.Context, name string, recipients ...string) uuid.UUID {
	t.Helper()
	config, err := json.Marshal(map[string][]string{"recipients": recipients})
	if err != nil {
		t.Fatal(err)
	}
	return queueDeliveryForStoredConfig(t, s, ctx, name, "email", string(config))
}

// newEmailWorker returns a worker that sends through smtp, and its log.
func newEmailWorker(t *testing.T, s *testutil.TestDB, smtp *testutil.ScriptedSMTP, maxAttempts int) (*notify.Worker, *notify.LogCapture) {
	t.Helper()
	w := notify.NewWorker(s.Store, receiverClient(t), notify.WorkerConfig{
		ClaimBatchSize:      10,
		MaxAttempts:         maxAttempts,
		BackoffBaseSeconds:  1,
		MaxConcurrentPerOrg: 4,
	}, notify.FixedSMTP(scriptedConfig(smtp)), "https://cvert.example.com", notify.SecretKeys)
	return w, notify.CaptureLog(w)
}

func scriptedConfig(smtp *testutil.ScriptedSMTP) notify.SmtpConfig {
	return notify.SmtpConfig{Host: smtp.Host, Port: smtp.Port, From: "cvert@example.com"}
}

// answerFor returns a script's Rcpt function that gives reply for address and accepts the
// others.
func answerFor(address, reply string) func(string, int) string {
	return func(asked string, _ int) string {
		if asked == address {
			return reply
		}
		return ""
	}
}

func assertReceived(t *testing.T, smtp *testutil.ScriptedSMTP, want map[string]int) {
	t.Helper()
	if got := smtp.Received(); !maps.Equal(got, want) {
		t.Errorf("messages received = %v, want %v", got, want)
	}
}

func assertAsked(t *testing.T, smtp *testutil.ScriptedSMTP, want ...string) {
	t.Helper()
	if got := smtp.Asked(); !slices.Equal(got, want) {
		t.Errorf("recipients the server was asked about = %v, want %v", got, want)
	}
}

func assertForOrg(t *testing.T, d emailDelivery, want string) {
	t.Helper()
	if d.lastErrorForOrg.String != want {
		t.Errorf("last_error_for_org = %q, want %q", d.lastErrorForOrg.String, want)
	}
}

func TestWorker_EmailRefusedRecipientDoesNotStopTheOthers(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	smtp := testutil.NewScriptedSMTP(t, testutil.SMTPScript{
		Rcpt: answerFor("left@example.com", "550 5.1.1 mx7.internal.example: no such user"),
	})
	chanID := queueEmail(t, s, ctx, "EmailRefused", "ana@example.com", "Left <left@example.com>", "bo@example.com")
	w, logs := newEmailWorker(t, s, smtp, 3)

	runClaimUntilAttempted(t, s, ctx, w)

	assertReceived(t, smtp, map[string]int{"ana@example.com": 1, "bo@example.com": 1})
	d := readEmailDelivery(t, s, ctx, chanID)
	if d.status != "succeeded" || !d.delivered || d.attemptCount != 1 {
		t.Errorf("delivery = %+v, want succeeded and delivered after 1 try that did not reach everyone", d)
	}
	assertForOrg(t, d, "the mail server refused 1 of 3 recipients: left@example.com; the other 2 have the message")
	if !strings.Contains(d.lastError.String, "mx7.internal.example: no such user") {
		t.Errorf("last_error = %q, want the server's answer in it", d.lastError.String)
	}
	assertLogged(t, logs, slog.LevelWarn, "email reached only some of its recipients", "err="+strconv.Quote(d.lastError.String))

	// The recipients still do not see each other.
	for _, m := range smtp.Mails() {
		for _, address := range []string{"ana@", "bo@", "left@"} {
			if strings.Contains(m.Raw, address) {
				t.Errorf("the message names a recipient (%s):\n%s", address, m.Raw)
			}
		}
	}
}

func TestWorker_EmailDeferredRecipientIsTriedAgainAlone(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	smtp := testutil.NewScriptedSMTP(t, testutil.SMTPScript{
		Rcpt: func(address string, asked int) string {
			if address == "grey@example.com" && asked == 1 {
				return "451 4.7.1 greylisted, try again"
			}
			return ""
		},
	})
	chanID := queueEmail(t, s, ctx, "EmailDeferred", "ana@example.com", "grey@example.com", "bo@example.com")
	w, logs := newEmailWorker(t, s, smtp, 3)

	runClaimUntilAttempted(t, s, ctx, w)

	assertReceived(t, smtp, map[string]int{"ana@example.com": 1, "bo@example.com": 1})
	d := readEmailDelivery(t, s, ctx, chanID)
	if d.status != "pending" || d.attemptCount != 1 {
		t.Fatalf("delivery = %+v, want pending after 1 try", d)
	}
	assertForOrg(t, d, "the message has not reached 1 of 3 recipients: grey@example.com; the other 2 have the message")
	assertLogged(t, logs, slog.LevelWarn, "delivery failed", "err="+strconv.Quote(d.lastError.String), "attempt=1")

	retryNow(t, s, ctx, w, d.id)

	assertReceived(t, smtp, map[string]int{"ana@example.com": 1, "bo@example.com": 1, "grey@example.com": 1})
	assertAsked(t, smtp, "ana@example.com", "grey@example.com", "bo@example.com", "grey@example.com")
	d = readEmailDelivery(t, s, ctx, chanID)
	if d.status != "succeeded" || d.lastError.Valid || d.lastErrorForOrg.Valid {
		t.Errorf("delivery = %+v, want succeeded with no error, because everyone has the message", d)
	}
}

// A server out of room for recipients in one message answers 452, or 552 where it follows
// an older standard. The rest get the message with the next try.
func TestWorker_EmailTooManyRecipients(t *testing.T) {
	t.Parallel()
	for _, reply := range []string{"452 4.5.3 too many recipients", "552 too many recipients"} {
		t.Run(reply[:3], func(t *testing.T) {
			t.Parallel()
			s := testutil.NewTestDB(t)
			ctx := context.Background()
			smtp := testutil.NewScriptedSMTP(t, testutil.SMTPScript{
				Rcpt: func(address string, asked int) string {
					if address != "a@example.com" && asked == 1 {
						return reply
					}
					return ""
				},
			})
			chanID := queueEmail(t, s, ctx, "EmailTooMany", "a@example.com", "b@example.com", "c@example.com")
			w, _ := newEmailWorker(t, s, smtp, 3)

			runClaimUntilAttempted(t, s, ctx, w)
			retryNow(t, s, ctx, w, readEmailDelivery(t, s, ctx, chanID).id)

			assertReceived(t, smtp, map[string]int{"a@example.com": 1, "b@example.com": 1, "c@example.com": 1})
			if d := readEmailDelivery(t, s, ctx, chanID); d.status != "succeeded" || d.lastError.Valid {
				t.Errorf("delivery = %+v, want succeeded with no error", d)
			}
		})
	}
}

// Trying again cannot help an instance that has no mail server.
func TestWorker_EmailNoMailServer(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	chanID := queueEmail(t, s, ctx, "EmailNoServer", "ana@example.com")
	w := newTestWorker(s, receiverClient(t), notify.WorkerConfig{ClaimBatchSize: 10, MaxAttempts: 3, BackoffBaseSeconds: 1, MaxConcurrentPerOrg: 4})
	notify.CaptureLog(w)

	runClaimUntilAttempted(t, s, ctx, w)

	d := readEmailDelivery(t, s, ctx, chanID)
	if d.status != "failed" || d.attemptCount != 1 {
		t.Errorf("delivery = %+v, want failed at the first try", d)
	}
	assertForOrg(t, d, notify.ErrNoMailServer.Error())
}

// A recipient that the server defers at every try is named once no try is left.
func TestWorker_EmailDeferredToTheLastAttempt(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	smtp := testutil.NewScriptedSMTP(t, testutil.SMTPScript{
		Rcpt: func(address string, _ int) string {
			switch address {
			case "full@example.com":
				return "452 4.2.2 mailbox full"
			case "left@example.com":
				return "550 5.1.1 no such user"
			}
			return ""
		},
	})
	chanID := queueEmail(t, s, ctx, "EmailDeferredLast", "full@example.com", "left@example.com", "ana@example.com")
	w, _ := newEmailWorker(t, s, smtp, 2)

	runClaimUntilAttempted(t, s, ctx, w)
	d := readEmailDelivery(t, s, ctx, chanID)
	if d.status != "pending" {
		t.Fatalf("delivery = %+v, want pending after 1 of 2 tries", d)
	}
	retryNow(t, s, ctx, w, d.id)

	assertReceived(t, smtp, map[string]int{"ana@example.com": 1})
	assertAsked(t, smtp, "full@example.com", "left@example.com", "ana@example.com", "full@example.com")
	d = readEmailDelivery(t, s, ctx, chanID)
	if d.status != "succeeded" || !d.delivered || d.attemptCount != 2 {
		t.Errorf("delivery = %+v, want succeeded after 2 tries", d)
	}
	assertForOrg(t, d, "the mail server refused 1 of 3 recipients: left@example.com; the message has not reached 1 of 3 recipients: full@example.com; the other recipient has the message")
}

func TestWorker_EmailAllRecipientsRefused(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	refusing := true
	smtp := testutil.NewScriptedSMTP(t, testutil.SMTPScript{
		Rcpt: func(string, int) string {
			if refusing {
				return "550 5.1.1 no such user"
			}
			return ""
		},
	})
	chanID := queueEmail(t, s, ctx, "EmailAllRefused", "a@example.com", "b@example.com")
	w, logs := newEmailWorker(t, s, smtp, 3)

	runClaimUntilAttempted(t, s, ctx, w)

	d := readEmailDelivery(t, s, ctx, chanID)
	if d.status != "failed" || d.delivered || d.attemptCount != 1 {
		t.Errorf("delivery = %+v, want failed at the first try", d)
	}
	assertForOrg(t, d, "the mail server refused 2 of 2 recipients: a@example.com, b@example.com")
	assertLogged(t, logs, slog.LevelWarn, "permanent delivery failure", "err="+strconv.Quote(d.lastError.String))
	assertReceived(t, smtp, map[string]int{})

	// Sending it again asks the server about both again.
	refusing = false //nolint:govet // the worker is idle: no connection reads it
	if replayed, err := s.ReplayDelivery(ctx, d.id, d.orgID); err != nil || !replayed {
		t.Fatalf("ReplayDelivery = (%v, %v), want (true, nil)", replayed, err)
	}
	retryNow(t, s, ctx, w, d.id)
	assertReceived(t, smtp, map[string]int{"a@example.com": 1, "b@example.com": 1})
	if d = readEmailDelivery(t, s, ctx, chanID); d.status != "succeeded" || d.lastError.Valid {
		t.Errorf("delivery after the replay = %+v, want succeeded with no error", d)
	}
}

func TestWorker_EmailAcceptedThenConnectionLost(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	smtp := testutil.NewScriptedSMTP(t, testutil.SMTPScript{AfterMessage: testutil.HangUp})
	chanID := queueEmail(t, s, ctx, "EmailDropped", "a@example.com", "b@example.com")
	w, _ := newEmailWorker(t, s, smtp, 3)

	runClaimUntilAttempted(t, s, ctx, w)

	assertReceived(t, smtp, map[string]int{"a@example.com": 1, "b@example.com": 1})
	if d := readEmailDelivery(t, s, ctx, chanID); d.status != "succeeded" || d.attemptCount != 0 || d.lastError.Valid {
		t.Errorf("delivery = %+v, want succeeded at the first try with no error", d)
	}
}

// A server can hang up while it is asked about recipients, for example after too many
// refusals. Nobody has the message then, and the retry skips those already refused.
func TestWorker_EmailServerHangsUpAmongRecipients(t *testing.T) {
	t.Parallel()
	for name, reply := range map[string]string{
		"without an answer": testutil.HangUp,
		"with a 421":        "421 4.7.0 too many errors",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := testutil.NewTestDB(t)
			ctx := context.Background()
			smtp := testutil.NewScriptedSMTP(t, testutil.SMTPScript{
				Rcpt: func(address string, asked int) string {
					switch {
					case address == "left@example.com":
						return "550 5.1.1 no such user"
					case address == "bo@example.com" && asked == 1:
						return reply
					}
					return ""
				},
			})
			chanID := queueEmail(t, s, ctx, "EmailHangUp", "ana@example.com", "left@example.com", "bo@example.com", "cy@example.com")
			w, _ := newEmailWorker(t, s, smtp, 3)

			runClaimUntilAttempted(t, s, ctx, w)

			assertReceived(t, smtp, map[string]int{})
			d := readEmailDelivery(t, s, ctx, chanID)
			if d.status != "pending" || d.attemptCount != 1 {
				t.Fatalf("delivery = %+v, want pending after 1 try", d)
			}
			assertForOrg(t, d, "the mail server refused 1 of 4 recipients: left@example.com; the message has not reached 3 of 4 recipients: ana@example.com, bo@example.com, cy@example.com")

			retryNow(t, s, ctx, w, d.id)

			assertReceived(t, smtp, map[string]int{"ana@example.com": 1, "bo@example.com": 1, "cy@example.com": 1})
			assertAsked(t, smtp, "ana@example.com", "left@example.com", "bo@example.com", "ana@example.com", "bo@example.com", "cy@example.com")
			d = readEmailDelivery(t, s, ctx, chanID)
			if d.status != "succeeded" {
				t.Errorf("delivery = %+v, want succeeded", d)
			}
			assertForOrg(t, d, "the mail server refused 1 of 4 recipients: left@example.com; the other 3 have the message")
		})
	}
}

// The server's answer to the message itself concerns every recipient at once and says
// nothing about one of them.
func TestWorker_EmailMessageAnswers(t *testing.T) {
	t.Parallel()
	once := func(reply string) func() string {
		first := true
		return func() string {
			if first {
				first = false
				return reply
			}
			return ""
		}
	}
	message := func(reply string) func([]string) string {
		answer := once(reply)
		return func([]string) string { return answer() }
	}
	for _, tc := range []struct {
		name       string
		script     testutil.SMTPScript
		wantStatus string // after the first try
	}{
		{"refused after the text", testutil.SMTPScript{Message: message("554 5.7.1 mx7.internal.example: spam")}, "failed"},
		{"refused before the text", testutil.SMTPScript{Data: once("554 5.5.1 no")}, "failed"},
		{"sender refused", testutil.SMTPScript{Mail: once("553 5.1.8 mx7.internal.example: sender not allowed")}, "failed"},
		{"deferred after the text", testutil.SMTPScript{Message: message("451 4.3.0 mx7.internal.example: later")}, "pending"},
		{"deferred before the text", testutil.SMTPScript{Data: once("451 4.3.0 later")}, "pending"},
		{"sender deferred", testutil.SMTPScript{Mail: once("451 4.3.0 later")}, "pending"},
		{"hung up after the text", testutil.SMTPScript{Message: message(testutil.HangUp)}, "pending"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := testutil.NewTestDB(t)
			ctx := context.Background()
			smtp := testutil.NewScriptedSMTP(t, tc.script)
			chanID := queueEmail(t, s, ctx, "EmailMessageAnswer", "a@example.com", "b@example.com")
			w, _ := newEmailWorker(t, s, smtp, 3)

			runClaimUntilAttempted(t, s, ctx, w)

			assertReceived(t, smtp, map[string]int{})
			d := readEmailDelivery(t, s, ctx, chanID)
			if d.status != tc.wantStatus || len(d.accepted)+len(d.refused) != 0 {
				t.Errorf("delivery = %+v, want %s with no recipient's answer recorded", d, tc.wantStatus)
			}
			assertForOrg(t, d, notify.ErrCauseWithheld.Error())
			if tc.wantStatus == "pending" {
				retryNow(t, s, ctx, w, d.id)
				assertReceived(t, smtp, map[string]int{"a@example.com": 1, "b@example.com": 1})
			}
		})
	}
}

// A channel edited between two tries: an added recipient gets the message, a removed one is
// not tried again, and nobody who has it gets it twice, however the address is written.
func TestWorker_EmailRecipientsEditedBetweenTries(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	smtp := testutil.NewScriptedSMTP(t, testutil.SMTPScript{Rcpt: answerFor("full@example.com", "452 4.2.2 full")})
	chanID := queueEmail(t, s, ctx, "EmailEdited", "ANA@example.com", "full@example.com")
	w, _ := newEmailWorker(t, s, smtp, 3)
	runClaimUntilAttempted(t, s, ctx, w)

	if _, err := s.DB().ExecContext(ctx, `UPDATE notification_channels SET config = $2 WHERE id = $1`,
		chanID, `{"recipients":["Ana <ana@Example.com>","cy@example.com"]}`); err != nil {
		t.Fatalf("edit channel: %v", err)
	}
	retryNow(t, s, ctx, w, readEmailDelivery(t, s, ctx, chanID).id)

	assertReceived(t, smtp, map[string]int{"ANA@example.com": 1, "cy@example.com": 1})
	if d := readEmailDelivery(t, s, ctx, chanID); d.status != "succeeded" || d.lastError.Valid {
		t.Errorf("delivery = %+v, want succeeded with no error", d)
	}
}

// The tries end for another reason than the mail server's answer: the delivery still
// reached somebody, and the org reads who did not get it.
func TestWorker_EmailLaterTryNotSent(t *testing.T) {
	t.Parallel()
	const wantForOrg = "the message has not reached 1 of 2 recipients: full@example.com; the other recipient has the message"
	for _, tc := range []struct {
		name  string
		spoil func(t *testing.T, s *testutil.TestDB, ctx context.Context, w *notify.Worker, chanID uuid.UUID)
		tries int
	}{
		{"claim not renewed at the last try", func(_ *testing.T, _ *testutil.TestDB, _ context.Context, w *notify.Worker, _ uuid.UUID) {
			notify.FailClaimRenewalOnce(w, 1, errors.New("database is away"))
		}, 2},
		{"payload no longer readable", func(t *testing.T, s *testutil.TestDB, ctx context.Context, _ *notify.Worker, _ uuid.UUID) {
			t.Helper()
			if _, err := s.DB().ExecContext(ctx, `UPDATE notification_deliveries SET payload = '{}'`); err != nil {
				t.Fatal(err)
			}
		}, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := testutil.NewTestDB(t)
			ctx := context.Background()
			smtp := testutil.NewScriptedSMTP(t, testutil.SMTPScript{Rcpt: answerFor("full@example.com", "452 4.2.2 full")})
			chanID := queueEmail(t, s, ctx, "EmailLater", "ana@example.com", "full@example.com")
			w, _ := newEmailWorker(t, s, smtp, tc.tries)
			runClaimUntilAttempted(t, s, ctx, w)

			tc.spoil(t, s, ctx, w, chanID)
			retryNow(t, s, ctx, w, readEmailDelivery(t, s, ctx, chanID).id)

			d := readEmailDelivery(t, s, ctx, chanID)
			if d.status != "succeeded" || d.attemptCount != 2 {
				t.Errorf("delivery = %+v, want succeeded after 2 tries", d)
			}
			assertForOrg(t, d, wantForOrg)
			assertReceived(t, smtp, map[string]int{"ana@example.com": 1})
		})
	}
}

// The channel cannot be read at the last try: who is in it is not known then, only how many
// have the message.
func TestWorker_EmailChannelUnreadableAtLastTry(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	smtp := testutil.NewScriptedSMTP(t, testutil.SMTPScript{Rcpt: answerFor("full@example.com", "452 4.2.2 full")})
	chanID := queueEmail(t, s, ctx, "EmailChannelRead", "ana@example.com", "full@example.com")
	w, logs := newEmailWorker(t, s, smtp, 2)
	runClaimUntilAttempted(t, s, ctx, w)

	notify.BeforeChannelLookup(w, func(context.Context, int) error { return errors.New("10.0.0.7: connection reset") })
	retryNow(t, s, ctx, w, readEmailDelivery(t, s, ctx, chanID).id)

	d := readEmailDelivery(t, s, ctx, chanID)
	if d.status != "succeeded" || !d.delivered {
		t.Errorf("delivery = %+v, want succeeded", d)
	}
	assertForOrg(t, d, "the message reached 1 recipient; for the others: "+notify.ErrCauseWithheld.Error())
	assertLogged(t, logs, slog.LevelWarn, "email reached only some of its recipients", "attempt=2")
}

// A channel deleted between tries ends its delivery. The message that one recipient has is
// not taken back.
func TestWorker_EmailChannelDeletedBetweenTries(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	smtp := testutil.NewScriptedSMTP(t, testutil.SMTPScript{Rcpt: answerFor("full@example.com", "452 4.2.2 full")})
	chanID := queueEmail(t, s, ctx, "EmailChannelDeleted", "ana@example.com", "full@example.com")
	w, _ := newEmailWorker(t, s, smtp, 3)
	runClaimUntilAttempted(t, s, ctx, w)

	d := readEmailDelivery(t, s, ctx, chanID)
	if err := s.SoftDeleteNotificationChannel(ctx, d.orgID, chanID); err != nil {
		t.Fatal(err)
	}
	retryNow(t, s, ctx, w, d.id)

	if d = readEmailDelivery(t, s, ctx, chanID); d.status != "succeeded" {
		t.Errorf("delivery = %+v, want succeeded", d)
	}
	assertForOrg(t, d, "the message reached 1 recipient; for the others: channel lookup failed")
}

// An answer that could not be recorded is unknown to the next try, which sends again. A
// database error is no answer of the mail server, whatever digits it holds.
func TestWorker_EmailRecipientsNotRecorded(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	smtp := testutil.NewScriptedSMTP(t, testutil.SMTPScript{})
	chanID := queueEmail(t, s, ctx, "EmailNotRecorded", "ana@example.com")
	w, _ := newEmailWorker(t, s, smtp, 3)
	notify.FailRecipientsRecord(w, errors.New("could not read block 550 in file"))

	runClaimUntilAttempted(t, s, ctx, w)

	d := readEmailDelivery(t, s, ctx, chanID)
	if d.status != "pending" || d.lastError.String != "recording the recipients failed: could not read block 550 in file" {
		t.Errorf("delivery = %+v, want pending with the database's error", d)
	}
	assertForOrg(t, d, notify.ErrCauseWithheld.Error())
}

// A worker that stalls after it renewed its claim, until the time for sending is over,
// sends nothing: another claim can own the delivery by then.
func TestWorker_EmailNotSentAfterItsTime(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	smtp := testutil.NewScriptedSMTP(t, testutil.SMTPScript{})
	chanID := queueEmail(t, s, ctx, "EmailStalled", "ana@example.com")
	w, _ := newEmailWorker(t, s, smtp, 3)
	const timeout = 2 * time.Second
	notify.SetEmailTimeout(w, timeout)
	notify.AfterClaimRenewal(w, 1, func() { time.Sleep(timeout) })

	runClaimUntilAttempted(t, s, ctx, w)

	assertReceived(t, smtp, map[string]int{})
	if d := readEmailDelivery(t, s, ctx, chanID); d.status != "pending" || d.attemptCount != 1 {
		t.Errorf("delivery = %+v, want pending after 1 try", d)
	}
}

// Every answer of a try is recorded, but its end is not (the process stopped): the next
// claim has nobody left to send to and records the end.
func TestWorker_EmailEndNotRecorded(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	smtp := testutil.NewScriptedSMTP(t, testutil.SMTPScript{})
	chanID := queueEmail(t, s, ctx, "EmailEnd", "ana@example.com", "left@example.com")
	d := readEmailDelivery(t, s, ctx, chanID)
	claim := s.ClaimDeliveryWhenDue(t, ctx, d.id)
	if owned, err := s.RecordEmailRecipients(ctx, claim, []string{"ana@example.com"}, []string{"left@example.com"}); err != nil || !owned {
		t.Fatalf("RecordEmailRecipients = (%v, %v), want (true, nil)", owned, err)
	}
	if err := s.ResetStuckDeliveries(ctx, 0); err != nil {
		t.Fatal(err)
	}
	w, _ := newEmailWorker(t, s, smtp, 3)
	retryNow(t, s, ctx, w, d.id)

	if n := smtp.Connections(); n != 0 {
		t.Errorf("connections = %d, want 0", n)
	}
	d = readEmailDelivery(t, s, ctx, chanID)
	if d.status != "succeeded" {
		t.Errorf("delivery = %+v, want succeeded", d)
	}
	assertForOrg(t, d, "the mail server refused 1 of 2 recipients: left@example.com; the other recipient has the message")
}

// Another claim owns the delivery by the time the message is about to be sent.
func TestWorker_EmailNotSentWithoutTheClaim(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	smtp := testutil.NewScriptedSMTP(t, testutil.SMTPScript{})
	chanID := queueEmail(t, s, ctx, "EmailClaimLost", "ana@example.com")
	w, logs := newEmailWorker(t, s, smtp, 3)
	notify.BeforeChannelLookup(w, func(ctx context.Context, _ int) error {
		_, err := s.DB().ExecContext(ctx,
			`UPDATE notification_deliveries SET last_attempted_at = last_attempted_at + interval '1 minute' WHERE channel_id = $1`, chanID)
		return err
	})

	runClaimUntilAttempted(t, s, ctx, w)

	assertReceived(t, smtp, map[string]int{})
	if d := readEmailDelivery(t, s, ctx, chanID); d.status != "processing" || d.lastError.Valid {
		t.Errorf("delivery = %+v, want processing under the other claim", d)
	}
	assertLogged(t, logs, slog.LevelWarn, "delivery no longer processing under this claim; result not recorded", "result=\"sending stopped\"")
}

// Another claim owns the delivery by the time the server takes the message: the worker
// leaves the record to that claim.
func TestWorker_EmailClaimLostWhileSending(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	var chanID uuid.UUID
	smtp := testutil.NewScriptedSMTP(t, testutil.SMTPScript{Message: func([]string) string {
		if _, err := s.DB().ExecContext(ctx,
			`UPDATE notification_deliveries SET last_attempted_at = last_attempted_at + interval '1 minute' WHERE channel_id = $1`, chanID); err != nil {
			t.Errorf("take the claim: %v", err)
		}
		return ""
	}})
	chanID = queueEmail(t, s, ctx, "EmailClaimLostSending", "ana@example.com")
	w, logs := newEmailWorker(t, s, smtp, 3)

	runClaimUntilAttempted(t, s, ctx, w)

	assertReceived(t, smtp, map[string]int{"ana@example.com": 1})
	if d := readEmailDelivery(t, s, ctx, chanID); d.status != "processing" || d.delivered || d.lastError.Valid {
		t.Errorf("delivery = %+v, want processing under the other claim", d)
	}
	assertLogged(t, logs, slog.LevelWarn, "delivery no longer processing under this claim; result not recorded", "result=\"sending stopped\"")
}

// The largest channel takes one connection and one message.
func TestWorker_EmailFiftyRecipients(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	recipients := make([]string, 50)
	want := map[string]int{}
	for i := range recipients {
		recipients[i] = fmt.Sprintf("r%d@example.com", i)
		want[recipients[i]] = 1
	}
	delete(want, "r7@example.com")
	smtp := testutil.NewScriptedSMTP(t, testutil.SMTPScript{Rcpt: answerFor("r7@example.com", "550 5.1.1 no such user")})
	chanID := queueEmail(t, s, ctx, "EmailFifty", recipients...)
	w, _ := newEmailWorker(t, s, smtp, 3)

	runClaimUntilAttempted(t, s, ctx, w)

	assertReceived(t, smtp, want)
	if smtp.Connections() != 1 || len(smtp.Mails()) != 1 {
		t.Errorf("%d connections and %d messages, want 1 and 1", smtp.Connections(), len(smtp.Mails()))
	}
	assertForOrg(t, readEmailDelivery(t, s, ctx, chanID), "the mail server refused 1 of 50 recipients: r7@example.com; the other 49 have the message")
}

// A server that is slow to answer about recipients does not keep the message from those it
// has accepted.
func TestEmailSendToEach_StopsAsking(t *testing.T) {
	t.Parallel()
	smtp := testutil.NewScriptedSMTP(t, testutil.SMTPScript{})
	// The limit is negative so that it has passed at the first look at the clock: with a limit
	// of 0, two readings of a coarse clock can be equal.
	outcome := notify.EmailSendToEachWithin(context.Background(), scriptedConfig(smtp), -time.Second, time.Minute, time.Minute, time.Minute,
		[]string{"a@example.com", "b@example.com", "c@example.com"})

	if !slices.Equal(outcome.Accepted, []string{"a@example.com"}) || !slices.Equal(outcome.Waiting, []string{"b@example.com", "c@example.com"}) {
		t.Errorf("outcome = %+v, want a accepted, b and c waiting", outcome)
	}
	assertReceived(t, smtp, map[string]int{"a@example.com": 1})
	if got, want := notify.ErrorForOrg(outcome.Err()).Error(), "the message has not reached 2 of 3 recipients: b@example.com, c@example.com; the other recipient has the message"; got != want {
		t.Errorf("text for the org = %q, want %q", got, want)
	}
}

// The time for connecting and signing in covers every step of it together, so a server that is
// slow at each step does not hold the delivery for longer than the stuck threshold allows for.
func TestEmailSend_ConnectingTakesTooLong(t *testing.T) {
	t.Parallel()
	const limit = 900 * time.Millisecond
	slow := func() string { time.Sleep(limit * 2 / 3); return "" }
	smtp := testutil.NewScriptedSMTP(t, testutil.SMTPScript{Greeting: slow, Hello: slow})

	err := notify.EmailSendSignedInWithin(context.Background(), scriptedConfig(smtp), limit, "a@example.com")

	if !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "use of closed network connection") {
		t.Errorf("error = %v, want one that says the time was over and the connection closed", err)
	}
	assertReceived(t, smtp, map[string]int{})
}

// The caller's deadline also ends the wait for the answer to QUIT.
func TestEmailSendToEach_QuitWithinCallersTime(t *testing.T) {
	t.Parallel()
	smtp := testutil.NewScriptedSMTP(t, testutil.SMTPScript{AfterMessage: testutil.NoAnswer})
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	start := time.Now()
	outcome := notify.EmailSendToEachWithin(ctx, scriptedConfig(smtp), time.Minute, time.Minute, time.Minute, time.Minute, []string{"a@example.com"})

	if err := outcome.Err(); err != nil {
		t.Errorf("error = %v, want none: the message was accepted", err)
	}
	if took := time.Since(start); took > 30*time.Second {
		t.Errorf("took %v, want an end at the caller's deadline of 2 s", took)
	}
}

// Nothing is sent, and no password, when the connection is not as safe as it is meant to be.
func TestEmailSend_ConnectionNotSafe(t *testing.T) {
	t.Parallel()
	hello := func(extensions ...string) func() string {
		return func() string { return "250-scripted\r\n250 " + strings.Join(extensions, "\r\n250 ") }
	}
	for name, tc := range map[string]struct {
		script         testutil.SMTPScript
		host, username string
		tls            bool
		wantError      string
	}{
		"SMTP_TLS and a server without STARTTLS": {tls: true, wantError: "does not support STARTTLS"},
		// The server offers STARTTLS and then does not start it.
		"STARTTLS fails":             {script: testutil.SMTPScript{Hello: hello("STARTTLS")}, wantError: "dial failed"},
		"no sign-in offered":         {username: "cvert", wantError: "does not support SMTP AUTH"},
		"sign-in without encryption": {script: testutil.SMTPScript{Hello: hello("AUTH PLAIN")}, host: "LOCALHOST", username: "cvert", wantError: "unencrypted connection"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			smtp := testutil.NewScriptedSMTP(t, tc.script)
			cfg := scriptedConfig(smtp)
			cfg.TLS, cfg.Username, cfg.Password = tc.tls, tc.username, "secret"
			if tc.host != "" { // go-mail signs in without encryption at "localhost" and "127.0.0.1"
				cfg.Host = tc.host
			}
			err := notify.EmailSend(context.Background(), cfg, []string{"a@example.com"}, "Subject", "<p>Text</p>", "Text")
			if err == nil || !strings.Contains(err.Error(), tc.wantError) {
				t.Errorf("error = %v, want one that contains %q", err, tc.wantError)
			}
			if got := smtp.Asked(); len(got) > 0 {
				t.Errorf("the server was asked about %v, want nobody", got)
			}
		})
	}
}

// The port is the configured one, also when it is 25.
func TestEmailSend_ConfiguredPort(t *testing.T) {
	t.Parallel()
	for _, port := range []int{25, 587, 2525} {
		for _, tls := range []bool{false, true} {
			got, err := notify.MailServerAddress(notify.SmtpConfig{Host: "mail.example.com", Port: port, TLS: tls})
			if want := fmt.Sprintf("mail.example.com:%d", port); err != nil || got != want {
				t.Errorf("port %d, TLS %v: connects to (%q, %v), want %q", port, tls, got, err, want)
			}
		}
	}
}

// A server that is slow to answer about the sender leaves less time to ask about recipients:
// otherwise the envelope's limit would end every attempt before the message is sent.
func TestEmailSendToEach_SlowAboutTheSender(t *testing.T) {
	t.Parallel()
	const ask = 300 * time.Millisecond
	smtp := testutil.NewScriptedSMTP(t, testutil.SMTPScript{Mail: func() string { time.Sleep(ask); return "" }})
	outcome := notify.EmailSendToEachWithin(context.Background(), scriptedConfig(smtp), ask, time.Minute, time.Minute, time.Minute,
		[]string{"a@example.com", "b@example.com"})

	if !slices.Equal(outcome.Accepted, []string{"a@example.com"}) || !slices.Equal(outcome.Waiting, []string{"b@example.com"}) {
		t.Errorf("outcome = %+v, want a accepted and b waiting", outcome)
	}
}

// A server that stops answering is given up after the step's time limit.
func TestEmailSendToEach_NoAnswer(t *testing.T) {
	t.Parallel()
	const short = 300 * time.Millisecond
	for _, tc := range []struct {
		name                    string
		script                  testutil.SMTPScript
		envelope, message, quit time.Duration
		wantAccepted            bool
	}{
		{"to a recipient", testutil.SMTPScript{Rcpt: answerFor("b@example.com", testutil.NoAnswer)}, short, time.Minute, time.Minute, false},
		{"to the message", testutil.SMTPScript{Message: func([]string) string { return testutil.NoAnswer }}, time.Minute, short, time.Minute, false},
		{"to the QUIT", testutil.SMTPScript{AfterMessage: testutil.NoAnswer}, time.Minute, time.Minute, short, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			smtp := testutil.NewScriptedSMTP(t, tc.script)
			start := time.Now()
			outcome := notify.EmailSendToEachWithin(context.Background(), scriptedConfig(smtp), time.Minute, tc.envelope, tc.message, tc.quit,
				[]string{"a@example.com", "b@example.com"})

			if took := time.Since(start); took > 30*time.Second {
				t.Errorf("took %v, want about %v", took, short)
			}
			if tc.wantAccepted {
				if err := outcome.Err(); err != nil {
					t.Errorf("Err() = %v, want nil: the server has the message", err)
				}
				return
			}
			if len(outcome.Waiting) != 2 || outcome.Err() == nil {
				t.Errorf("outcome = %+v, want both waiting", outcome)
			}
		})
	}
}

// A caller's deadline ends the exchange with a server that does not answer.
func TestEmailSendToEach_CallersDeadline(t *testing.T) {
	t.Parallel()
	smtp := testutil.NewScriptedSMTP(t, testutil.SMTPScript{Message: func([]string) string { return testutil.NoAnswer }})
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	start := time.Now()
	outcome := notify.EmailSendToEachWithin(ctx, scriptedConfig(smtp), time.Minute, time.Minute, time.Minute, time.Minute, []string{"a@example.com"})

	if took := time.Since(start); took > 30*time.Second || !slices.Equal(outcome.Waiting, []string{"a@example.com"}) {
		t.Errorf("outcome = %+v after %v, want a waiting after about 1s", outcome, took)
	}
}

func TestEmailSend_NoMailServer(t *testing.T) {
	t.Parallel()
	err := notify.EmailSend(context.Background(), notify.SmtpConfig{Port: 25, From: "cvert@example.com"},
		[]string{"a@example.com"}, "Subject", "<p>Text</p>", "Text")
	if !errors.Is(err, notify.ErrNoMailServer) || notify.ErrorForOrg(err).Error() != notify.ErrNoMailServer.Error() {
		t.Errorf("EmailSend = %v, for the org %v, want ErrNoMailServer for both", err, notify.ErrorForOrg(err))
	}
}

// Every sender of mail relies on this: an error means that the message can be sent again.
func TestEmailSend_AcceptedMessageIsNoError(t *testing.T) { //nolint:paralleltest // captures the default log
	for name, after := range map[string]string{"hangs up": testutil.HangUp, "refuses to end": "451 4.3.0 broken"} {
		t.Run(name, func(t *testing.T) { //nolint:paralleltest // captures the default log
			logs := testutil.CaptureDefaultLog(t, testutil.TextLog, nil)
			smtp := testutil.NewScriptedSMTP(t, testutil.SMTPScript{AfterMessage: after})
			if err := notify.EmailSend(context.Background(), scriptedConfig(smtp), []string{"a@example.com"}, "Code", "<p>1</p>", "1"); err != nil {
				t.Errorf("EmailSend = %v, want nil: the server has the message", err)
			}
			assertReceived(t, smtp, map[string]int{"a@example.com": 1})
			if !strings.Contains(logs.String(), "the mail server's connection failed after it accepted a message") {
				t.Errorf("the later error is not in the log:\n%s", logs)
			}
		})
	}
}
