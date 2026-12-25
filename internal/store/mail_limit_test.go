// ABOUTME: Tests of the hourly limit on the account mails of one kind: codes, reset links, verification links.
// ABOUTME: Covers what counts, the wait the refusal gives, and concurrent requests of one user.
package store_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// limitedMail is a kind of account mail with an hourly limit.
type limitedMail struct {
	name  string
	table string // holds a row for each mail
	send  func(ctx context.Context, s *testutil.TestDB, userID uuid.UUID, secret string, maxPerHour int) error
	use   func(t *testing.T, ctx context.Context, s *testutil.TestDB, userID uuid.UUID, secret string)
}

func limitedMails() []limitedMail {
	return []limitedMail{
		{"sign-in code", "mfa_challenges", sendCode, func(t *testing.T, ctx context.Context, s *testutil.TestDB, userID uuid.UUID, secret string) {
			t.Helper()
			if !guessCode(t, ctx, s, userID, secret) {
				t.Fatal("the code was refused")
			}
		}},
		{"reset link", "password_reset_tokens", func(ctx context.Context, s *testutil.TestDB, userID uuid.UUID, secret string, maxPerHour int) error {
			return s.CreatePasswordResetToken(ctx, userID, resetTokenHash(secret), time.Now().Add(time.Hour), maxPerHour)
		}, func(t *testing.T, ctx context.Context, s *testutil.TestDB, _ uuid.UUID, secret string) {
			t.Helper()
			if tok, _, err := s.ResetPassword(ctx, resetTokenHash(secret), "$argon2id$stub", 1); err != nil || tok == nil {
				t.Fatalf("ResetPassword = %v, %v, want a consumed token", tok, err)
			}
		}},
		{"verification link", "email_verification_tokens", func(ctx context.Context, s *testutil.TestDB, userID uuid.UUID, secret string, maxPerHour int) error {
			return s.CreateEmailVerificationToken(ctx, userID, resetTokenHash(secret), time.Now().Add(time.Hour), maxPerHour)
		}, func(t *testing.T, ctx context.Context, s *testutil.TestDB, _ uuid.UUID, secret string) {
			t.Helper()
			tok, err := s.GetEmailVerificationTokenByHash(ctx, resetTokenHash(secret))
			if err != nil || tok == nil {
				t.Fatalf("GetEmailVerificationTokenByHash = %v, %v, want a token", tok, err)
			}
			if err := s.MarkEmailVerificationTokenUsed(ctx, tok.ID); err != nil {
				t.Fatalf("MarkEmailVerificationTokenUsed: %v", err)
			}
		}},
	}
}

// stored returns the number of mails of the kind stored for the user.
func (m limitedMail) stored(t *testing.T, ctx context.Context, s *testutil.TestDB, userID uuid.UUID) int {
	t.Helper()
	return countRows(t, ctx, s, fmt.Sprintf(`SELECT count(*) FROM %s WHERE user_id = $1`, m.table), userID)
}

// backdate makes the user's mails of the kind older by age.
func (m limitedMail) backdate(t *testing.T, ctx context.Context, s *testutil.TestDB, userID uuid.UUID, age time.Duration) {
	t.Helper()
	if _, err := s.DB().ExecContext(ctx,
		fmt.Sprintf(`UPDATE %s SET created_at = created_at - make_interval(secs => $2) WHERE user_id = $1`, m.table),
		userID, age.Seconds()); err != nil {
		t.Fatalf("backdate %s: %v", m.table, err)
	}
}

// A refusal stores nothing and gives the wait until a mail can be sent: until so many of the
// counted mails are an hour old that fewer than the limit are left. Used ones count, and
// mails to another user do not.
func TestMailLimit_WaitUntilTheNextMail(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	for _, mail := range limitedMails() {
		t.Run(mail.name, func(t *testing.T) {
			user := s.MustCreateUser(t, ctx, uuid.NewString()+"@example.com", "Limited", "$argon2id$stub", 1)
			other := s.MustCreateUser(t, ctx, uuid.NewString()+"@example.com", "Other", "$argon2id$stub", 1)
			send := func(secret string, maxPerHour int) error {
				return mail.send(ctx, s, user.ID, user.ID.String()[:8]+secret, maxPerHour)
			}
			mustSend := func(secret string) {
				t.Helper()
				if err := send(secret, 3); err != nil {
					t.Fatalf("send %s: %v", secret, err)
				}
			}
			requireRefused := func(maxPerHour int, wait time.Duration) {
				t.Helper()
				var limit *store.MailLimitError
				if err := send("refused", maxPerHour); !errors.As(err, &limit) {
					t.Fatalf("limit %d: err = %v, want a MailLimitError", maxPerHour, err)
				}
				if diff := limit.RetryAfter - wait; diff < -time.Minute || diff > time.Second {
					t.Errorf("limit %d: wait = %v, want %v", maxPerHour, limit.RetryAfter, wait)
				}
			}

			mustSend("first")
			mail.use(t, ctx, s, user.ID, user.ID.String()[:8]+"first")
			mail.backdate(t, ctx, s, user.ID, 20*time.Minute)
			mustSend("second")
			mail.backdate(t, ctx, s, user.ID, 25*time.Minute)
			mustSend("third") // sent 45, 25 and 0 minutes ago

			requireRefused(3, 15*time.Minute)
			requireRefused(2, 35*time.Minute)
			requireRefused(1, time.Hour)
			requireRefused(0, time.Hour)
			if n := mail.stored(t, ctx, s, user.ID); n != 3 {
				t.Errorf("mails stored = %d, want 3", n)
			}
			if err := mail.send(ctx, s, other.ID, "other", 1); err != nil {
				t.Errorf("mail to another user: %v", err)
			}

			mail.backdate(t, ctx, s, user.ID, 16*time.Minute)
			mustSend("fourth")
			requireRefused(3, 19*time.Minute)
		})
	}
}

// Of two requests at the same moment for the last mail the limit allows, one gets it.
func TestMailLimit_ConcurrentRequestsShareTheLimit(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)

	for _, mail := range limitedMails() {
		t.Run(mail.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			user := s.MustCreateUser(t, ctx, uuid.NewString()+"@example.com", "Two Requests", "$argon2id$stub", 1)

			tx, err := s.DB().BeginTx(ctx, nil)
			if err != nil {
				t.Fatalf("begin: %v", err)
			}
			defer tx.Rollback() //nolint:errcheck // no-op once committed
			if _, err := tx.ExecContext(ctx, `SELECT 1 FROM users WHERE id = $1 FOR NO KEY UPDATE`, user.ID); err != nil {
				t.Fatalf("lock user: %v", err)
			}
			results := make(chan error, 2)
			finished := make(chan struct{}, 2)
			for _, secret := range []string{"111111", "222222"} {
				go func() {
					results <- mail.send(ctx, s, user.ID, secret, 1)
					finished <- struct{}{}
				}()
			}
			s.WaitForLockWaiters(t, ctx, "name: LockUserForCredentialChange", 2, finished)
			if err := tx.Commit(); err != nil {
				t.Fatalf("commit: %v", err)
			}

			first, second := <-results, <-results
			if first != nil {
				first, second = second, first
			}
			var limit *store.MailLimitError
			if first != nil || !errors.As(second, &limit) {
				t.Errorf("results = %v and %v, want one mail stored and one MailLimitError", first, second)
			}
			if n := mail.stored(t, ctx, s, user.ID); n != 1 {
				t.Errorf("mails stored = %d, want 1", n)
			}
		})
	}
}
