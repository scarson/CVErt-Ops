// ABOUTME: Tests of the hourly limit on emailed sign-in codes and of which code can still be used.
// ABOUTME: Covers what becomes of a code after it is sent, the cleanup of codes and concurrent requests.
package store_test

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/store"
	generated "github.com/scarson/cvert-ops/internal/store/generated"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// sendCode stores the code as one emailed to the user, who may be sent maxPerHour.
func sendCode(ctx context.Context, s *testutil.TestDB, userID uuid.UUID, code string, maxPerHour int) error {
	return s.CreateEmailOTPChallenge(ctx, userID, hashCode(code), time.Now().Add(10*time.Minute), maxPerHour)
}

// mustSendCode is sendCode for a code within the limit.
func mustSendCode(t *testing.T, ctx context.Context, s *testutil.TestDB, userID uuid.UUID, code string, maxPerHour int) {
	t.Helper()
	if err := sendCode(ctx, s, userID, code, maxPerHour); err != nil {
		t.Fatalf("send code %s: %v", code, err)
	}
}

// requireLimit checks that a further code is refused by the limit.
func requireLimit(t *testing.T, ctx context.Context, s *testutil.TestDB, userID uuid.UUID, maxPerHour int) {
	t.Helper()
	var limit *store.MailLimitError
	if err := sendCode(ctx, s, userID, "777777", maxPerHour); !errors.As(err, &limit) {
		t.Errorf("code over the limit of %d: err = %v, want a MailLimitError", maxPerHour, err)
	}
}

// guessCode reports whether the code is accepted as the user's emailed code.
func guessCode(t *testing.T, ctx context.Context, s *testutil.TestDB, userID uuid.UUID, code string) bool {
	t.Helper()
	accepted, _, err := s.VerifyEmailOTPChallenge(ctx, userID, hashCode(code), 3)
	if err != nil {
		t.Fatalf("VerifyEmailOTPChallenge: %v", err)
	}
	return accepted
}

// backdateChallenges makes the user's stored codes and remembered devices older by age and
// leaves their expiry.
func backdateChallenges(t *testing.T, ctx context.Context, s *testutil.TestDB, userID uuid.UUID, age time.Duration) {
	t.Helper()
	if _, err := s.DB().ExecContext(ctx,
		`UPDATE mfa_challenges SET created_at = created_at - make_interval(secs => $2) WHERE user_id = $1`,
		userID, age.Seconds()); err != nil {
		t.Fatalf("backdate challenges: %v", err)
	}
}

// A code counts toward the hourly limit for an hour from when it was sent, whatever becomes
// of it, and once it is used, refused for good or replaced it is not accepted again.
func TestCreateEmailOTPChallenge_EveryCodeSentInTheHourCounts(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	for _, tc := range []struct {
		name  string
		limit int // every code this case sends
		after func(t *testing.T, userID uuid.UUID)
	}{
		{"used", 1, func(t *testing.T, userID uuid.UUID) {
			if !guessCode(t, ctx, s, userID, "111111") {
				t.Fatal("the code was refused")
			}
		}},
		{"out of tries", 1, func(t *testing.T, userID uuid.UUID) {
			for range 3 {
				if guessCode(t, ctx, s, userID, "999999") {
					t.Fatal("a wrong code was accepted")
				}
			}
		}},
		{"replaced", 2, func(t *testing.T, userID uuid.UUID) {
			mustSendCode(t, ctx, s, userID, "222222", 2)
		}},
		{"replaced by a code that was used", 2, func(t *testing.T, userID uuid.UUID) {
			mustSendCode(t, ctx, s, userID, "222222", 2)
			if !guessCode(t, ctx, s, userID, "222222") {
				t.Fatal("the later code was refused")
			}
		}},
		{"replaced by a code that is out of tries", 2, func(t *testing.T, userID uuid.UUID) {
			mustSendCode(t, ctx, s, userID, "222222", 2)
			for range 3 {
				if guessCode(t, ctx, s, userID, "999999") {
					t.Fatal("a wrong code was accepted")
				}
			}
		}},
		{"MFA reset", 1, func(t *testing.T, userID uuid.UUID) {
			if _, err := s.ResetUserMFA(ctx, userID); err != nil {
				t.Fatalf("ResetUserMFA: %v", err)
			}
		}},
		{"expired", 1, func(t *testing.T, userID uuid.UUID) {
			if _, err := s.DB().ExecContext(ctx,
				`UPDATE mfa_challenges SET expires_at = now() - interval '1 second' WHERE user_id = $1`, userID); err != nil {
				t.Fatalf("expire code: %v", err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			user := s.MustCreateUser(t, ctx, uuid.NewString()+"@example.com", "Code Limit", "", 0)
			mustSendCode(t, ctx, s, user.ID, "111111", tc.limit)
			tc.after(t, user.ID)

			requireLimit(t, ctx, s, user.ID, tc.limit)
			if _, err := s.DeleteExpiredChallenges(ctx); err != nil {
				t.Fatalf("DeleteExpiredChallenges: %v", err)
			}
			requireLimit(t, ctx, s, user.ID, tc.limit)
			if guessCode(t, ctx, s, user.ID, "111111") {
				t.Error("the first code was accepted")
			}

			backdateChallenges(t, ctx, s, user.ID, 59*time.Minute)
			requireLimit(t, ctx, s, user.ID, tc.limit)
			backdateChallenges(t, ctx, s, user.ID, 2*time.Minute)
			mustSendCode(t, ctx, s, user.ID, "333333", tc.limit)
			if !guessCode(t, ctx, s, user.ID, "333333") {
				t.Error("a code sent an hour later was refused")
			}
		})
	}
}

// A request over the limit leaves the last code sent usable, and one user's codes do not
// count for another.
func TestCreateEmailOTPChallenge_RefusalChangesNothing(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	user := s.MustCreateUser(t, ctx, "limited@example.com", "Limited", "", 0)
	other := s.MustCreateUser(t, ctx, "other@example.com", "Other", "", 0)
	mustSendCode(t, ctx, s, user.ID, "111111", 1)

	requireLimit(t, ctx, s, user.ID, 1)
	mustSendCode(t, ctx, s, other.ID, "222222", 1)

	if n := countRows(t, ctx, s, `SELECT count(*) FROM mfa_challenges WHERE user_id = $1`, user.ID); n != 1 {
		t.Errorf("codes stored = %d, want 1", n)
	}
	if !guessCode(t, ctx, s, user.ID, "111111") {
		t.Error("the code sent before the refusal was refused")
	}
}

// Remembered devices share the table with the codes. They do not count toward the limit, and
// sending a code leaves them.
func TestCreateEmailOTPChallenge_LeavesRememberedDevices(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	user := s.MustCreateUser(t, ctx, "remembered@example.com", "Remembered", "", 0)
	if err := s.CreateRememberDeviceToken(ctx, user.ID, user.TokenVersion, hashCode("device"), time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("CreateRememberDeviceToken: %v", err)
	}

	mustSendCode(t, ctx, s, user.ID, "111111", 1)
	if known, err := s.ValidateRememberDeviceToken(ctx, user.ID, hashCode("device")); err != nil || !known {
		t.Errorf("remembered device after a code was sent: known = %t, err = %v, want known", known, err)
	}
}

// A request for a code waits for a sign-in that is using the earlier one. Both succeed.
func TestCreateEmailOTPChallenge_WhileTheEarlierCodeIsUsed(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	user := s.MustCreateUser(t, ctx, "request-during-use@example.com", "Request During Use", "$argon2id$stub", 1)
	mustSendCode(t, ctx, s, user.ID, "111111", 2)
	installGate(t, ctx, s, "session_insert", "BEFORE INSERT", "browser_sessions", "")
	gate := holdGate(t, s)
	defer gate.Rollback() //nolint:errcheck // no-op after commit

	signIn, signInFinished := startAccept(ctx, s, user.ID,
		store.EmailCode{Hash: hashCode("111111"), MaxAttempts: 3}, signInSession(user.ID, uuid.Nil))
	s.WaitForLockWait(t, ctx, "name: CreateBrowserSession", signInFinished)
	sent, sentFinished := make(chan error, 1), make(chan struct{})
	go func() {
		defer close(sentFinished)
		sent <- sendCode(ctx, s, user.ID, "222222", 2)
	}()
	s.WaitForLockWait(t, ctx, "name: RetireEmailOTPChallenges", sentFinished)
	if err := gate.Commit(); err != nil {
		t.Fatalf("release the gate: %v", err)
	}

	if got := <-signIn; got.err != nil || !got.res.Accepted {
		t.Errorf("sign-in: accepted = %t, err = %v, want accepted", got.res.Accepted, got.err)
	}
	if err := <-sent; err != nil {
		t.Errorf("request for a code: %v", err)
	}
	if guessCode(t, ctx, s, user.ID, "111111") {
		t.Error("the used code was accepted again")
	}
	if !guessCode(t, ctx, s, user.ID, "222222") {
		t.Error("the later code was refused")
	}
}

// A used code is refused by a transaction that started before the one that used it, for
// which the time is earlier.
func TestEmailCode_RefusedByAnEarlierTransaction(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	user := s.MustCreateUser(t, ctx, "earlier-transaction@example.com", "Earlier Transaction", "", 0)
	mustSendCode(t, ctx, s, user.ID, "111111", 1)

	earlier, err := s.DB().BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer earlier.Rollback() //nolint:errcheck // the transaction only reads
	if _, err := earlier.ExecContext(ctx, `SELECT now()`); err != nil {
		t.Fatalf("start transaction: %v", err)
	}
	if !guessCode(t, ctx, s, user.ID, "111111") {
		t.Fatal("the code was refused")
	}

	if row, err := generated.New(earlier).GetActiveEmailOTPChallengeForUpdate(ctx, user.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Errorf("usable code = %+v, err = %v, want none", row, err)
	}
}

// An earlier code that expired before a later one was sent is refused by a transaction for
// which it is unexpired, also while a sign-in is using the later code.
func TestEmailCode_ReplacedAfterExpiryIsRefusedByAnEarlierTransaction(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	user := s.MustCreateUser(t, ctx, "replaced-after-expiry@example.com", "Replaced After Expiry", "", 0)
	mustSendCode(t, ctx, s, user.ID, "111111", 2)

	earlier, err := s.DB().BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer earlier.Rollback() //nolint:errcheck // the transaction only reads
	var startedAt time.Time
	if err := earlier.QueryRowContext(ctx, `SELECT now()`).Scan(&startedAt); err != nil {
		t.Fatalf("start transaction: %v", err)
	}
	if _, err := s.DB().ExecContext(ctx,
		`UPDATE mfa_challenges SET expires_at = $2 WHERE user_id = $1`, user.ID, startedAt.Add(time.Microsecond)); err != nil {
		t.Fatalf("expire code: %v", err)
	}
	mustSendCode(t, ctx, s, user.ID, "222222", 2)
	signIn, err := s.DB().BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer signIn.Rollback() //nolint:errcheck // the transaction only holds a lock
	if row, err := generated.New(signIn).GetActiveEmailOTPChallengeForUpdate(ctx, user.ID); err != nil || row.TokenHash != hashCode("222222") {
		t.Fatalf("usable code = %+v, err = %v, want the later one", row, err)
	}

	if row, err := generated.New(earlier).GetActiveEmailOTPChallengeForUpdate(ctx, user.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Errorf("usable code = %+v, err = %v, want none", row, err)
	}
}

// The cleanup keeps an emailed code for a day after it was sent, and longer while it is
// unexpired. It deletes a remembered device as soon as it has expired.
func TestDeleteExpiredChallenges_KeepsCodesForADay(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	for _, tc := range []struct {
		name          string
		challengeType string
		age           time.Duration
		expiresIn     time.Duration
		kept          bool
	}{
		{"code sent 23 hours ago", "email_otp", 23 * time.Hour, -22 * time.Hour, true},
		{"code sent 25 hours ago", "email_otp", 25 * time.Hour, -24 * time.Hour, false},
		{"unexpired code sent 25 hours ago", "email_otp", 25 * time.Hour, time.Hour, true},
		{"device just expired", "remember_device", time.Hour, -time.Minute, false},
		{"unexpired device", "remember_device", 25 * time.Hour, time.Hour, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			user := s.MustCreateUser(t, ctx, uuid.NewString()+"@example.com", "Cleanup", "", 0)
			expiresAt := time.Now().Add(tc.expiresIn)
			var err error
			if tc.challengeType == "email_otp" {
				err = s.CreateEmailOTPChallenge(ctx, user.ID, hashCode("111111"), expiresAt, 1)
			} else {
				err = s.CreateRememberDeviceToken(ctx, user.ID, user.TokenVersion, hashCode("device"), expiresAt)
			}
			if err != nil {
				t.Fatalf("store %s: %v", tc.challengeType, err)
			}
			backdateChallenges(t, ctx, s, user.ID, tc.age)

			if _, err := s.DeleteExpiredChallenges(ctx); err != nil {
				t.Fatalf("DeleteExpiredChallenges: %v", err)
			}
			if kept := countRows(t, ctx, s, `SELECT count(*) FROM mfa_challenges WHERE user_id = $1`, user.ID) == 1; kept != tc.kept {
				t.Errorf("kept = %t, want %t", kept, tc.kept)
			}
		})
	}
}
