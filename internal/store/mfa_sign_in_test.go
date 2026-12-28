// ABOUTME: Tests for AcceptMFACode, which consumes an MFA code and starts the sign-in's session together.
// ABOUTME: Covers rollback, the earlier session, and concurrent uses of one code with a forced interleaving.
package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// useTOTPStep consumes a TOTP code of the given step without starting a session.
func useTOTPStep(ctx context.Context, s *testutil.TestDB, userID uuid.UUID, step int64) (bool, error) {
	res, err := s.AcceptMFACode(ctx, userID, store.TOTPStep(step), nil)
	return res.Accepted, err
}

// useRecoveryCode consumes a recovery code without starting a session and returns
// whether it was accepted and how many unused codes are left.
func useRecoveryCode(ctx context.Context, s *testutil.TestDB, userID uuid.UUID, code string) (bool, int, error) {
	res, err := s.AcceptMFACode(ctx, userID, store.RecoveryCode(code), nil)
	return res.Accepted, res.RecoveryCodesLeft, err
}

// mfaCodeKind is a kind of MFA code. issue stores one good code for the user and returns
// it. wrong is a code of the kind that is not the user's.
type mfaCodeKind struct {
	name  string
	issue func(t *testing.T, ctx context.Context, s *testutil.TestDB, userID uuid.UUID) store.MFACode
	wrong store.MFACode
}

func mfaCodeKinds() []mfaCodeKind {
	return []mfaCodeKind{
		{"totp", func(t *testing.T, ctx context.Context, s *testutil.TestDB, userID uuid.UUID) store.MFACode {
			t.Helper()
			if err := s.CreateTOTPCredential(ctx, userID, []byte("encrypted-secret"), 100); err != nil {
				t.Fatalf("CreateTOTPCredential: %v", err)
			}
			return store.TOTPStep(101)
		}, store.TOTPStep(100)},
		{"email_otp", func(t *testing.T, ctx context.Context, s *testutil.TestDB, userID uuid.UUID) store.MFACode {
			t.Helper()
			if err := s.CreateEmailOTPChallenge(ctx, userID, hashCode("123456"), time.Now().Add(time.Hour), 5); err != nil {
				t.Fatalf("CreateEmailOTPChallenge: %v", err)
			}
			return store.EmailCode{Hash: hashCode("123456"), MaxAttempts: 3}
		}, store.EmailCode{Hash: hashCode("654321"), MaxAttempts: 3}},
		{"recovery", func(t *testing.T, ctx context.Context, s *testutil.TestDB, userID uuid.UUID) store.MFACode {
			t.Helper()
			codes, err := s.GenerateRecoveryCodes(ctx, userID)
			if err != nil {
				t.Fatalf("GenerateRecoveryCodes: %v", err)
			}
			return store.RecoveryCode(codes[0])
		}, store.RecoveryCode("zzzzz-zzzzz")},
	}
}

// signInSession describes a session for a sign-in that ends the session prior.
func signInSession(userID, prior uuid.UUID) *store.SignInSession {
	now := testNow()
	return &store.SignInSession{
		NewBrowserSession: store.NewBrowserSession{
			SessionID: uuid.New(), UserID: userID, TokenVersion: 1, Now: now, IdleTTL: testIdleTTL,
			RefreshJTI: uuid.New(), RefreshExpiresAt: now.Add(testRefreshTTL),
		},
		PriorSessionID: prior,
	}
}

// requireSessions checks that the user has exactly want sessions, one of them live.
func requireSessions(t *testing.T, ctx context.Context, s *testutil.TestDB, userID, live uuid.UUID, want int) {
	t.Helper()
	if n := countRows(t, ctx, s, `SELECT count(*) FROM browser_sessions WHERE user_id = $1`, userID); n != want {
		t.Errorf("sessions = %d, want %d", n, want)
	}
	var id uuid.UUID
	if err := s.DB().QueryRowContext(ctx,
		`SELECT id FROM browser_sessions WHERE user_id = $1 AND ended_at IS NULL`, userID).Scan(&id); err != nil {
		t.Fatalf("read the live session: %v", err)
	}
	if n := countRows(t, ctx, s, `SELECT count(*) FROM browser_sessions WHERE user_id = $1 AND ended_at IS NULL`, userID); n != 1 || id != live {
		t.Errorf("live sessions = %d (one is %s), want only %s", n, id, live)
	}
}

// Accepting a code ends the browser's earlier session and starts the new one. A refused
// code does neither, and neither does a sign-in whose session cannot be stored, which
// leaves the code to be used again.
func TestAcceptMFACode_CodeAndSessionTogether(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	for _, kind := range mfaCodeKinds() {
		t.Run(kind.name, func(t *testing.T) {
			user := s.MustCreateUser(t, ctx, "accept-"+kind.name+"@example.com", "Accept", "$argon2id$stub", 1)
			code := kind.issue(t, ctx, s, user.ID)
			prior, priorJTI := createSessionWithToken(t, ctx, s, user.ID, testNow())
			session := signInSession(user.ID, prior)

			res, err := s.AcceptMFACode(ctx, user.ID, kind.wrong, session)
			if err != nil || res.Accepted {
				t.Fatalf("wrong code: accepted = %t, err = %v, want a refusal", res.Accepted, err)
			}
			requireSessions(t, ctx, s, user.ID, prior, 1)
			requireTokenUnused(t, ctx, s, priorJTI)

			if _, err := s.DB().ExecContext(ctx,
				`ALTER TABLE refresh_tokens ADD CONSTRAINT test_refuse_insert CHECK (false) NOT VALID`); err != nil {
				t.Fatalf("add refusing constraint: %v", err)
			}
			res, err = s.AcceptMFACode(ctx, user.ID, code, session)
			if _, dropErr := s.DB().ExecContext(ctx, `ALTER TABLE refresh_tokens DROP CONSTRAINT test_refuse_insert`); dropErr != nil {
				t.Fatalf("drop refusing constraint: %v", dropErr)
			}
			requirePgConstraint(t, err, "23514", "test_refuse_insert", "AcceptMFACode")
			if res != (store.MFACodeResult{}) {
				t.Errorf("result of a failed call = %+v, want none", res)
			}
			requireSessions(t, ctx, s, user.ID, prior, 1)
			requireTokenUnused(t, ctx, s, priorJTI)

			res, err = s.AcceptMFACode(ctx, user.ID, code, session)
			if err != nil || !res.Accepted {
				t.Fatalf("after the failure: accepted = %t, err = %v, want the code accepted", res.Accepted, err)
			}
			requireSessions(t, ctx, s, user.ID, session.SessionID, 2)
			if got := loadSession(t, ctx, s, prior); got.EndReason.String != "sign_in" {
				t.Errorf("earlier session end_reason = %q, want sign_in", got.EndReason.String)
			}
			requireTokenUnused(t, ctx, s, session.RefreshJTI)

			res, err = s.AcceptMFACode(ctx, user.ID, code, signInSession(user.ID, session.SessionID))
			if err != nil || res.Accepted {
				t.Errorf("second use: accepted = %t, err = %v, want a refusal", res.Accepted, err)
			}
			requireSessions(t, ctx, s, user.ID, session.SessionID, 2)
		})
	}
}

// acceptCall is what one AcceptMFACode call returned.
type acceptCall struct {
	res store.MFACodeResult
	err error
}

// startAccept runs AcceptMFACode in a goroutine. finished is closed when it has returned.
func startAccept(ctx context.Context, s *testutil.TestDB, userID uuid.UUID, code store.MFACode, session *store.SignInSession) (call <-chan acceptCall, finished <-chan struct{}) {
	result, done := make(chan acceptCall, 1), make(chan struct{})
	go func() {
		defer close(done)
		res, err := s.AcceptMFACode(ctx, userID, code, session)
		result <- acceptCall{res, err}
	}()
	return result, done
}

// Two sign-ins send one code at the same time. The first has consumed it and stops before
// its session is stored; the second must not get a session with it. A second TOTP sign-in
// waits for the first, so it does get one when the first fails.
func TestAcceptMFACode_ConcurrentUsesOfOneCode(t *testing.T) {
	t.Parallel()
	for _, kind := range mfaCodeKinds() {
		t.Run(kind.name, func(t *testing.T) {
			t.Parallel()
			s := testutil.NewTestDB(t)
			ctx := context.Background()
			user := s.MustCreateUser(t, ctx, "concurrent@example.com", "Concurrent", "$argon2id$stub", 1)
			code := kind.issue(t, ctx, s, user.ID)
			installGate(t, ctx, s, "session_insert", "BEFORE INSERT", "browser_sessions", "")
			gate := holdGate(t, s)
			defer gate.Rollback() //nolint:errcheck // no-op after commit

			firstSession := signInSession(user.ID, uuid.Nil)
			first, firstFinished := startAccept(ctx, s, user.ID, code, firstSession)
			s.WaitForLockWait(t, ctx, "name: CreateBrowserSession", firstFinished)

			second, secondFinished := startAccept(ctx, s, user.ID, code, signInSession(user.ID, uuid.Nil))
			if kind.name == "totp" {
				s.WaitForLockWait(t, ctx, "name: GetMFACredentialByUserAndMethodForUpdate", secondFinished)
			} else { // the code's row is skipped while the first sign-in holds it
				<-secondFinished
			}
			if err := gate.Commit(); err != nil {
				t.Fatalf("release the gate: %v", err)
			}
			if got := <-first; got.err != nil || !got.res.Accepted {
				t.Errorf("first: accepted = %t, err = %v, want accepted", got.res.Accepted, got.err)
			}
			if got := <-second; got.err != nil || got.res.Accepted {
				t.Errorf("second: accepted = %t, err = %v, want a refusal", got.res.Accepted, got.err)
			}
			requireSessions(t, ctx, s, user.ID, firstSession.SessionID, 1)
		})
	}

	t.Run("totp, first sign-in fails", func(t *testing.T) {
		t.Parallel()
		s := testutil.NewTestDB(t)
		ctx := context.Background()
		kind := mfaCodeKinds()[0]
		user := s.MustCreateUser(t, ctx, "first-fails@example.com", "First Fails", "$argon2id$stub", 1)
		code := kind.issue(t, ctx, s, user.ID)
		installGate(t, ctx, s, "session_insert", "BEFORE INSERT", "browser_sessions", "")
		gate := holdGate(t, s)
		defer gate.Rollback() //nolint:errcheck // no-op after commit

		// The first sign-in names a session ID that is taken, so its insert fails.
		taken := signInSession(user.ID, uuid.Nil)
		mustExec(t, gate, `INSERT INTO browser_sessions (id, user_id, token_version, created_at, last_renewed_at, idle_expires_at)
			VALUES ($1, $2, 1, now(), now(), now())`, taken.SessionID, user.ID)
		first, firstFinished := startAccept(ctx, s, user.ID, code, taken)
		s.WaitForLockWait(t, ctx, "name: CreateBrowserSession", firstFinished)
		second, secondFinished := startAccept(ctx, s, user.ID, code, signInSession(user.ID, uuid.Nil))
		s.WaitForLockWait(t, ctx, "name: GetMFACredentialByUserAndMethodForUpdate", secondFinished)
		if err := gate.Commit(); err != nil {
			t.Fatalf("release the gate: %v", err)
		}
		requirePgCode(t, (<-first).err, "23505", "first sign-in")
		if got := <-second; got.err != nil || !got.res.Accepted {
			t.Errorf("second: accepted = %t, err = %v, want accepted", got.res.Accepted, got.err)
		}
	})
}

// A failed guess at an email code counts although its sign-in starts no session.
func TestAcceptMFACode_CountsFailedEmailGuesses(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	user := s.MustCreateUser(t, ctx, "guesses@example.com", "Guesses", "$argon2id$stub", 1)
	kind := mfaCodeKinds()[1]
	code := kind.issue(t, ctx, s, user.ID)
	for i := range 3 {
		res, err := s.AcceptMFACode(ctx, user.ID, kind.wrong, signInSession(user.ID, uuid.Nil))
		if err != nil || res.Accepted || res.EmailCodeExhausted != (i == 2) {
			t.Fatalf("guess %d: result = %+v, err = %v, want a refusal, exhausted only at the third", i+1, res, err)
		}
	}
	if res, err := s.AcceptMFACode(ctx, user.ID, code, nil); err != nil || res.Accepted {
		t.Errorf("right code after three wrong ones: accepted = %t, err = %v, want a refusal", res.Accepted, err)
	}
	if n := countRows(t, ctx, s, `SELECT count(*) FROM browser_sessions WHERE user_id = $1`, user.ID); n != 0 {
		t.Errorf("sessions = %d, want 0", n)
	}
}
