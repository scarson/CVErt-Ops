// ABOUTME: Integration tests for credential changes that overlap another change of the same account.
// ABOUTME: A request verified against credentials that have changed since must not take effect.
package api

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/testutil"
)

// credentialRaceTimeout bounds a request that waits on a lock a test holds.
const credentialRaceTimeout = 30 * time.Second

// holdLock runs lockQuery in a transaction, which holds the locks it takes until the
// test commits it. Cleanup rolls it back.
func holdLock(t *testing.T, ctx context.Context, db *testutil.TestDB, lockQuery string, args ...any) *sql.Tx {
	t.Helper()
	tx, err := db.DB().BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin lock transaction: %v", err)
	}
	t.Cleanup(func() { _ = tx.Rollback() })
	if _, err := tx.ExecContext(ctx, lockQuery, args...); err != nil {
		t.Fatalf("take test lock: %v", err)
	}
	return tx
}

// holdUserRow takes the lock on the user's row that every credential change needs.
func holdUserRow(t *testing.T, ctx context.Context, db *testutil.TestDB, userID uuid.UUID) *sql.Tx {
	t.Helper()
	return holdLock(t, ctx, db, "SELECT 1 FROM users WHERE id = $1 FOR NO KEY UPDATE", userID)
}

// sendUntilLockWait sends a request in the background and returns once a statement
// whose text holds waitingQuery waits for a lock. The response arrives on the
// returned channel, nil if the request failed. The caller closes its body.
func sendUntilLockWait(t *testing.T, ctx context.Context, db *testutil.TestDB, ts *httptest.Server, path, body string, cookies []*http.Cookie, waitingQuery string) <-chan *http.Response {
	t.Helper()
	reqCtx, cancel := context.WithTimeout(ctx, credentialRaceTimeout)
	req := authedRequest(t, reqCtx, http.MethodPost, ts.URL+path, body, cookies)
	responses := make(chan *http.Response, 1)
	finished := make(chan struct{})
	t.Cleanup(func() {
		cancel()
		<-finished
	})
	go func() {
		defer close(finished)
		resp, err := ts.Client().Do(req) //nolint:gosec,bodyclose // G704: ts.URL is httptest.Server; the receiver closes the body
		if err != nil {
			t.Errorf("POST %s: %v", path, err)
		}
		responses <- resp
	}()
	db.WaitForLockWait(t, ctx, waitingQuery, finished)
	return responses
}

// receiveResponse waits for a response of sendUntilLockWait and fails the test if
// the request failed.
func receiveResponse(t *testing.T, responses <-chan *http.Response) *http.Response {
	t.Helper()
	resp := <-responses
	if resp == nil {
		t.FailNow()
	}
	return resp
}

// A password change verified against the account's credentials is refused when a
// reset replaces them before it is stored, in both modes of change-password: the
// reset's password stays, and the caller, whose session the reset ended, gets the
// 401 of an ended session and no cookies.
func TestChangePassword_RefusedAfterConcurrentReset(t *testing.T) {
	t.Parallel()
	const (
		password        = "test-password-1234"
		resetPassword   = "password-set-by-the-reset"
		changedPassword = "password-set-by-the-change"
	)
	for _, tc := range []struct {
		name     string
		email    string
		signIn   func(t *testing.T, ctx context.Context, db *testutil.TestDB, srv *Server, ts *httptest.Server, email string) (uuid.UUID, []*http.Cookie)
		body     string
		wantType string
	}{
		{
			name:  "with the current password",
			email: "change-race@example.com",
			// With MFA enrolled, a correct password does not reset the lockout counter,
			// so the password update is the first statement to wait on the user's row.
			signIn: func(t *testing.T, ctx context.Context, _ *testutil.TestDB, srv *Server, ts *httptest.Server, email string) (uuid.UUID, []*http.Cookie) {
				return fullTOTPLogin(t, ctx, srv, ts, email, password)
			},
			body:     fmt.Sprintf(`{"current_password":%q,"new_password":%q}`, password, changedPassword),
			wantType: "",
		},
		{
			name:  "as a sign-in step",
			email: "change-race-forced@example.com",
			signIn: func(t *testing.T, ctx context.Context, db *testutil.TestDB, _ *Server, ts *httptest.Server, email string) (uuid.UUID, []*http.Cookie) {
				userID := uuid.MustParse(doRegister(t, ctx, ts, email, password).UserID)
				if _, err := db.AdminForcePasswordReset(ctx, userID); err != nil {
					t.Fatalf("AdminForcePasswordReset: %v", err)
				}
				return userID, []*http.Cookie{pendingCookie(t, ctx, ts, email, password)}
			},
			body:     fmt.Sprintf(`{"new_password":%q}`, changedPassword),
			wantType: problemTypePendingSessionInvalid,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			db := testutil.NewTestDB(t)
			ctx := context.Background()
			srv, ts := newMFAServer(t, db)
			userID, cookies := tc.signIn(t, ctx, db, srv, ts, tc.email)
			version := userTokenVersion(t, ctx, db, userID)
			link := createResetToken(t, ctx, db, userID)

			tx := holdUserRow(t, ctx, db, userID)
			reset := sendUntilLockWait(t, ctx, db, ts, "/api/v1/auth/reset-password",
				fmt.Sprintf(`{"token":%q,"new_password":%q}`, link, resetPassword), nil, "name: LockUserForPasswordReset")
			change := sendUntilLockWait(t, ctx, db, ts, "/api/v1/auth/change-password", tc.body, cookies, "name: UpdatePasswordHash")
			if err := tx.Commit(); err != nil {
				t.Fatalf("release the user's row: %v", err)
			}

			resetResp := receiveResponse(t, reset)
			resetResp.Body.Close() //nolint:errcheck,gosec // G104
			if resetResp.StatusCode != http.StatusOK {
				t.Fatalf("reset: got %d, want 200", resetResp.StatusCode)
			}
			changeResp := receiveResponse(t, change)
			defer changeResp.Body.Close() //nolint:errcheck,gosec // G104
			if changeResp.StatusCode != http.StatusUnauthorized {
				t.Errorf("change-password: got %d, want 401", changeResp.StatusCode)
			} else if got := problemTypeOf(t, changeResp); got != tc.wantType {
				t.Errorf("change-password problem type = %q, want %q", got, tc.wantType)
			}
			if got := changeResp.Header.Values("Set-Cookie"); len(got) != 0 {
				t.Errorf("change-password set cookies %q, want none", got)
			}
			if v := userTokenVersion(t, ctx, db, userID); v != version+1 {
				t.Errorf("token_version = %d, want %d (one increment, by the reset)", v, version+1)
			}
			for pw, want := range map[string]int{resetPassword: http.StatusOK, changedPassword: http.StatusUnauthorized} {
				resp := doLogin(t, ctx, ts, tc.email, pw)
				resp.Body.Close() //nolint:errcheck,gosec // G104
				if resp.StatusCode != want {
					t.Errorf("login with %q: got %d, want %d", pw, resp.StatusCode, want)
				}
			}
		})
	}
}
