// ABOUTME: Tests of the server's background work: the API key last-used update is logged when it fails,
// ABOUTME: and Close waits for updates in flight, up to a bound.
package api

import (
	"context"
	"database/sql"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/auth"
	"github.com/scarson/cvert-ops/internal/config"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// lastUsedFixture is a server over a test database with one API key. Its Close is not
// registered as a cleanup, so a test decides when the server closes.
type lastUsedFixture struct {
	db     *testutil.TestDB
	srv    *Server
	rawKey string
	orgID  uuid.UUID
	keyID  uuid.UUID
}

func newLastUsedFixture(t *testing.T) *lastUsedFixture {
	t.Helper()
	db := testutil.NewTestDB(t)
	ctx := t.Context()
	org, err := db.CreateOrg(ctx, "LastUsedOrg")
	if err != nil {
		t.Fatalf("create org: %v", err)
	}
	user := db.MustCreateUser(t, ctx, "last-used@example.com", "Last Used", "fakehash", 1)
	if err := db.CreateOrgMember(ctx, org.ID, user.ID, "member"); err != nil {
		t.Fatalf("create org member: %v", err)
	}
	rawKey, keyHash, err := auth.GenerateAPIKey()
	if err != nil {
		t.Fatalf("generate api key: %v", err)
	}
	key, err := db.CreateAPIKey(ctx, org.ID, user.ID, keyHash, "last-used", "member", "full", sql.NullTime{})
	if err != nil {
		t.Fatalf("create api key: %v", err)
	}
	srv, err := NewServer(db.Store, &config.Config{JWTSecret: testJWTSecret}, ServerDeps{}) //nolint:exhaustruct // test: only the JWT secret is needed
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	return &lastUsedFixture{db: db, srv: srv, rawKey: rawKey, orgID: org.ID, keyID: key.ID}
}

// authenticate sends one request with the key through RequireAuthenticated.
func (f *lastUsedFixture) authenticate(t *testing.T) {
	t.Helper()
	handler := f.srv.RequireAuthenticated()(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
	req.Header.Set("Authorization", "Bearer "+f.rawKey)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("authenticated request: got %d, want 200: %s", rec.Code, rec.Body)
	}
}

// lockKeyRow locks the key's row in a transaction, so an update of it waits, and returns
// the function that releases the lock. The lock is released at the end of the test anyway.
func (f *lastUsedFixture) lockKeyRow(t *testing.T) (release func()) {
	t.Helper()
	tx, err := f.db.DB().BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	t.Cleanup(func() { _ = tx.Rollback() })
	if _, err := tx.ExecContext(t.Context(), `SELECT id FROM api_keys WHERE id = $1 FOR UPDATE`, f.keyID); err != nil {
		t.Fatalf("lock key row: %v", err)
	}
	return func() {
		t.Helper()
		if err := tx.Rollback(); err != nil {
			t.Errorf("release key row: %v", err)
		}
	}
}

// close runs srv.Close and returns a channel closed when it returns.
func (f *lastUsedFixture) close() <-chan struct{} {
	closed := make(chan struct{})
	go func() {
		defer close(closed)
		f.srv.Close()
	}()
	return closed
}

func (f *lastUsedFixture) lastUsedAt(t *testing.T) sql.NullTime {
	t.Helper()
	key, err := f.db.GetOrgAPIKey(context.Background(), f.orgID, f.keyID)
	if err != nil || key == nil {
		t.Fatalf("get api key = %v, %v", key, err)
	}
	return key.LastUsedAt
}

// TestAPIKeyLastUsed_FailureIsLogged makes the update fail in the database, after the
// request authenticated, and expects one error record that names the key.
func TestAPIKeyLastUsed_FailureIsLogged(t *testing.T) { // not parallel: it replaces the default logger
	f := newLastUsedFixture(t)
	if _, err := f.db.DB().ExecContext(t.Context(), `
CREATE FUNCTION refuse_last_used() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'last_used_at refused'; END $$;
CREATE TRIGGER refuse_last_used BEFORE UPDATE OF last_used_at ON api_keys
FOR EACH ROW EXECUTE FUNCTION refuse_last_used()`); err != nil {
		t.Fatalf("create trigger: %v", err)
	}
	logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)

	f.authenticate(t)
	f.srv.Close()

	records := logs.JSONRecords(t, "key_id", f.keyID.String())
	if len(records) != 1 {
		t.Fatalf("%d records name the key, want 1: %s", len(records), logs)
	}
	if records[0]["level"] != slog.LevelError.String() || records[0]["msg"] != "api key auth: record last used" {
		t.Errorf("record = %v, want an ERROR with msg %q", records[0], "api key auth: record last used")
	}
	if errText, _ := records[0]["error"].(string); errText == "" {
		t.Errorf("record %v holds no error", records[0])
	}
}

// TestServerClose_WaitsForLastUsedUpdate holds the update on a row lock and expects Close to
// return only once the update is written.
func TestServerClose_WaitsForLastUsedUpdate(t *testing.T) {
	t.Parallel()
	f := newLastUsedFixture(t)
	release := f.lockKeyRow(t)
	f.authenticate(t)

	closed := f.close()
	f.db.WaitForLockWait(t, t.Context(), "UpdateAPIKeyLastUsed", closed)
	release()
	select {
	case <-closed:
	case <-time.After(30 * time.Second):
		t.Fatal("Close did not return after the update could finish")
	}
	if !f.lastUsedAt(t).Valid {
		t.Error("last_used_at is NULL after Close, want the update written")
	}
}

// TestServerClose_WaitIsBounded keeps the update waiting on a lock and expects Close to give
// up after its bound and say so.
func TestServerClose_WaitIsBounded(t *testing.T) { // not parallel: it replaces the default logger
	f := newLastUsedFixture(t)
	release := f.lockKeyRow(t)
	logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)
	f.srv.background.stopTimeout = 50 * time.Millisecond
	f.authenticate(t)
	f.db.WaitForLockWait(t, t.Context(), "UpdateAPIKeyLastUsed", nil)

	select {
	case <-f.close():
	case <-time.After(30 * time.Second):
		t.Fatal("Close did not return while the update waited on a lock")
	}
	const msg = "server close: timed out waiting for background work"
	if records := logs.JSONRecords(t, "msg", msg); len(records) != 1 || records[0]["level"] != slog.LevelWarn.String() {
		t.Errorf("records %q = %v, want one WARN", msg, records)
	}
	// Let the update finish before the database closes.
	release()
	f.srv.background.stop(30 * time.Second)
	if !f.lastUsedAt(t).Valid {
		t.Error("last_used_at is NULL after the lock was released, want the update written")
	}
}

// TestBackgroundWork_RefusedAfterStop checks that a request still running after Close, which
// an HTTP shutdown that timed out leaves behind, starts no work on the closing database.
func TestBackgroundWork_RefusedAfterStop(t *testing.T) { // not parallel: it replaces the default logger
	logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)
	var b backgroundWork
	ran := make(chan struct{}, 1)
	b.run(t.Context(), time.Minute, func(context.Context) { ran <- struct{}{} })
	if !b.stop(30 * time.Second) {
		t.Fatal("stop timed out with no work left")
	}
	if len(ran) != 1 {
		t.Error("stop returned before the work in flight finished")
	}

	b.run(t.Context(), time.Minute, func(context.Context) { t.Error("work started after stop") })
	if !b.stop(30 * time.Second) {
		t.Error("second stop timed out")
	}
	if records := logs.JSONRecords(t, "msg", "background work refused: the server is closing"); len(records) != 1 {
		t.Errorf("%d refusal records, want 1: %s", len(records), logs)
	}
}
