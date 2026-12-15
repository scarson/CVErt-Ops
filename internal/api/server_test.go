// ABOUTME: Unit tests for server.go internals (argon2 semaphore, OAuth redirect URLs, auditLog).
// ABOUTME: Tests unexported methods and fields; uses package api (internal test file).
package api

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/audit"
	"github.com/scarson/cvert-ops/internal/config"
)

// ── Panic recovery ────────────────────────────────────────────────────────────

// recordingLogEntry is a chi request log entry that records the Panic calls
// chi's Recoverer makes on it.
type recordingLogEntry struct {
	panics []recordedPanic
}

type recordedPanic struct {
	value any
	stack []byte
}

func (e *recordingLogEntry) Write(int, int, http.Header, time.Duration, any) {}

func (e *recordingLogEntry) Panic(v any, stack []byte) {
	e.panics = append(e.panics, recordedPanic{value: v, stack: stack})
}

// TestHandler_RecoversHandlerPanic verifies that the root router's middleware
// stack recovers a panicking handler: the response is 500, and the panic is
// reported to the request's log entry with its value and a stack.
func TestHandler_RecoversHandlerPanic(t *testing.T) {
	t.Parallel()
	srv, err := NewServer(nil, &config.Config{Argon2MaxConcurrent: 5}, ServerDeps{}) //nolint:exhaustruct // test
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	t.Cleanup(srv.Close)
	router, ok := srv.Handler().(chi.Router)
	if !ok {
		t.Fatalf("Handler() is %T, want a chi.Router", srv.Handler())
	}

	sentinel := errors.New("handler panic sentinel")
	handler := chi.Chain(router.Middlewares()...).Handler(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		panic(sentinel)
	}))

	entry := &recordingLogEntry{}
	req := middleware.WithLogEntry(httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v1/panic", nil), entry)
	rec := httptest.NewRecorder()
	func() {
		// Without a recoverer the panic would end the test binary; this turns it into a failure.
		defer func() {
			if v := recover(); v != nil {
				t.Fatalf("panic escaped the middleware chain: %v", v)
			}
		}()
		handler.ServeHTTP(rec, req)
	}()

	if rec.Code != http.StatusInternalServerError {
		t.Errorf("status = %d, want 500", rec.Code)
	}
	if len(entry.panics) != 1 {
		t.Fatalf("log entry Panic calls = %d, want 1", len(entry.panics))
	}
	if got := entry.panics[0]; got.value != sentinel || len(got.stack) == 0 {
		t.Errorf("Panic(%v, %d-byte stack), want the sentinel and a non-empty stack", got.value, len(got.stack))
	}
}

// ── Argon2 semaphore ──────────────────────────────────────────────────────────

// TestAcquireArgon2_AllowsUpToN verifies that the channel-based semaphore
// allows exactly N concurrent acquisitions, then rejects the N+1th.
func TestAcquireArgon2_AllowsUpToN(t *testing.T) {
	t.Parallel()

	const maxConcurrent = 3
	cfg := &config.Config{Argon2MaxConcurrent: maxConcurrent} //nolint:exhaustruct // test
	srv, err := NewServer(nil, cfg, ServerDeps{})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	t.Cleanup(srv.Close)

	// Acquire all N slots.
	for i := 0; i < maxConcurrent; i++ {
		if !srv.acquireArgon2() {
			t.Fatalf("acquireArgon2 returned false on slot %d (should succeed)", i)
		}
	}

	// The N+1th acquisition must fail (non-blocking).
	if srv.acquireArgon2() {
		t.Error("acquireArgon2 succeeded beyond max concurrent — semaphore is broken")
	}

	// Release one slot and verify re-acquisition works.
	srv.releaseArgon2()
	if !srv.acquireArgon2() {
		t.Error("acquireArgon2 failed after release — slot was not freed")
	}

	// Clean up: release all held slots.
	for i := 0; i < maxConcurrent; i++ {
		srv.releaseArgon2()
	}
}

// TestAcquireArgon2_SingleSlot exercises the edge case of a 1-slot semaphore.
func TestAcquireArgon2_SingleSlot(t *testing.T) {
	t.Parallel()

	cfg := &config.Config{Argon2MaxConcurrent: 1} //nolint:exhaustruct // test
	srv, err := NewServer(nil, cfg, ServerDeps{})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	t.Cleanup(srv.Close)

	if !srv.acquireArgon2() {
		t.Fatal("first acquire should succeed")
	}
	if srv.acquireArgon2() {
		t.Error("second acquire should fail with only 1 slot")
	}

	srv.releaseArgon2()

	if !srv.acquireArgon2() {
		t.Error("acquire after release should succeed")
	}
	srv.releaseArgon2()
}

// ── OAuth redirect URL formation ──────────────────────────────────────────────

// TestGitHubOAuthRedirectURL verifies that the GitHub OAuth redirect URL is
// computed from ExternalURL + the expected callback path.
func TestGitHubOAuthRedirectURL(t *testing.T) {
	t.Parallel()

	cfg := &config.Config{ //nolint:exhaustruct // test: only OAuth-relevant fields
		Argon2MaxConcurrent: 1,
		ExternalURL:         "https://vuln.example.com",
		GitHubClientID:      "test-client-id",
		GitHubClientSecret:  "test-client-secret",
	}
	srv, err := NewServer(nil, cfg, ServerDeps{})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	t.Cleanup(srv.Close)

	if srv.ghOAuth == nil {
		t.Fatal("ghOAuth should be configured when GitHubClientID is set")
	}

	want := "https://vuln.example.com/api/v1/auth/oauth/github/callback"
	if srv.ghOAuth.RedirectURL != want {
		t.Errorf("GitHub redirect URL = %q, want %q", srv.ghOAuth.RedirectURL, want)
	}
}

// TestGitHubOAuth_Disabled verifies that ghOAuth is nil when GitHubClientID
// is empty (optional OAuth providers should not be configured).
func TestGitHubOAuth_Disabled(t *testing.T) {
	t.Parallel()

	cfg := &config.Config{Argon2MaxConcurrent: 1} //nolint:exhaustruct // test
	srv, err := NewServer(nil, cfg, ServerDeps{})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	t.Cleanup(srv.Close)

	if srv.ghOAuth != nil {
		t.Error("ghOAuth should be nil when GitHubClientID is empty")
	}
}

// ── auditLog helper ───────────────────────────────────────────────────────────

// TestAuditLog_NilWriter is already covered in audit_integration_test.go.

// TestAuditLog_NilWriterWithUserContext verifies that auditLog completes without
// panic when the audit writer is nil but a user ID is present in context
// (exercising the ActorID extraction path before the nil-writer early return).
func TestAuditLog_NilWriterWithUserContext(t *testing.T) {
	t.Parallel()

	cfg := &config.Config{Argon2MaxConcurrent: 1} //nolint:exhaustruct // test
	srv, err := NewServer(nil, cfg, ServerDeps{})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	t.Cleanup(srv.Close)

	// Set up a request with a user ID in context. Even though the writer is nil,
	// auditLog should not panic.
	uid := uuid.New()
	ctx := context.WithValue(context.Background(), ctxUserID, uid)
	req := httptest.NewRequestWithContext(ctx, http.MethodGet, "/test", nil)

	// auditLog with nil writer returns immediately — this exercises the nil check.
	srv.auditLog(req, audit.Entry{Action: "test.action"})
}

// TestNewServer_InvalidPrivateDestinations verifies that a malformed webhook
// private-destination setting stops startup instead of being ignored.
func TestNewServer_InvalidPrivateDestinations(t *testing.T) {
	t.Parallel()
	cfg := &config.Config{ //nolint:exhaustruct // test: only the setting under test
		WebhookPrivateHosts: "ntfy.example.test", // hosts without WEBHOOK_PRIVATE_CIDRS
	}
	srv, err := NewServer(nil, cfg, ServerDeps{})
	if err == nil {
		srv.Close()
		t.Fatal("NewServer with WEBHOOK_PRIVATE_HOSTS but no WEBHOOK_PRIVATE_CIDRS: got nil error")
	}
}

// TestNewServer_InvalidSSOPrivateDestinations verifies that a malformed SSO
// private-destination setting stops startup, with an error naming the setting.
func TestNewServer_InvalidSSOPrivateDestinations(t *testing.T) {
	t.Parallel()
	cfg := &config.Config{ //nolint:exhaustruct // test: only the setting under test
		SSOPrivateHosts: "idp.corp.example.test", // hosts without SSO_PRIVATE_CIDRS
	}
	srv, err := NewServer(nil, cfg, ServerDeps{})
	if err == nil {
		srv.Close()
		t.Fatal("NewServer with SSO_PRIVATE_HOSTS but no SSO_PRIVATE_CIDRS: got nil error")
	}
	if !strings.Contains(err.Error(), "SSO_PRIVATE_HOSTS requires SSO_PRIVATE_CIDRS") {
		t.Errorf("NewServer error = %q, want it to name SSO_PRIVATE_HOSTS and SSO_PRIVATE_CIDRS", err)
	}
}
