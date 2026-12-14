// ABOUTME: Tests for the context logger middleware.
// ABOUTME: Verifies log records carry the request's ID, the caller's user ID and the org ID.
package api

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/stretchr/testify/assert"

	logpkg "github.com/scarson/cvert-ops/internal/log"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// TestContextLoggerMiddleware_RequestIDOnDefaultLoggerRecords: handlers log through
// the process-wide default logger with slog.XxxContext, so a record they write
// must carry the request's ID. It replaces the default logger, so it does not run
// in parallel.
func TestContextLoggerMiddleware_RequestIDOnDefaultLoggerRecords(t *testing.T) {
	logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)

	r := chi.NewRouter()
	r.Use(middleware.RequestID)
	r.Use(contextLoggerMiddleware)
	r.Get("/test", func(w http.ResponseWriter, r *http.Request) {
		slog.WarnContext(r.Context(), "handler record")
		w.WriteHeader(http.StatusOK)
	})

	req := httptest.NewRequestWithContext(t.Context(), "GET", "/test", nil)
	req.Header.Set(middleware.RequestIDHeader, "req-fixed-id")
	r.ServeHTTP(httptest.NewRecorder(), req)

	assert.Contains(t, logs.String(), `"request_id":"req-fixed-id"`)
}

// contextLogRecord writes one record with ctx through the handler the server's logger
// uses, and returns it decoded, so a test can check the attributes ctx carries
// without replacing the default logger.
func contextLogRecord(t *testing.T, ctx context.Context) map[string]any {
	t.Helper()
	var buf bytes.Buffer
	slog.New(logpkg.NewHandler(slog.NewJSONHandler(&buf, nil))).InfoContext(ctx, "probe")
	var record map[string]any
	if err := json.Unmarshal(buf.Bytes(), &record); err != nil {
		t.Fatalf("decode record %q: %v", buf.String(), err)
	}
	return record
}

// TestOrgRequest_LogAttributes: on an org route, the auth and RBAC middleware add the
// caller's user ID and the org ID to the request's log attributes, for a session
// cookie and for an API key, whose user is the key's creator.
func TestOrgRequest_LogAttributes(t *testing.T) {
	t.Parallel()
	f := newSecurityFixture(t)
	owner, err := f.db.GetUserByEmail(t.Context(), "conformance-owner@example.test")
	if err != nil {
		t.Fatalf("get owner: %v", err)
	}

	var captured context.Context
	r := chi.NewRouter()
	r.Route("/orgs/{org_id}", func(sub chi.Router) {
		sub.Use(f.api.RequireAuthenticated(), f.api.RequireOrgRole(RoleViewer))
		sub.Get("/probe", func(w http.ResponseWriter, r *http.Request) {
			captured = r.Context()
			w.WriteHeader(http.StatusOK)
		})
	})

	for name, authorize := range map[string]func(*http.Request){
		"session": func(req *http.Request) { req.AddCookie(requestCookie("access_token", f.session)) },
		"api key": func(req *http.Request) { req.Header.Set("Authorization", "Bearer "+f.keys["viewer"]) },
	} {
		t.Run(name, func(t *testing.T) {
			captured = nil
			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/orgs/"+f.orgID.String()+"/probe", nil)
			authorize(req)
			rec := httptest.NewRecorder()
			r.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK || captured == nil {
				t.Fatalf("status %d (body %s), want 200 reaching the handler", rec.Code, rec.Body.String())
			}
			record := contextLogRecord(t, captured)
			if record["user_id"] != owner.ID.String() || record["org_id"] != f.orgID.String() {
				t.Errorf("record user_id = %v, org_id = %v; want %s, %s", record["user_id"], record["org_id"], owner.ID, f.orgID)
			}
		})
	}
}
