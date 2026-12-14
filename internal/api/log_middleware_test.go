// ABOUTME: Tests for the context logger middleware.
// ABOUTME: Verifies request_id is injected into the slog logger stored in context.
package api

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/stretchr/testify/assert"

	logpkg "github.com/scarson/cvert-ops/internal/log"
)

func TestContextLoggerMiddleware_InjectsRequestID(t *testing.T) {
	t.Parallel()
	// The middleware enriches the logger the request context carries, so the test
	// gives the request its own logger instead of replacing the process-wide default.
	var buf bytes.Buffer
	ctx := logpkg.WithLogger(t.Context(), slog.New(slog.NewJSONHandler(&buf, nil)))

	r := chi.NewRouter()
	r.Use(middleware.RequestID)
	r.Use(contextLoggerMiddleware)
	r.Get("/test", func(w http.ResponseWriter, r *http.Request) {
		logpkg.FromContext(r.Context()).Info("hello")
		w.WriteHeader(http.StatusOK)
	})

	req := httptest.NewRequestWithContext(ctx, "GET", "/test", nil)
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)

	assert.Contains(t, buf.String(), "request_id")
}
