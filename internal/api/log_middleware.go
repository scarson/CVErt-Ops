// ABOUTME: Middleware that adds the request's ID to the log attributes its context carries.
// ABOUTME: The ID comes from chi's RequestID middleware; every record logged with the context carries it.
package api

import (
	"net/http"

	"github.com/go-chi/chi/v5/middleware"

	logpkg "github.com/scarson/cvert-ops/internal/log"
)

// contextLoggerMiddleware adds request_id to the log attributes of the request's
// context (logpkg.Enrich), so every record logged with that context carries it.
func contextLoggerMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		if reqID := middleware.GetReqID(ctx); reqID != "" {
			ctx = logpkg.Enrich(ctx, "request_id", reqID)
		}
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}
