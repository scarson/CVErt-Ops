// ABOUTME: Middleware that restricts access to site-admin-only routes.
// ABOUTME: Requires RequireAuthenticated to run first to populate ctxUserID.
package api

import (
	"context"
	"log/slog"
	"net/http"

	"github.com/google/uuid"
)

// hasSiteAdminRights reports whether the request that RequireAuthenticated put into ctx acts
// with site admin rights: it carries a site admin's session. An API key never does, whoever
// created it, because it belongs to one org. Every site admin check of a request asks here.
func (srv *Server) hasSiteAdminRights(ctx context.Context) (bool, error) {
	if _, isAPIKey := ctx.Value(ctxAPIKeyID).(uuid.UUID); isAPIKey {
		return false, nil
	}
	userID, ok := ctx.Value(ctxUserID).(uuid.UUID)
	if !ok {
		return false, nil
	}
	return srv.store.IsSiteAdmin(ctx, userID)
}

// RequireSiteAdmin returns middleware that rejects requests from non-site-admin users.
// It expects ctxUserID to be set by RequireAuthenticated upstream.
// API keys are always rejected: a key is scoped to one org and never carries
// its creator's site-admin power, whatever the key's role.
func (srv *Server) RequireSiteAdmin() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			userID, ok := r.Context().Value(ctxUserID).(uuid.UUID)
			if !ok {
				writeProblem(w, http.StatusUnauthorized, "unauthorized")
				return
			}
			if _, isAPIKey := r.Context().Value(ctxAPIKeyRole).(string); isAPIKey {
				writeProblem(w, http.StatusForbidden, "forbidden: API keys cannot access site admin routes")
				return
			}
			isAdmin, err := srv.hasSiteAdminRights(r.Context())
			if err != nil {
				slog.ErrorContext(r.Context(), "check site admin", "user_id", userID, "error", err)
				writeProblem(w, http.StatusInternalServerError, "internal error")
				return
			}
			if !isAdmin {
				writeProblem(w, http.StatusForbidden, "forbidden: site admin required")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}
