// ABOUTME: RequireOrgRole middleware — enforces org membership, org suspension and minimum RBAC role.
// ABOUTME: Caps effective role to the minimum of the org role and any API key role.
package api

import (
	"context"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	logpkg "github.com/scarson/cvert-ops/internal/log"
)

// RequireOrgRole returns a middleware that verifies the authenticated user is a
// member of the org in the URL ({org_id}) with at least minRole, and that a site
// admin has not suspended the org. For API key
// requests the effective role is capped to min(orgRole, apiKeyRole). On success
// it injects ctxOrgID and ctxRole into the request context.
//
// Must run after RequireAuthenticated.
func (srv *Server) RequireOrgRole(minRole Role) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			userID, ok := r.Context().Value(ctxUserID).(uuid.UUID)
			if !ok {
				writeProblem(w, http.StatusUnauthorized, "unauthorized")
				return
			}

			orgID, err := uuid.Parse(chi.URLParam(r, "org_id"))
			if err != nil {
				writeProblem(w, http.StatusBadRequest, "invalid org_id")
				return
			}

			// API keys are scoped to their org — reject if the request targets a different org.
			if apiKeyOrgID, ok := r.Context().Value(ctxAPIKeyOrgID).(uuid.UUID); ok {
				if apiKeyOrgID != orgID {
					writeProblem(w, http.StatusForbidden, "api key not valid for this organization")
					return
				}
			}

			member, err := srv.store.GetOrgMemberRoleAndStatus(r.Context(), orgID, userID)
			if err != nil || member == nil {
				writeProblem(w, http.StatusForbidden, "forbidden")
				return
			}

			if member.DeactivatedAt.Valid {
				writeProblem(w, http.StatusForbidden, "Your membership in this organization has been deactivated.")
				return
			}

			// Checked after membership, so only the org's own members learn it is suspended.
			if member.OrgSuspended {
				writeOrgSuspended(w)
				return
			}

			// Cap effective role to the API key's role when the request is API-key-authenticated.
			apiKeyRole, _ := r.Context().Value(ctxAPIKeyRole).(string)
			effectiveRole := capToKeyRole(parseRole(member.Role), apiKeyRole)

			if effectiveRole < minRole {
				writeProblem(w, http.StatusForbidden, "forbidden")
				return
			}

			ctx := context.WithValue(r.Context(), ctxOrgID, orgID)
			ctx = logpkg.Enrich(ctx, "org_id", orgID)
			ctx = context.WithValue(ctx, ctxRole, effectiveRole)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}
