// ABOUTME: RequireAuthenticated middleware for JWT cookie or API key Bearer auth; refuses API keys whose scope excludes the route.
// ABOUTME: Injects userID, and for API keys the key's role, org, ID and scope, into the request context.
package api

import (
	"context"
	"crypto/subtle"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/adapters/humachi"
	"github.com/scarson/cvert-ops/internal/auth"
	logpkg "github.com/scarson/cvert-ops/internal/log"
	"github.com/scarson/cvert-ops/internal/secure"
	"github.com/scarson/cvert-ops/internal/store"
)

// jwtSecret returns the active JWT signing secret.
func (srv *Server) jwtSecret() []byte {
	active, _ := srv.jwtVerifySecrets()
	return active
}

// jwtVerifySecrets returns the secrets a JWT is verified with: the active one and, during
// a rotation, the previous one (nil otherwise). Both come from one read of the config
// holder: a reload between two reads could give a pair under which a token that is valid
// before and after the reload is refused. The holder also decides whether there is a
// previous secret: a reload that ends the rotation leaves none, though the startup config
// may still name one.
func (srv *Server) jwtVerifySecrets() (active, previous []byte) {
	if srv.configHolder != nil {
		if rc := srv.configHolder.Load(); rc != nil {
			active, previous = rc.JWTSecret, rc.JWTSecretPrevious
			if len(active) == 0 {
				active = []byte(srv.cfg.JWTSecret)
			}
			if len(previous) == 0 {
				previous = nil
			}
			return active, previous
		}
	}
	if srv.cfg.JWTSecretPrevious != "" {
		previous = []byte(srv.cfg.JWTSecretPrevious)
	}
	return []byte(srv.cfg.JWTSecret), previous
}

// accessTokenOfEnabledUser parses an access token and reads its user's auth status. It
// returns false for a token that is invalid or whose user is disabled or cannot be read.
// The caller compares status.TokenVersion with the token's: a token at another version
// has been revoked, by a password change for example, and authenticates nobody.
func (srv *Server) accessTokenOfEnabledUser(ctx context.Context, token string) (*auth.AccessClaims, *store.UserAuthStatus, bool) {
	active, previous := srv.jwtVerifySecrets()
	claims, err := auth.ParseAccessToken(token, active, previous)
	if err != nil {
		return nil, nil, false
	}
	status, err := srv.store.GetUserAuthStatus(ctx, claims.UserID)
	if err != nil {
		slog.ErrorContext(ctx, "auth: check user status", "user_id", claims.UserID, "error", err)
		return nil, nil, false
	}
	return claims, status, status.Enabled
}

// RequireAuthenticated returns a middleware that requires a valid JWT access-token
// cookie, issued at its user's current token_version, or an API key Bearer token. On
// success it injects ctxUserID into the request context, for a cookie also
// ctxSessionID, and for API keys also ctxAPIKeyRole, ctxAPIKeyOrgID, ctxAPIKeyID and
// ctxAPIKeyScope. An API key whose scope does not allow the matched route gets a
// 403 key-scope problem (see tryAPIKeyAuth).
func (srv *Server) RequireAuthenticated() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Try API key first (Authorization: Bearer <key>).
			if authHeader := r.Header.Get("Authorization"); strings.HasPrefix(authHeader, "Bearer ") {
				rawKey := strings.TrimPrefix(authHeader, "Bearer ")
				if srv.tryAPIKeyAuth(r, rawKey, w, next) {
					return
				}
				writeProblem(w, http.StatusUnauthorized, "unauthorized")
				return
			}
			// Try JWT access-token cookie.
			cookie, err := r.Cookie("access_token")
			if err != nil {
				writeProblem(w, http.StatusUnauthorized, "unauthorized")
				return
			}
			claims, authStatus, ok := srv.accessTokenOfEnabledUser(r.Context(), cookie.Value)
			if !ok {
				writeProblem(w, http.StatusUnauthorized, "unauthorized")
				return
			}
			// Before the version check: a forced reset also revokes the user's tokens, and
			// this refusal is what tells the web app to have the user sign in and set one.
			if authStatus.ForcePasswordReset {
				path := r.URL.Path
				allowed := strings.HasSuffix(path, "/auth/change-password") ||
					strings.HasSuffix(path, "/auth/me") ||
					strings.HasSuffix(path, "/auth/logout") ||
					strings.Contains(path, "/auth/mfa/")
				if !allowed {
					writeProblemTyped(w, http.StatusForbidden, "password_change_required", "Your password must be changed before continuing")
					return
				}
			}
			if authStatus.TokenVersion != claims.TokenVersion {
				writeProblem(w, http.StatusUnauthorized, "unauthorized")
				return
			}
			ctx := context.WithValue(r.Context(), ctxUserID, claims.UserID)
			ctx = context.WithValue(ctx, ctxSessionID, claims.SessionID)
			ctx = logpkg.Enrich(ctx, "user_id", claims.UserID)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// lastUsedTimeout bounds the background update of an API key's last_used_at.
const lastUsedTimeout = 10 * time.Second

// tryAPIKeyAuth validates rawKey against the database and, on success, calls next
// with the user/role injected into context. Returns false if the key is invalid.
// A valid key whose scope does not allow the matched route gets a 403 key-scope
// problem instead of next (see keyScopeAllows).
func (srv *Server) tryAPIKeyAuth(r *http.Request, rawKey string, w http.ResponseWriter, next http.Handler) bool {
	hash := auth.HashAPIKey(rawKey)
	key, err := srv.store.LookupAPIKey(r.Context(), hash)
	if err != nil {
		slog.ErrorContext(r.Context(), "api key auth: database error", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return true // response sent
	}
	if key == nil {
		// Check if the key exists but is revoked — fire a security event if so.
		if srv.eventWriter != nil {
			allKey, lookupErr := srv.store.LookupAPIKeyByHash(r.Context(), hash)
			if lookupErr == nil && allKey != nil && allKey.RevokedAt.Valid {
				srv.eventWriter.Write(r.Context(), secure.Event{
					Type:     secure.EventAuthAPIKeyUsedAfterRevoke,
					Severity: secure.SeverityCritical,
					ActorIP:  clientIP(r.Context()),
					UserID:   &allKey.CreatedByUserID,
					OrgID:    &allKey.OrgID,
					Details:  map[string]any{"key_id": allKey.ID.String(), "key_name": allKey.Name},
				})
			}
		}
		return false
	}
	// Defense-in-depth: constant-time compare to prevent timing attacks.
	if subtle.ConstantTimeCompare([]byte(key.KeyHash), []byte(hash)) != 1 {
		return false
	}
	// API key auth checks enabled only — API keys cannot change passwords,
	// so force_password_reset does not apply.
	enabled, err := srv.store.IsUserEnabled(r.Context(), key.CreatedByUserID)
	if err != nil {
		slog.ErrorContext(r.Context(), "api key auth: check user enabled", "user_id", key.CreatedByUserID, "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return true // response sent
	}
	if !enabled {
		return false
	}
	// A key acts only for its org, so a suspended org's key is refused on every route,
	// before it is recorded as used.
	if key.OrgSuspended {
		writeOrgSuspended(w)
		return true // response sent
	}
	// Record last-used asynchronously — do not block the request path.
	srv.background.run(r.Context(), lastUsedTimeout, func(ctx context.Context) {
		if err := srv.store.UpdateAPIKeyLastUsed(ctx, key.ID); err != nil {
			slog.ErrorContext(ctx, "api key auth: record last used", "key_id", key.ID, "error", err)
		}
	})
	// The key's scope limits which routes it may call, before RBAC and the handler run.
	// Every API-key request, chi or huma, passes through here.
	if !keyScopeAllows(srv.rootRouter, key.Scope, r) {
		writeProblemTyped(w, http.StatusForbidden, problemTypeKeyScope,
			fmt.Sprintf("this API key has scope %s, which does not allow this operation", key.Scope))
		return true // response sent
	}
	ctx := context.WithValue(r.Context(), ctxUserID, key.CreatedByUserID)
	ctx = logpkg.Enrich(ctx, "user_id", key.CreatedByUserID)
	ctx = context.WithValue(ctx, ctxAPIKeyRole, key.Role)
	ctx = context.WithValue(ctx, ctxAPIKeyOrgID, key.OrgID)
	ctx = context.WithValue(ctx, ctxAPIKeyID, key.ID)
	ctx = context.WithValue(ctx, ctxAPIKeyScope, key.Scope)
	next.ServeHTTP(w, r.WithContext(ctx))
	return true
}

// requireAuthHuma adapts the chi-style RequireAuthenticated middleware into
// a huma.Middlewares-compatible function for use in huma.Operation.Middlewares.
// This allows CVE endpoints (registered via huma) to require authentication
// without restructuring the router. The chi-style middleware after runs next, on
// requests that passed authentication.
func (srv *Server) requireAuthHuma(after func(http.Handler) http.Handler) func(huma.Context, func(huma.Context)) {
	chiMW := srv.RequireAuthenticated()
	return func(ctx huma.Context, next func(huma.Context)) {
		r, w := humachi.Unwrap(ctx)
		// Run the chi-style auth middleware. If it calls next.ServeHTTP,
		// auth succeeded and we call the huma next. If it writes a response
		// (401/403, or a refusal by after) and returns without calling next, we stop.
		var called bool
		chiMW(after(http.HandlerFunc(func(_ http.ResponseWriter, authedR *http.Request) {
			called = true
			// Propagate context values set by RequireAuthenticated (ctxUserID etc.)
			next(huma.WithContext(ctx, authedR.Context()))
		}))).ServeHTTP(w, r)

		_ = called // if !called, a middleware already wrote the error response
	}
}
