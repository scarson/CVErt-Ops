// ABOUTME: Generic OIDC SSO login and identity linking flows.
// ABOUTME: Dynamically loads SSO connection config from DB; matches on provider identity.
package api

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"golang.org/x/oauth2"

	"github.com/scarson/cvert-ops/internal/audit"
	"github.com/scarson/cvert-ops/internal/crypto"
	"github.com/scarson/cvert-ops/internal/store"
)

// oidcClaims holds the subset of OIDC ID token claims used for SSO.
type oidcClaims struct {
	Sub   string `json:"sub"`
	Email string `json:"email"`
	Nonce string `json:"nonce"`
}

// maxCachedOIDCProviders bounds the OIDC provider cache. Besides the eviction
// that makes room when the cache is full, entries are evicted only when an SSO
// connection's issuer changes or the connection is deleted, so without a bound
// the cache could grow for the life of the process.
const maxCachedOIDCProviders = 1000

// oidcProviderCache holds discovered OIDC providers by issuer URL, up to
// maxCachedOIDCProviders entries. The zero value is an empty cache.
type oidcProviderCache struct {
	mu        sync.Mutex
	providers map[string]*oidc.Provider
}

// get returns the cached provider for issuerURL.
func (c *oidcProviderCache) get(issuerURL string) (*oidc.Provider, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	p, ok := c.providers[issuerURL]
	return p, ok
}

// add caches p for issuerURL and returns the provider to use: the one already
// cached for issuerURL if there is one, otherwise p. When the cache is full, it
// first evicts one arbitrary entry; an evicted issuer is discovered again on
// its next sign-in.
func (c *oidcProviderCache) add(issuerURL string, p *oidc.Provider) *oidc.Provider {
	c.mu.Lock()
	defer c.mu.Unlock()
	if cached, ok := c.providers[issuerURL]; ok {
		return cached
	}
	if len(c.providers) >= maxCachedOIDCProviders {
		for evicted := range c.providers {
			delete(c.providers, evicted)
			break
		}
	}
	if c.providers == nil {
		c.providers = make(map[string]*oidc.Provider)
	}
	c.providers[issuerURL] = p
	return p
}

// remove evicts the provider cached for issuerURL, if any.
func (c *oidcProviderCache) remove(issuerURL string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.providers, issuerURL)
}

// ssoContext returns ctx carrying srv.ssoClient, the SSRF-safe client, under the
// key that both go-oidc and golang.org/x/oauth2 read their HTTP client from
// (oauth2.HTTPClient). Every SSO request goes out with such a context: without
// one, both libraries fall back to http.DefaultClient.
func (srv *Server) ssoContext(ctx context.Context) context.Context {
	return oidc.ClientContext(ctx, srv.ssoClient)
}

// getOIDCProvider returns a cached OIDC provider for the given issuer URL,
// creating one via discovery if not yet cached.
//
// Discovery runs through srv.ssoClient. The provider keeps that client, not
// ctx, and its key set fetches keys with it under a context that is never
// cancelled (go-oidc v3.18 Provider.remoteKeySet), so the key fetches of later
// requests are guarded too and do not depend on this request's context.
func (srv *Server) getOIDCProvider(ctx context.Context, issuerURL string) (*oidc.Provider, error) {
	if srv.ssoClient == nil {
		// go-oidc treats a nil client as none and uses http.DefaultClient.
		return nil, errors.New("SSO HTTP client is not configured")
	}
	if cached, ok := srv.oidcProviders.get(issuerURL); ok {
		return cached, nil
	}
	provider, err := oidc.NewProvider(srv.ssoContext(ctx), issuerURL)
	if err != nil {
		return nil, err
	}
	return srv.oidcProviders.add(issuerURL, provider), nil
}

// oidcBuildOAuthConfig builds the OIDC provider and oauth2.Config for an SSO connection.
func (srv *Server) oidcBuildOAuthConfig(ctx context.Context, conn *store.SSOConnectionRow, redirectURL string) (*oauth2.Config, *oidc.Provider, error) {
	provider, err := srv.getOIDCProvider(ctx, conn.IssuerUrl)
	if err != nil {
		return nil, nil, fmt.Errorf("oidc provider: %w", err)
	}
	key, err := srv.ssoEncryptionKey()
	if err != nil {
		return nil, nil, fmt.Errorf("encryption key: %w", err)
	}
	secret, err := crypto.DecryptWithFallback(key, srv.ssoEncryptionKeyPrevious(), conn.ClientSecretEnc, conn.OrgID[:])
	if err != nil {
		return nil, nil, fmt.Errorf("decrypt secret: %w", err)
	}
	oauthCfg := &oauth2.Config{ //nolint:exhaustruct // optional fields
		ClientID:     conn.ClientID,
		ClientSecret: string(secret),
		RedirectURL:  redirectURL,
		Endpoint:     provider.Endpoint(),
		Scopes:       conn.Scopes,
	}
	return oauthCfg, provider, nil
}

// oidcInitRedirect generates state + nonce, sets cookies, and redirects to the IdP.
// With endEarlierSession, a sign-in start, it ends the browser session the access
// cookie names through endSessionBeforeProviderSignIn just before the redirect,
// once the provider configuration is built: a provider that cannot be discovered
// answers an error and signs no one out.
func (srv *Server) oidcInitRedirect(w http.ResponseWriter, r *http.Request, conn *store.SSOConnectionRow, redirectURL string, endEarlierSession bool) {
	ctx := r.Context()

	oauthCfg, _, err := srv.oidcBuildOAuthConfig(ctx, conn, redirectURL)
	if err != nil {
		slog.ErrorContext(ctx, "oidc init: build config", "error", err)
		http.Error(w, "SSO configuration error", http.StatusInternalServerError)
		return
	}

	// State encodes the connection_id so the callback can identify the SSO connection.
	randomState, err := generateOAuthState()
	if err != nil {
		slog.ErrorContext(ctx, "oidc init: generate state", "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	state := randomState + "_" + conn.ID.String() // Format: {hex}_{uuid} — hex has no underscores

	nonce, err := generateOAuthState()
	if err != nil {
		slog.ErrorContext(ctx, "oidc init: generate nonce", "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	if endEarlierSession && !srv.endSessionBeforeProviderSignIn(w, r) {
		return
	}
	srv.setStateCookie(w, state)
	srv.setNonceCookie(w, nonce)
	authURL := oauthCfg.AuthCodeURL(state, oauth2.SetAuthURLParam("nonce", nonce))
	http.Redirect(w, r, authURL, http.StatusFound) //nolint:gosec // G710: authURL is the configured IdP's discovered authorization endpoint, not request input
}

// oidcVerifyCallback validates state/nonce, loads the SSO connection, exchanges the
// authorization code, and verifies the ID token. Returns the claims and the connection as it
// was loaded: its IssuerUrl is the issuer that vouched for the claims.
// On failure writes an error response and returns ok=false.
func (srv *Server) oidcVerifyCallback(w http.ResponseWriter, r *http.Request, redirectURL string) (conn *store.SSOConnectionRow, claims *oidcClaims, ok bool) {
	ctx := r.Context()

	// 1. Validate CSRF state and extract connection_id.
	state := r.URL.Query().Get("state")
	if err := srv.validateStateCookie(r, w, state); err != nil {
		http.Error(w, "invalid state: "+err.Error(), http.StatusBadRequest)
		return nil, nil, false
	}
	parts := strings.SplitN(state, "_", 2)
	if len(parts) != 2 {
		http.Error(w, "malformed state", http.StatusBadRequest)
		return nil, nil, false
	}
	cID, err := uuid.Parse(parts[1])
	if err != nil {
		http.Error(w, "invalid connection_id in state", http.StatusBadRequest)
		return nil, nil, false
	}

	// 2. Load SSO connection.
	conn, err = srv.store.GetSSOConnectionByID(ctx, cID)
	if err != nil {
		slog.ErrorContext(ctx, "oidc callback: get connection", "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return nil, nil, false
	}
	if conn == nil {
		http.Error(w, "SSO connection not found", http.StatusNotFound)
		return nil, nil, false
	}
	if !conn.Enabled {
		http.Error(w, "SSO connection is disabled", http.StatusForbidden)
		return nil, nil, false
	}

	// 3. Build OIDC provider + oauth2 config.
	oauthCfg, provider, err := srv.oidcBuildOAuthConfig(ctx, conn, redirectURL)
	if err != nil {
		slog.ErrorContext(ctx, "oidc callback: build config", "error", err)
		http.Error(w, "SSO configuration error", http.StatusInternalServerError)
		return nil, nil, false
	}

	// 4. Exchange authorization code for tokens, through the SSRF-safe client:
	// the token endpoint is whatever the provider's discovery document names.
	ssoCtx := srv.ssoContext(ctx)
	code := r.URL.Query().Get("code")
	token, err := oauthCfg.Exchange(ssoCtx, code)
	if err != nil {
		slog.ErrorContext(ctx, "oidc callback: exchange code", "error", err)
		http.Error(w, "authentication failed", http.StatusBadRequest)
		return nil, nil, false
	}

	// 5. Extract and verify the ID token.
	rawIDToken, isStr := token.Extra("id_token").(string)
	if !isStr || rawIDToken == "" {
		slog.ErrorContext(ctx, "oidc callback: missing id_token in token response")
		http.Error(w, "authentication failed", http.StatusBadRequest)
		return nil, nil, false
	}
	verifier := provider.Verifier(&oidc.Config{ClientID: conn.ClientID}) //nolint:exhaustruct // only ClientID needed
	idToken, err := verifier.Verify(ssoCtx, rawIDToken)
	if err != nil {
		slog.ErrorContext(ctx, "oidc callback: verify id token", "error", err)
		http.Error(w, "authentication failed", http.StatusBadRequest)
		return nil, nil, false
	}

	// 6. Extract claims.
	var c oidcClaims
	if err := idToken.Claims(&c); err != nil {
		slog.ErrorContext(ctx, "oidc callback: extract claims", "error", err)
		http.Error(w, "authentication failed", http.StatusInternalServerError)
		return nil, nil, false
	}
	if c.Sub == "" {
		http.Error(w, "missing sub in ID token", http.StatusBadRequest)
		return nil, nil, false
	}

	// 7. Validate nonce.
	storedNonce, err := srv.validateNonceCookie(r, w)
	if err != nil {
		http.Error(w, "invalid nonce: "+err.Error(), http.StatusBadRequest)
		return nil, nil, false
	}
	if subtle.ConstantTimeCompare([]byte(storedNonce), []byte(c.Nonce)) != 1 {
		http.Error(w, "nonce mismatch", http.StatusBadRequest)
		return nil, nil, false
	}

	return conn, &c, true
}

// ── Login flow ──────────────────────────────────────────────────────────────

// oidcLoginHandler handles GET /api/v1/auth/oidc/{connection_id}/login.
// Loads the SSO connection from DB, builds an OIDC provider, ends the browser
// session the access cookie names, and redirects to the IdP.
func (srv *Server) oidcLoginHandler(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()

	connID, err := uuid.Parse(chi.URLParam(r, "connection_id"))
	if err != nil {
		http.Error(w, "invalid connection_id", http.StatusBadRequest)
		return
	}

	conn, err := srv.store.GetSSOConnectionByID(ctx, connID)
	if err != nil {
		slog.ErrorContext(ctx, "oidc login: get connection", "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if conn == nil {
		http.Error(w, "SSO connection not found", http.StatusNotFound)
		return
	}
	if !conn.Enabled {
		http.Error(w, "SSO connection is disabled", http.StatusForbidden)
		return
	}

	srv.oidcInitRedirect(w, r, conn, srv.cfg.ExternalURL+"/api/v1/auth/oidc/callback", true)
}

// oidcCallbackHandler handles GET /api/v1/auth/oidc/callback.
// Validates state, verifies the ID token, matches by provider identity, and ends
// the sign-in through finishProviderSignIn, which redirects to the SPA.
// Unlike Google/GitHub OAuth, SSO does NOT auto-create users — returns 403 if no linked identity.
func (srv *Server) oidcCallbackHandler(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()

	conn, claims, ok := srv.oidcVerifyCallback(w, r, srv.cfg.ExternalURL+"/api/v1/auth/oidc/callback")
	if !ok {
		return
	}

	// Look up user by provider identity: the connection, its issuer and sub.
	// SSO does NOT auto-create users — admin must link identities first.
	user, err := srv.store.GetUserBySSOIdentity(ctx, conn.ID, conn.IssuerUrl, claims.Sub)
	if err != nil {
		slog.ErrorContext(ctx, "oidc callback: get user", "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if user == nil {
		http.Error(w, "no linked identity — ask your admin to link your account", http.StatusForbidden)
		return
	}

	// Apply the remaining sign-in steps, issue tokens and redirect to the SPA.
	srv.finishProviderSignIn(w, r, user)
}

// ── Identity linking flow ───────────────────────────────────────────────────

// oidcLinkInitHandler handles GET /api/v1/orgs/{org_id}/sso/link.
// Requires authenticated user with org membership. Loads the org's SSO connection
// and redirects to the IdP with the link-callback URL.
func (srv *Server) oidcLinkInitHandler(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	orgID := ctx.Value(ctxOrgID).(uuid.UUID) //nolint:errcheck,forcetypeassert // set by RBAC middleware

	conn, err := srv.store.GetSSOConnection(ctx, orgID)
	if err != nil {
		slog.ErrorContext(ctx, "oidc link init: get connection", "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if conn == nil {
		http.Error(w, "no SSO connection configured for this organization", http.StatusNotFound)
		return
	}
	if !conn.Enabled {
		http.Error(w, "SSO connection is disabled", http.StatusForbidden)
		return
	}

	srv.oidcInitRedirect(w, r, conn, srv.cfg.ExternalURL+"/api/v1/auth/oidc/link-callback", false)
}

// oidcLinkCallbackHandler handles GET /api/v1/auth/oidc/link-callback.
// Validates the OIDC token, reads the authenticated user from the JWT cookie,
// and creates a user_identities record linking the user to their SSO identity.
// Returns 409 if the provider identity is already linked to a different user, or if the
// connection's issuer has changed since the callback read it.
func (srv *Server) oidcLinkCallbackHandler(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()

	conn, claims, ok := srv.oidcVerifyCallback(w, r, srv.cfg.ExternalURL+"/api/v1/auth/oidc/link-callback")
	if !ok {
		return
	}

	// Read authenticated user from JWT cookie.
	cookie, err := r.Cookie("access_token")
	if err != nil {
		http.Error(w, "unauthorized — must be logged in to link identity", http.StatusUnauthorized)
		return
	}
	// A token whose account is disabled or at another token_version is
	// refused like an invalid token.
	ctx, jwtClaims, ok := srv.activeAccessToken(ctx, cookie.Value)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	userID := jwtClaims.UserID

	// Check if this provider identity is already linked to a different user.
	existingUser, err := srv.store.GetUserBySSOIdentity(ctx, conn.ID, conn.IssuerUrl, claims.Sub)
	if err != nil {
		slog.ErrorContext(ctx, "oidc link: check existing", "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if existingUser != nil && existingUser.ID != userID {
		http.Error(w, "identity already linked to another user", http.StatusConflict)
		return
	}

	// Create/update identity link.
	err = srv.store.LinkSSOIdentity(ctx, conn.ID, conn.IssuerUrl, userID, claims.Sub, claims.Email)
	if errors.Is(err, store.ErrSSOIssuerChanged) {
		http.Error(w, "the SSO connection has changed: start linking again", http.StatusConflict)
		return
	}
	if err != nil {
		slog.ErrorContext(ctx, "oidc link: upsert identity", "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	srv.auditLog(r, audit.Entry{ //nolint:exhaustruct // optional fields
		OrgID:      conn.OrgID,
		ActorID:    &userID,
		Action:     "create",
		EntityType: "sso_identity",
		EntityID:   userID.String(),
		EntityName: claims.Email,
		Success:    true,
		NewState: map[string]any{
			"provider_key":     store.SSOIdentityProvider(conn.ID),
			"provider_user_id": claims.Sub,
			"email":            claims.Email,
		},
	})

	writeJSON(w, http.StatusOK, map[string]string{"status": "linked"})
}
