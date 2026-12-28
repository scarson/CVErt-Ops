// ABOUTME: Generic OIDC SSO login flow, and the code exchange it shares with identity linking.
// ABOUTME: Dynamically loads SSO connection config from DB; matches on provider identity.
package api

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sync"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"golang.org/x/oauth2"

	"github.com/scarson/cvert-ops/internal/crypto"
	"github.com/scarson/cvert-ops/internal/store"
)

// oidcClaims holds the subset of OIDC ID token claims used for SSO.
type oidcClaims struct {
	Sub   string `json:"sub"`
	Email string `json:"email"`
	Nonce string `json:"nonce"`
}

// oidcPathPrefix starts the paths of sign-in and linking through an org's SSO connection.
const oidcPathPrefix = "/api/v1/auth/oidc/"

// oidcCallbackPath is where the org's identity provider sends a person who signs in back to. It
// names the org and not the connection, so an owner can register it before the connection exists,
// and it stays when the connection is made again.
func oidcCallbackPath(orgID uuid.UUID) string {
	return oidcPathPrefix + orgID.String() + "/callback"
}

// ssoLinkCallbackPath is where the org's identity provider sends a member who links back to.
func ssoLinkCallbackPath(orgID uuid.UUID) string {
	return oidcPathPrefix + orgID.String() + "/link-callback"
}

// ssoStatePurpose is the purpose of a sign-in state made for conn with the issuer it has.
func ssoStatePurpose(conn *store.SSOConnectionRow) string {
	issuer := sha256.Sum256([]byte(conn.IssuerUrl))
	return conn.ID.String() + "_" + hex.EncodeToString(issuer[:])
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
		return nil, nil, fmt.Errorf("oidc provider: %w", oidcError(err))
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

// oidcInitRedirect starts a sign-in: it generates state + nonce, sets cookies, and
// redirects to the IdP. It ends the browser session the access cookie names through
// endSessionBeforeProviderSignIn just before the redirect, once the provider
// configuration is built: a provider that cannot be discovered answers an error and
// signs no one out.
func (srv *Server) oidcInitRedirect(w http.ResponseWriter, r *http.Request, conn *store.SSOConnectionRow) {
	ctx := r.Context()
	callbackPath := oidcCallbackPath(conn.OrgID)

	oauthCfg, _, err := srv.oidcBuildOAuthConfig(ctx, conn, srv.cfg.ExternalURL+callbackPath)
	if err != nil {
		slog.ErrorContext(ctx, "oidc init: build config", "error", err)
		http.Error(w, "SSO configuration error", http.StatusInternalServerError)
		return
	}

	state, err := newSignInState(ssoStatePurpose(conn))
	if err != nil {
		slog.ErrorContext(ctx, "oidc init: generate state", "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	nonce, err := generateOAuthState()
	if err != nil {
		slog.ErrorContext(ctx, "oidc init: generate nonce", "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	if !srv.endSessionBeforeProviderSignIn(w, r) {
		return
	}
	srv.setStateCookie(w, state, callbackPath)
	srv.setNonceCookie(w, nonce, callbackPath)
	authURL := oauthCfg.AuthCodeURL(state, oauth2.SetAuthURLParam("nonce", nonce))
	http.Redirect(w, r, authURL, http.StatusFound) //nolint:gosec // G710: authURL is the configured IdP's discovered authorization endpoint, not request input
}

// oidcVerifyCallback loads the SSO connection of the org in the callback's address, checks that
// the sign-in was started for that connection and its issuer, and has oidcExchangeCode verify the
// answer. Returns the claims and the connection as it was loaded: its IssuerUrl is the issuer that
// vouched for the claims. On failure writes an error response and returns ok=false. A browser that
// started no sign-in for the org's connection gets the same answers whether or not the org exists,
// has a connection or has it disabled.
func (srv *Server) oidcVerifyCallback(w http.ResponseWriter, r *http.Request) (conn *store.SSOConnectionRow, claims *oidcClaims, ok bool) {
	orgID, ok := callbackOrgID(w, r)
	if !ok {
		return nil, nil, false
	}
	conn, ok = srv.callbackConnection(w, r, orgID)
	if !ok {
		return nil, nil, false
	}
	callbackPath := oidcCallbackPath(orgID)
	var purpose string
	if conn != nil {
		purpose = ssoStatePurpose(conn)
	}
	err := srv.takeSignInState(w, r, callbackPath, purpose)
	if err == nil && conn == nil {
		err = errStateOfAnotherSignIn
	}
	if err != nil {
		http.Error(w, "invalid state: "+err.Error(), http.StatusBadRequest)
		return nil, nil, false
	}
	nonce, err := srv.validateNonceCookie(r, w, callbackPath)
	if err != nil {
		http.Error(w, "invalid nonce: "+err.Error(), http.StatusBadRequest)
		return nil, nil, false
	}
	if !conn.Enabled {
		http.Error(w, "SSO connection is disabled", http.StatusForbidden)
		return nil, nil, false
	}
	claims, ok = srv.oidcExchangeCode(w, r, conn, srv.cfg.ExternalURL+callbackPath, nonce)
	return conn, claims, ok
}

// callbackOrgID returns the org in a callback's address. On failure it writes an error response and
// returns ok=false.
func callbackOrgID(w http.ResponseWriter, r *http.Request) (orgID uuid.UUID, ok bool) {
	orgID, err := uuid.Parse(chi.URLParam(r, "org_id"))
	if err != nil {
		http.Error(w, "invalid org_id", http.StatusBadRequest)
		return uuid.Nil, false
	}
	return orgID, true
}

// callbackConnection returns the SSO connection of a callback's org, nil when it has none. On
// failure it writes an error response and returns ok=false.
func (srv *Server) callbackConnection(w http.ResponseWriter, r *http.Request, orgID uuid.UUID) (conn *store.SSOConnectionRow, ok bool) {
	conn, err := srv.store.GetSSOConnection(r.Context(), orgID)
	if err != nil {
		slog.ErrorContext(r.Context(), "oidc callback: get connection", "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return nil, false
	}
	return conn, true
}

// answerFromAnotherIssuer answers a callback whose issuer is not the connection's.
const answerFromAnotherIssuer = "the answer does not come from the organization's identity provider: start again"

// checkAnswerIssuer checks the values of the iss parameter of a provider's answer (RFC 9207), if
// there are any: each must be exactly the issuer, character by character.
func checkAnswerIssuer(values []string, issuer string) error {
	for _, iss := range values {
		if iss != issuer {
			return fmt.Errorf("iss is %.200q, want %q", iss, issuer)
		}
	}
	return nil
}

// answerMetadata is what a provider's discovery document says about the iss parameter of its answers.
type answerMetadata struct {
	Issuer      string `json:"issuer"`
	NamesIssuer bool   `json:"authorization_response_iss_parameter_supported"`
}

// readAnswerMetadata reads the provider's answerMetadata. A member of another type is an error.
func readAnswerMetadata(provider *oidc.Provider) (answerMetadata, error) {
	var metadata answerMetadata
	err := provider.Claims(&metadata)
	return metadata, err
}

// checkIssuer checks the values of the iss parameter of the provider's answer as checkAnswerIssuer
// does. A provider that says it names itself in its answers must have done so.
func (m answerMetadata) checkIssuer(values []string) error {
	if m.NamesIssuer && len(values) == 0 {
		return fmt.Errorf("there is no iss, and the metadata of %q says there is", m.Issuer)
	}
	return checkAnswerIssuer(values, m.Issuer)
}

// oidcExchangeCode checks that a callback's answer comes from conn's issuer, as far as the
// provider says so, exchanges its authorization code at conn's provider and verifies
// the ID token, which must carry wantNonce. On failure writes an error response and returns
// ok=false. The caller has checked the callback's state.
func (srv *Server) oidcExchangeCode(w http.ResponseWriter, r *http.Request, conn *store.SSOConnectionRow, redirectURL, wantNonce string) (claims *oidcClaims, ok bool) {
	ctx := r.Context()

	// 1. The answer must not name another issuer, whatever else it says.
	answerIssuer := r.URL.Query()["iss"]
	if err := checkAnswerIssuer(answerIssuer, conn.IssuerUrl); err != nil {
		slog.WarnContext(ctx, "oidc callback: issuer of the answer", "error", err, "org_id", conn.OrgID)
		http.Error(w, answerFromAnotherIssuer, http.StatusBadRequest)
		return nil, false
	}

	// 2. The provider reports a refusal, such as the person cancelling, with an error and no code.
	code := r.URL.Query().Get("code")
	if code == "" {
		http.Error(w, "the identity provider sent no confirmation: the request was cancelled or refused there", http.StatusBadRequest)
		return nil, false
	}

	// 3. Build OIDC provider + oauth2 config.
	oauthCfg, provider, err := srv.oidcBuildOAuthConfig(ctx, conn, redirectURL)
	if err != nil {
		slog.ErrorContext(ctx, "oidc callback: build config", "error", err)
		http.Error(w, "SSO configuration error", http.StatusInternalServerError)
		return nil, false
	}

	// 4. A provider that says it names itself in its answers must have done so.
	metadata, err := readAnswerMetadata(provider)
	if err != nil {
		slog.ErrorContext(ctx, "oidc callback: read provider metadata", "error", err)
		http.Error(w, "SSO configuration error", http.StatusInternalServerError)
		return nil, false
	}
	if err := metadata.checkIssuer(answerIssuer); err != nil {
		slog.WarnContext(ctx, "oidc callback: issuer of the answer", "error", err, "org_id", conn.OrgID)
		http.Error(w, answerFromAnotherIssuer, http.StatusBadRequest)
		return nil, false
	}

	// 5. Exchange authorization code for tokens, through the SSRF-safe client:
	// the token endpoint is whatever the provider's discovery document names.
	ssoCtx := srv.ssoContext(ctx)
	token, err := oauthCfg.Exchange(ssoCtx, code)
	if err != nil {
		slog.ErrorContext(ctx, "oidc callback: exchange code", "error", codeExchangeError(err))
		http.Error(w, "authentication failed", http.StatusBadRequest)
		return nil, false
	}

	// 6. Extract and verify the ID token.
	rawIDToken, isStr := token.Extra("id_token").(string)
	if !isStr || rawIDToken == "" {
		slog.ErrorContext(ctx, "oidc callback: missing id_token in token response")
		http.Error(w, "authentication failed", http.StatusBadRequest)
		return nil, false
	}
	verifier := provider.Verifier(&oidc.Config{ClientID: conn.ClientID}) //nolint:exhaustruct // only ClientID needed
	idToken, err := verifier.Verify(ssoCtx, rawIDToken)
	if err != nil {
		slog.ErrorContext(ctx, "oidc callback: verify id token", "error", oidcError(err))
		http.Error(w, "authentication failed", http.StatusBadRequest)
		return nil, false
	}

	// 7. Extract claims.
	var c oidcClaims
	if err := idTokenClaims(idToken, &c); err != nil {
		slog.ErrorContext(ctx, "oidc callback: extract claims", "error", err)
		http.Error(w, "authentication failed", http.StatusBadRequest)
		return nil, false
	}
	if store.CheckProviderUserID(store.SSOIdentityProvider(conn.ID), c.Sub) != nil {
		http.Error(w, "missing or invalid sub in ID token", http.StatusBadRequest)
		return nil, false
	}
	// The address is only shown, so a link does without one that cannot be stored.
	c.Email = providerEmail(c.Email)

	// 8. Validate nonce.
	if subtle.ConstantTimeCompare([]byte(wantNonce), []byte(c.Nonce)) != 1 {
		http.Error(w, "nonce mismatch", http.StatusBadRequest)
		return nil, false
	}

	return &c, true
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

	srv.oidcInitRedirect(w, r, conn)
}

// oidcCallbackHandler handles GET /api/v1/auth/oidc/{org_id}/callback.
// Validates state, verifies the ID token, matches by provider identity, and ends
// the sign-in through finishProviderSignIn, which redirects to the SPA.
// Unlike Google/GitHub OAuth, SSO does NOT auto-create users — returns 403 if no active member
// of the org is linked to the identity.
func (srv *Server) oidcCallbackHandler(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()

	conn, claims, ok := srv.oidcVerifyCallback(w, r)
	if !ok {
		return
	}

	// Look up the org's active member by provider identity: the connection, its issuer and sub.
	// SSO does NOT auto-create users — admin must link identities first.
	user, err := srv.store.GetUserBySSOIdentity(ctx, conn.ID, conn.IssuerUrl, claims.Sub)
	if err != nil {
		slog.ErrorContext(ctx, "oidc callback: get user", "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if user == nil {
		http.Error(w, "no active member of this organization is linked to this identity: sign in another way and link your account, or ask your admin", http.StatusForbidden)
		return
	}

	// Apply the remaining sign-in steps, issue tokens and redirect to the SPA.
	srv.finishProviderSignIn(w, r, user)
}
