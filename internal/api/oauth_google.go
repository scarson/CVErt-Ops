// ABOUTME: Google OIDC login flow: init redirect and callback handler.
// ABOUTME: Matches on Google account sub claim (never email) per PLAN.md §7.2.
package api

import (
	"crypto/subtle"
	"errors"
	"log/slog"
	"net/http"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/scarson/cvert-ops/internal/store"
)

// googleClaims holds the subset of Google ID token claims we use.
type googleClaims struct {
	Sub           string `json:"sub"`
	Email         string `json:"email"`
	EmailVerified bool   `json:"email_verified"`
	Name          string `json:"name"`
	Nonce         string `json:"nonce"`
}

// googleCallbackPath is where Google sends the person back.
const googleCallbackPath = "/api/v1/auth/oauth/google/callback"

// googleInitHandler handles GET /api/v1/auth/oauth/google.
// Ends the browser session the access cookie names, generates state + nonce, sets
// cookies, and redirects to Google's authorize URL.
func (srv *Server) googleInitHandler(w http.ResponseWriter, r *http.Request) {
	if srv.googleOIDC == nil {
		http.Error(w, "Google OIDC not configured", http.StatusNotImplemented)
		return
	}
	state, err := newSignInState(googleStatePurpose)
	if err != nil {
		slog.ErrorContext(r.Context(), "google oidc init: generate state", "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	nonce, err := generateOAuthState() // reuses the same CSPRNG helper for nonce
	if err != nil {
		slog.ErrorContext(r.Context(), "google oidc init: generate nonce", "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if !srv.endSessionBeforeProviderSignIn(w, r) {
		return
	}
	srv.setStateCookie(w, state, googleCallbackPath)
	srv.setNonceCookie(w, nonce, googleCallbackPath)
	authURL := srv.googleOAuth.AuthCodeURL(state, oauth2.SetAuthURLParam("nonce", nonce))
	http.Redirect(w, r, authURL, http.StatusFound)
}

// googleCallbackHandler handles GET /api/v1/auth/oauth/google/callback.
// Validates state, issuer and nonce, verifies the ID token, upserts the identity,
// and ends the sign-in through finishProviderSignIn.
func (srv *Server) googleCallbackHandler(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if srv.googleOIDC == nil {
		http.Error(w, "Google OIDC not configured", http.StatusNotImplemented)
		return
	}

	// 1. Validate CSRF state.
	if err := srv.takeSignInState(w, r, googleCallbackPath, googleStatePurpose); err != nil {
		http.Error(w, "invalid state: "+err.Error(), http.StatusBadRequest)
		return
	}

	// 2. The answer must come from Google, which names itself in it (RFC 9207).
	metadata, err := readAnswerMetadata(srv.googleOIDC)
	if err != nil {
		slog.ErrorContext(ctx, "google oidc: read provider metadata", "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if err := metadata.checkIssuer(r.URL.Query()["iss"]); err != nil {
		slog.WarnContext(ctx, "google oidc: issuer of the answer", "error", err)
		http.Error(w, "the answer does not come from Google: sign in again", http.StatusBadRequest)
		return
	}

	// 3. Exchange authorization code for tokens.
	ctx = srv.providerContext(ctx)
	code := r.URL.Query().Get("code")
	token, err := srv.googleOAuth.Exchange(ctx, code)
	if err != nil {
		slog.ErrorContext(ctx, "google oidc: exchange code", "error", codeExchangeError(err))
		http.Error(w, "authentication failed", http.StatusBadRequest)
		return
	}

	// 4. Extract and verify the ID token.
	rawIDToken, ok := token.Extra("id_token").(string)
	if !ok || rawIDToken == "" {
		slog.ErrorContext(ctx, "google oidc: missing id_token in token response")
		http.Error(w, "authentication failed", http.StatusBadRequest)
		return
	}
	verifier := srv.googleOIDC.Verifier(&oidc.Config{ClientID: srv.googleOAuth.ClientID})
	idToken, err := verifier.Verify(ctx, rawIDToken)
	if err != nil {
		slog.ErrorContext(ctx, "google oidc: verify id token", "error", oidcError(err))
		http.Error(w, "authentication failed", http.StatusBadRequest)
		return
	}

	// 5. Extract claims.
	var claims googleClaims
	if err := idTokenClaims(idToken, &claims); err != nil {
		slog.ErrorContext(ctx, "google oidc: extract claims", "error", err)
		http.Error(w, "authentication failed", http.StatusBadRequest)
		return
	}
	if store.CheckProviderUserID("google", claims.Sub) != nil {
		http.Error(w, "missing or invalid sub in ID token", http.StatusBadRequest)
		return
	}
	if !claims.EmailVerified {
		http.Error(w, "email not verified on Google account", http.StatusBadRequest)
		return
	}
	if claims.Email = providerEmail(claims.Email); claims.Email == "" {
		http.Error(w, "no email address on Google account", http.StatusBadRequest)
		return
	}

	// 6. Validate nonce (required per PLAN.md §7.2).
	storedNonce, err := srv.validateNonceCookie(r, w, googleCallbackPath)
	if err != nil {
		http.Error(w, "invalid nonce: "+err.Error(), http.StatusBadRequest)
		return
	}
	if subtle.ConstantTimeCompare([]byte(storedNonce), []byte(claims.Nonce)) != 1 {
		http.Error(w, "nonce mismatch", http.StatusBadRequest)
		return
	}

	// 7. Look up user by Google sub — NEVER by email (PLAN.md §7.2).
	user, err := srv.store.GetUserByProviderID(ctx, "google", claims.Sub)
	if err != nil {
		slog.ErrorContext(ctx, "google oidc: get user by provider id", "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	if user == nil {
		// Enforce registration mode — only allow auto-creation when registration is open.
		if srv.cfg.RegistrationMode != "open" {
			http.Error(w, "registration is not open", http.StatusForbidden)
			return
		}

		// New user — create account (no password; Google-only auth).
		user, _, err = srv.store.SignUpUser(ctx, store.SignUp{
			Email:          claims.Email,
			DisplayName:    providerDisplayName(claims.Name, claims.Email),
			Provider:       "google",
			ProviderUserID: claims.Sub,
			EmailVerified:  claims.EmailVerified,
		})
		if err != nil {
			if errors.Is(err, store.ErrProviderIdentityTaken) { // race with another sign-up through this account
				http.Error(w, "Google account already registered, please sign in again", http.StatusConflict)
				return
			}
			if pgErrCode(err) == "23505" {
				http.Error(w, "email already registered via another method", http.StatusConflict)
				return
			}
			slog.ErrorContext(ctx, "google oidc: sign up user", "error", err)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
	} else if err := srv.store.UpsertUserIdentity(ctx, user.ID, "google", claims.Sub, claims.Email); err != nil {
		// The upsert keeps the identity's email current (Google email may change).
		slog.ErrorContext(ctx, "google oidc: upsert identity", "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	// 8. Apply the remaining sign-in steps, issue tokens and redirect to the SPA.
	srv.finishProviderSignIn(w, r, user)
}
