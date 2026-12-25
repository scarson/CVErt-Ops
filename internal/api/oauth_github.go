// ABOUTME: GitHub OAuth2 login flow: init redirect and callback handler.
// ABOUTME: Matches on GitHub numeric user ID (never email) per PLAN.md §7.2.
package api

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"

	"github.com/scarson/cvert-ops/internal/store"
)

// githubUser is the subset of fields returned by GET https://api.github.com/user.
type githubUser struct {
	ID    int64  `json:"id"`    // immutable numeric ID — the authoritative identity key
	Login string `json:"login"` // display name fallback when Name is empty
	Name  string `json:"name"`
}

// githubEmail is one entry from GET https://api.github.com/user/emails.
type githubEmail struct {
	Email    string `json:"email"`
	Primary  bool   `json:"primary"`
	Verified bool   `json:"verified"`
}

// githubInitHandler handles GET /api/v1/auth/oauth/github.
// Ends the browser session the access cookie names, generates state, sets the
// oauth_state cookie, and redirects to GitHub's authorize URL.
func (srv *Server) githubInitHandler(w http.ResponseWriter, r *http.Request) {
	if srv.ghOAuth == nil {
		http.Error(w, "GitHub OAuth not configured", http.StatusNotImplemented)
		return
	}
	state, err := generateOAuthState()
	if err != nil {
		slog.ErrorContext(r.Context(), "github oauth init: generate state", "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if !srv.endSessionBeforeProviderSignIn(w, r) {
		return
	}
	srv.setStateCookie(w, state)
	http.Redirect(w, r, srv.ghOAuth.AuthCodeURL(state), http.StatusFound)
}

// githubCallbackHandler handles GET /api/v1/auth/oauth/github/callback.
// Validates state, exchanges the code, fetches user info, upserts the identity,
// and ends the sign-in through finishProviderSignIn.
func (srv *Server) githubCallbackHandler(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()

	// 1. Validate CSRF state.
	state := r.URL.Query().Get("state")
	if err := srv.validateStateCookie(r, w, state); err != nil {
		http.Error(w, "invalid state: "+err.Error(), http.StatusBadRequest)
		return
	}

	// 2. Exchange authorization code for access token.
	code := r.URL.Query().Get("code")
	token, err := srv.ghOAuth.Exchange(ctx, code)
	if err != nil {
		slog.ErrorContext(ctx, "github oauth: exchange code", "error", err)
		http.Error(w, "authentication failed", http.StatusBadRequest)
		return
	}

	httpClient := srv.ghOAuth.Client(ctx, token)

	// 3. Fetch GitHub user profile.
	userReq, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.ghAPIBaseURL+"/user", nil)
	if err != nil {
		slog.ErrorContext(ctx, "github oauth: build user request", "error", err)
		http.Error(w, "authentication failed", http.StatusInternalServerError)
		return
	}
	resp, err := httpClient.Do(userReq) //nolint:gosec // G704 false positive: ghAPIBaseURL is internal server config
	if err != nil {
		slog.ErrorContext(ctx, "github oauth: fetch user", "error", err)
		http.Error(w, "authentication failed", http.StatusInternalServerError)
		return
	}
	defer resp.Body.Close() //nolint:errcheck
	var ghUser githubUser
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&ghUser); err != nil {
		slog.ErrorContext(ctx, "github oauth: decode user", "error", err)
		http.Error(w, "authentication failed", http.StatusInternalServerError)
		return
	}

	// 4. Fetch verified primary email (user:email scope required).
	emailsReq, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.ghAPIBaseURL+"/user/emails", nil)
	if err != nil {
		slog.ErrorContext(ctx, "github oauth: build emails request", "error", err)
		http.Error(w, "authentication failed", http.StatusInternalServerError)
		return
	}
	resp2, err := httpClient.Do(emailsReq) //nolint:gosec // G704 false positive: ghAPIBaseURL is internal server config
	if err != nil {
		slog.ErrorContext(ctx, "github oauth: fetch emails", "error", err)
		http.Error(w, "authentication failed", http.StatusInternalServerError)
		return
	}
	defer resp2.Body.Close() //nolint:errcheck
	var ghEmails []githubEmail
	if err := json.NewDecoder(io.LimitReader(resp2.Body, 1<<20)).Decode(&ghEmails); err != nil {
		slog.ErrorContext(ctx, "github oauth: decode emails", "error", err)
		http.Error(w, "authentication failed", http.StatusInternalServerError)
		return
	}

	var primaryEmail string
	for _, e := range ghEmails {
		if e.Primary && e.Verified {
			primaryEmail = e.Email
			break
		}
	}
	if primaryEmail == "" {
		http.Error(w, "no verified primary email on GitHub account", http.StatusBadRequest)
		return
	}

	// 5. Look up user by GitHub numeric ID — NEVER by email (PLAN.md §7.2).
	providerUserID := strconv.FormatInt(ghUser.ID, 10)
	user, err := srv.store.GetUserByProviderID(ctx, "github", providerUserID)
	if err != nil {
		slog.ErrorContext(ctx, "github oauth: get user by provider id", "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	if user == nil {
		// Enforce registration mode — only allow auto-creation when registration is open.
		if srv.cfg.RegistrationMode != "open" {
			http.Error(w, "registration is not open", http.StatusForbidden)
			return
		}

		// New user — create account with no password (OAuth-only).
		displayName := ghUser.Name
		if displayName == "" {
			displayName = ghUser.Login
		}
		user, _, err = srv.store.SignUpUser(ctx, store.SignUp{
			Email:          primaryEmail,
			DisplayName:    displayName,
			Provider:       "github",
			ProviderUserID: providerUserID,
			EmailVerified:  true, // primaryEmail is one of the addresses GitHub calls verified
		})
		if err != nil {
			if errors.Is(err, store.ErrProviderIdentityTaken) { // race with another sign-up through this account
				http.Error(w, "GitHub account already registered, please sign in again", http.StatusConflict)
				return
			}
			if pgErrCode(err) == "23505" {
				http.Error(w, "email already registered via another method", http.StatusConflict)
				return
			}
			slog.ErrorContext(ctx, "github oauth: sign up user", "error", err)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
	} else if err := srv.store.UpsertUserIdentity(ctx, user.ID, "github", providerUserID, primaryEmail); err != nil {
		// The upsert keeps the identity's email current (GitHub email may change).
		slog.ErrorContext(ctx, "github oauth: upsert identity", "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	// 6. Apply the remaining sign-in steps, issue tokens and redirect to the SPA.
	srv.finishProviderSignIn(w, r, user)
}
