// ABOUTME: GitHub OAuth2 login flow: init redirect and callback handler.
// ABOUTME: Matches on GitHub numeric user ID (never email) per PLAN.md §7.2.
package api

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"golang.org/x/oauth2"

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

// gitHubAccountUnread answers a sign-in for which GitHub gave no account that can be used.
const gitHubAccountUnread = "could not read your GitHub account, please sign in again"

// fetchGitHubAccount returns the account that client's access token belongs to and the
// account's addresses. An account without a positive ID and a login is an error: the ID is
// what the person is recognized by at every later sign-in (PLAN.md §7.2).
func (srv *Server) fetchGitHubAccount(ctx context.Context, client *http.Client) (*githubUser, []githubEmail, error) {
	var user githubUser
	if err := getProviderJSON(ctx, client, srv.ghAPIBaseURL+"/user", &user); err != nil {
		return nil, nil, err
	}
	if user.ID <= 0 || strings.TrimSpace(user.Login) == "" {
		return nil, nil, errors.New("GET /user answered an account without a positive ID and a login")
	}
	var emails []githubEmail
	if err := getProviderJSON(ctx, client, srv.ghAPIBaseURL+"/user/emails", &emails); err != nil {
		return nil, nil, err
	}
	return &user, emails, nil
}

// gitHubCallbackPath is where GitHub sends the person back.
const gitHubCallbackPath = "/api/v1/auth/oauth/github/callback"

// githubInitHandler handles GET /api/v1/auth/oauth/github.
// Ends the browser session the access cookie names, generates state, sets the
// oauth_state cookie, and redirects to GitHub's authorize URL.
func (srv *Server) githubInitHandler(w http.ResponseWriter, r *http.Request) {
	if srv.ghOAuth == nil {
		http.Error(w, "GitHub OAuth not configured", http.StatusNotImplemented)
		return
	}
	state, err := newSignInState(gitHubStatePurpose)
	if err != nil {
		slog.ErrorContext(r.Context(), "github oauth init: generate state", "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if !srv.endSessionBeforeProviderSignIn(w, r) {
		return
	}
	srv.setStateCookie(w, state, gitHubCallbackPath)
	http.Redirect(w, r, srv.ghOAuth.AuthCodeURL(state), http.StatusFound)
}

// githubCallbackHandler handles GET /api/v1/auth/oauth/github/callback.
// Validates state, exchanges the code, fetches the account, upserts the identity,
// and ends the sign-in through finishProviderSignIn.
func (srv *Server) githubCallbackHandler(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if srv.ghOAuth == nil {
		http.Error(w, "GitHub OAuth not configured", http.StatusNotImplemented)
		return
	}

	// 1. Validate CSRF state.
	if err := srv.takeSignInState(w, r, gitHubCallbackPath, gitHubStatePurpose); err != nil {
		http.Error(w, "invalid state: "+err.Error(), http.StatusBadRequest)
		return
	}

	// 2. Exchange authorization code for access token.
	ctx = srv.providerContext(ctx)
	code := r.URL.Query().Get("code")
	token, err := srv.ghOAuth.Exchange(ctx, code)
	if err != nil {
		slog.ErrorContext(ctx, "github oauth: exchange code", "error", codeExchangeError(err))
		http.Error(w, "authentication failed", http.StatusBadRequest)
		return
	}

	// 3. Fetch the GitHub account and its addresses (user:email scope required).
	// The token was just issued, so a client that would refresh it is not needed. The error of a
	// refused refresh holds the token endpoint's whole answer, which can be a credential.
	ghUser, ghEmails, err := srv.fetchGitHubAccount(ctx, oauth2.NewClient(ctx, oauth2.StaticTokenSource(token)))
	if err != nil {
		slog.ErrorContext(ctx, "github oauth: read account", "error", err)
		http.Error(w, gitHubAccountUnread, http.StatusBadGateway)
		return
	}

	// 4. Pick the verified primary email.
	var primaryEmail string
	for _, e := range ghEmails {
		if e.Primary && e.Verified {
			primaryEmail = providerEmail(e.Email)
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
		user, _, err = srv.store.SignUpUser(ctx, store.SignUp{
			Email:          primaryEmail,
			DisplayName:    providerDisplayName(ghUser.Name, ghUser.Login),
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
