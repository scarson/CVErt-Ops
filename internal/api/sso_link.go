// ABOUTME: Links a signed-in member's account to an identity at their org's SSO provider.
// ABOUTME: The member starts a link on the web app's page and confirms it; the provider's callback finishes it once.
package api

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"time"
	"unicode/utf8"

	"github.com/danielgtaylor/huma/v2"
	"github.com/google/uuid"
	"golang.org/x/oauth2"

	"github.com/scarson/cvert-ops/internal/audit"
	"github.com/scarson/cvert-ops/internal/auth"
	"github.com/scarson/cvert-ops/internal/store"
)

const (
	// ssoLinkCookieName is the cookie that carries a started link to the callback.
	ssoLinkCookieName = "sso_link_flow"
	// ssoLinkTTL is how long the member has at the provider.
	ssoLinkTTL = 5 * time.Minute
	// maxCurrentPasswordLength is the maxLength of current_password in the published schemas.
	maxCurrentPasswordLength = 1024
)

// What the link page is told when the browser comes back to it.
const (
	ssoLinkOutcomeLinked  = "linked"
	ssoLinkOutcomeSession = "session" // the session that started the link is not the one that came back
	ssoLinkOutcomeTaken   = "taken"   // the identity is linked to another user
	ssoLinkOutcomeChanged = "changed" // the connection no longer has the issuer the member agreed to
)

// membershipForbidsLink answers a callback for a user who may not link through the org.
const membershipForbidsLink = "your membership in this organization no longer lets you link an identity"

// ssoLinkPageResponse is what a member is shown before linking.
type ssoLinkPageResponse struct {
	OrgName     string         `json:"org_name" doc:"Name of the organization."`
	DisplayName string         `json:"display_name" doc:"Name the org's owner gave the SSO connection."`
	IssuerURL   string         `json:"issuer_url" doc:"The identity provider. Whoever runs it can sign in as the user of any identity linked to it."`
	Enabled     bool           `json:"enabled" doc:"False when the connection is disabled: it takes no link and no sign-in."`
	Links       []ssoLinkEntry `json:"links" doc:"The caller's own identities linked through the connection."`
}

// ssoLinkEntry is one identity linked to the caller.
type ssoLinkEntry struct {
	Email    string `json:"email" doc:"The email address the provider gave with the identity; empty if it gave none that can be stored."`
	LinkedAt string `json:"linked_at" format:"date-time" doc:"When the identity was linked."`
}

// startSSOLinkBody is the request body for POST /orgs/{org_id}/sso/link.
type startSSOLinkBody struct {
	IssuerURL       string  `json:"issuer_url" doc:"The issuer_url the user was shown and agreed to. If the connection has another one by now, the answer is 409."`
	CurrentPassword *string `json:"current_password,omitempty" minLength:"1" maxLength:"1024" doc:"Current password. Required for an account that has one"`
}

// startSSOLinkResponse tells the web app where to send the browser.
type startSSOLinkResponse struct {
	AuthorizationURL string `json:"authorization_url" doc:"The identity provider's address to open in the same browser within 5 minutes."`
}

// ssoLinkConnection returns the SSO connection of the request's org for a member with a
// browser session. An API key is refused: a link gives a way to sign in as the user, which a
// key of one org must not. On failure it writes the response and returns nil.
func (srv *Server) ssoLinkConnection(w http.ResponseWriter, r *http.Request) *store.SSOConnectionRow {
	ctx := r.Context()
	orgID := ctx.Value(ctxOrgID).(uuid.UUID) //nolint:errcheck,forcetypeassert // set by RBAC middleware
	if _, isSession := ctx.Value(ctxSessionID).(uuid.UUID); !isSession {
		writeProblem(w, http.StatusForbidden, "forbidden: API keys cannot link an SSO identity")
		return nil
	}
	conn, err := srv.store.GetSSOConnection(ctx, orgID)
	if err != nil {
		slog.ErrorContext(ctx, "sso link: get connection", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return nil
	}
	if conn == nil {
		writeProblem(w, http.StatusNotFound, "no SSO connection configured for this organization")
		return nil
	}
	return conn
}

// getSSOLinkHandler handles GET /api/v1/orgs/{org_id}/sso/link.
// Requires member+ with a browser session. It only describes the connection and the
// caller's own links, and starts nothing.
func (srv *Server) getSSOLinkHandler(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	conn := srv.ssoLinkConnection(w, r)
	if conn == nil {
		return
	}
	org, err := srv.store.GetOrgByID(ctx, conn.OrgID)
	if err != nil || org == nil {
		slog.ErrorContext(ctx, "sso link: get org", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}
	userID := ctx.Value(ctxUserID).(uuid.UUID) //nolint:errcheck,forcetypeassert // set by RequireAuthenticated
	identities, err := srv.store.ListIdentitiesByProviderAndUsers(ctx, store.SSOIdentityProvider(conn.ID), []uuid.UUID{userID})
	if err != nil {
		slog.ErrorContext(ctx, "sso link: list identities", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}
	links := make([]ssoLinkEntry, 0, len(identities))
	for _, identity := range identities {
		links = append(links, ssoLinkEntry{Email: identity.Email, LinkedAt: identity.CreatedAt.Format(time.RFC3339)})
	}
	writeJSON(w, http.StatusOK, ssoLinkPageResponse{
		OrgName: org.Name, DisplayName: conn.DisplayName, IssuerURL: conn.IssuerUrl, Enabled: conn.Enabled, Links: links,
	})
}

// startSSOLinkHandler handles POST /api/v1/orgs/{org_id}/sso/link.
// Requires member+ with a browser session. The caller names the issuer they were shown and
// confirms that they are the account's user (reauthenticate). The answer is the provider's
// address, and a cookie that lets this browser session finish this one link.
func (srv *Server) startSSOLinkHandler(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	conn := srv.ssoLinkConnection(w, r)
	if conn == nil {
		return
	}
	var req startSSOLinkBody
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.IssuerURL == "" {
		writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed",
			&huma.ErrorDetail{Message: "issuer_url is required", Location: "body.issuer_url"})
		return
	}
	if req.CurrentPassword != nil {
		if n := utf8.RuneCountInString(*req.CurrentPassword); n < 1 || n > maxCurrentPasswordLength {
			writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed",
				&huma.ErrorDetail{Message: fmt.Sprintf("current_password must have 1 to %d characters", maxCurrentPasswordLength), Location: "body.current_password"})
			return
		}
	}
	if !conn.Enabled {
		writeProblem(w, http.StatusForbidden, "SSO connection is disabled")
		return
	}
	if req.IssuerURL != conn.IssuerUrl {
		writeProblem(w, http.StatusConflict, "the SSO connection has another issuer: read the page again")
		return
	}

	userID := ctx.Value(ctxUserID).(uuid.UUID)       //nolint:errcheck,forcetypeassert // set by RequireAuthenticated
	sessionID := ctx.Value(ctxSessionID).(uuid.UUID) //nolint:errcheck,forcetypeassert // checked by ssoLinkConnection
	if err := srv.reauthenticate(ctx, userID, sessionID, req.CurrentPassword, "sso-link", "link your account"); err != nil {
		writeStatusError(w, err)
		return
	}

	authURL, flow, err := srv.beginSSOLink(ctx, conn, userID, sessionID)
	if err != nil {
		slog.ErrorContext(ctx, "sso link: begin", "error", err)
		writeProblem(w, http.StatusInternalServerError, "SSO configuration error")
		return
	}
	http.SetCookie(w, srv.ssoLinkCookie(conn.OrgID, flow, int(ssoLinkTTL.Seconds())))
	writeJSON(w, http.StatusOK, startSSOLinkResponse{AuthorizationURL: authURL})
}

// beginSSOLink returns the provider address that asks for an identity to link to the user,
// and the token that carries the link to the callback.
func (srv *Server) beginSSOLink(ctx context.Context, conn *store.SSOConnectionRow, userID, sessionID uuid.UUID) (authURL, flow string, err error) {
	oauthCfg, _, err := srv.oidcBuildOAuthConfig(ctx, conn, srv.cfg.ExternalURL+ssoLinkCallbackPath(conn.OrgID))
	if err != nil {
		return "", "", err
	}
	state, err := generateOAuthState()
	if err != nil {
		return "", "", err
	}
	nonce, err := generateOAuthState()
	if err != nil {
		return "", "", err
	}
	authURL = oauthCfg.AuthCodeURL(state, oauth2.SetAuthURLParam("nonce", nonce))
	// The web app opens this address, which the provider's discovery document names, so it
	// must not be a script.
	parsed, err := url.Parse(authURL)
	if err != nil {
		return "", "", err
	}
	if (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.Host == "" {
		return "", "", errors.New("the provider's authorization endpoint is not a web address")
	}
	flow, err = auth.IssueSSOLinkToken(srv.jwtSecret(), auth.SSOLinkClaims{ //nolint:exhaustruct // the issuer sets the rest
		LinkUserID: userID, SessionID: sessionID, ConnectionID: conn.ID, IssuerURL: conn.IssuerUrl, State: state, Nonce: nonce,
	}, ssoLinkTTL)
	return authURL, flow, err
}

// ssoLinkCookie returns the cookie that carries a started link to the org's callback. SameSite=Lax
// is required: the provider's redirect to the callback is cross-site.
func (srv *Server) ssoLinkCookie(orgID uuid.UUID, value string, maxAge int) *http.Cookie {
	return &http.Cookie{ //nolint:gosec,exhaustruct // G124: HttpOnly and SameSite=Lax are set; Secure follows COOKIE_SECURE, which validateConfig requires for HTTPS deployments
		Name:     ssoLinkCookieName,
		Value:    value,
		HttpOnly: true,
		Secure:   srv.cfg.CookieSecure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   maxAge,
		Path:     ssoLinkCallbackPath(orgID),
	}
}

// takeSSOLinkFlow reads the started link that the browser carries and takes it away, so that
// it finishes at most once. It returns nil when there is none, when it ran out, or when the
// callback's state is not its own.
func (srv *Server) takeSSOLinkFlow(w http.ResponseWriter, r *http.Request, orgID uuid.UUID) *auth.SSOLinkClaims {
	cookie, err := r.Cookie(ssoLinkCookieName)
	if err != nil {
		return nil
	}
	http.SetCookie(w, srv.ssoLinkCookie(orgID, "", -1))
	active, previous := srv.jwtVerifySecrets()
	flow, err := auth.ParseSSOLinkToken(cookie.Value, active, previous)
	if err != nil || subtle.ConstantTimeCompare([]byte(flow.State), []byte(r.URL.Query().Get("state"))) != 1 {
		return nil
	}
	return flow
}

// mayLinkSSO reports whether the user may link an identity through the org's SSO connection, by
// the rules of the route that starts a link: an active member+ of an org that is not suspended.
// The callback answers in pages and not behind RequireOrgRole, so nothing else checks it there.
func (srv *Server) mayLinkSSO(ctx context.Context, orgID, userID uuid.UUID) (bool, error) {
	member, err := srv.store.GetOrgMemberRoleAndStatus(ctx, orgID, userID)
	if err != nil || member == nil {
		return false, err
	}
	return !member.DeactivatedAt.Valid && !member.OrgSuspended && parseRole(member.Role) >= RoleMember, nil
}

// oidcLinkCallbackHandler handles GET /api/v1/auth/oidc/{org_id}/link-callback.
// It finishes only a link that startSSOLinkHandler began in the same browser session, through the
// connection that the org in the address has: it links the identity the provider vouches for to the
// user who started the link, if their membership still allows it, and sends the browser back to the
// link page with the outcome. What fails before the link is identified, at the provider, or because
// the member could not open the link page either, is answered in plain text, which ssoLinkErrorPage
// makes a page.
func (srv *Server) oidcLinkCallbackHandler(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	orgID, ok := callbackOrgID(w, r)
	if !ok {
		return
	}
	flow := srv.takeSSOLinkFlow(w, r, orgID)
	if flow == nil {
		http.Error(w, "no link was started in this browser, or it ran out: open the link page and start again", http.StatusBadRequest)
		return
	}
	conn, ok := srv.callbackConnection(w, r, orgID)
	if !ok {
		return
	}
	if conn == nil || conn.ID != flow.ConnectionID {
		http.Error(w, "SSO connection not found", http.StatusNotFound)
		return
	}
	if !conn.Enabled {
		http.Error(w, "SSO connection is disabled", http.StatusForbidden)
		return
	}
	finish := func(outcome string) {
		http.Redirect(w, r, srv.frontendURL(ctx, "/orgs/"+conn.OrgID.String()+"/sso/link", url.Values{"outcome": {outcome}}), http.StatusFound)
	}

	var accessToken string
	if c, err := r.Cookie("access_token"); err == nil {
		accessToken = c.Value
	}
	ctx, caller, ok := srv.activeAccessToken(ctx, accessToken)
	if !ok || caller.UserID != flow.LinkUserID || caller.SessionID != flow.SessionID {
		finish(ssoLinkOutcomeSession)
		return
	}
	if conn.IssuerUrl != flow.IssuerURL {
		finish(ssoLinkOutcomeChanged)
		return
	}
	claims, ok := srv.oidcExchangeCode(w, r, conn, srv.cfg.ExternalURL+ssoLinkCallbackPath(conn.OrgID), flow.Nonce)
	if !ok {
		return
	}

	allowed, err := srv.mayLinkSSO(ctx, conn.OrgID, flow.LinkUserID)
	if err != nil {
		slog.ErrorContext(ctx, "oidc link: get membership", "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if !allowed {
		http.Error(w, membershipForbidsLink, http.StatusForbidden)
		return
	}

	err = srv.store.LinkSSOIdentity(ctx, conn.ID, conn.IssuerUrl, flow.LinkUserID, claims.Sub, claims.Email)
	switch {
	case errors.Is(err, store.ErrSSOIdentityTaken):
		finish(ssoLinkOutcomeTaken)
		return
	case errors.Is(err, store.ErrSSOIssuerChanged):
		finish(ssoLinkOutcomeChanged)
		return
	case errors.Is(err, store.ErrSSONotActiveMember):
		http.Error(w, membershipForbidsLink, http.StatusForbidden)
		return
	case err != nil:
		slog.ErrorContext(ctx, "oidc link: link identity", "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	srv.auditLog(r, audit.Entry{
		OrgID:      conn.OrgID,
		ActorID:    &flow.LinkUserID,
		Action:     "create",
		EntityType: "sso_identity",
		EntityID:   flow.LinkUserID.String(),
		EntityName: claims.Email,
		Success:    true,
		NewState: map[string]any{
			"provider_key":     store.SSOIdentityProvider(conn.ID),
			"provider_user_id": claims.Sub,
			"email":            claims.Email,
		},
	})
	finish(ssoLinkOutcomeLinked)
}
