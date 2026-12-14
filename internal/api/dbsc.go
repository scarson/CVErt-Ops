// ABOUTME: DBSC (Device Bound Session Credentials) wire formats, the registration offer and the
// ABOUTME: registration endpoint, which stores the browser's public key on the session its challenge names.
package api

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/auth"
	logpkg "github.com/scarson/cvert-ops/internal/log"
	"github.com/scarson/cvert-ops/internal/store"
)

// The wire formats below follow what Chrome 158 accepted in the prototype
// (dev/plans/2026-12-13-dbsc-prototype-results.md, Q2).

const (
	dbscRegisterPath = "/api/v1/auth/dbsc/register"
	dbscRefreshPath  = "/api/v1/auth/dbsc/refresh"
)

// registrationHeader is the Secure-Session-Registration value offering ES256
// first: Chrome takes the first algorithm its key provider supports.
func registrationHeader(challenge string) string {
	return `(ES256 RS256);path="` + dbscRegisterPath + `";challenge="` + challenge + `"`
}

// challengeHeader is the Secure-Session-Challenge value for a session.
func challengeHeader(challenge string, sessionID uuid.UUID) string {
	return `"` + challenge + `";id="` + sessionID.String() + `"`
}

// sessionInstructions is the JSON Chrome stores for the session. The scope
// excludes only the SPA's static files, so an expired bound cookie does not hold
// every script and stylesheet request. scope.origin and domain are omitted:
// Chromium defaults them to the registration request's origin, which keeps
// working behind a proxy.
func sessionInstructions(sessionID uuid.UUID, secure bool) map[string]any {
	return map[string]any{
		"session_identifier": sessionID.String(),
		"refresh_url":        dbscRefreshPath,
		"scope": map[string]any{
			"include_site": false,
			"scope_specification": []map[string]any{
				{"type": "exclude", "path": "/assets/"},
			},
		},
		"credentials": []map[string]any{
			{"type": "cookie", "name": "access_token", "attributes": dbscCookieAttributes(secure)},
		},
	}
}

// terminationInstructions ends the browser's DBSC session.
func terminationInstructions(sessionID string) map[string]any {
	return map[string]any{"session_identifier": sessionID, "continue": false}
}

// newDBSCChallenge returns 32 random bytes, base64url without padding (43 characters).
func newDBSCChallenge() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("dbsc challenge: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// dbscActive reports whether the server offers DBSC registration. Chrome
// processes DBSC only over TLS, and a deployment served over HTTPS sets
// COOKIE_SECURE.
func (srv *Server) dbscActive() bool {
	return srv.cfg.CookieSecure
}

// offerDBSCRegistration returns a Secure-Session-Registration value offering
// registration for the session, or "" when none is offered: DBSC is inactive,
// the token names no session, the store declines (the session is registered,
// ended, or was offered registration within dbscOfferInterval), or the store
// fails. A failure is logged as a warning and offers nothing, so the response
// carrying the offer does not fail because of DBSC.
func (srv *Server) offerDBSCRegistration(ctx context.Context, sessionID uuid.UUID) string {
	if !srv.dbscActive() || sessionID == uuid.Nil {
		return ""
	}
	challenge, err := newDBSCChallenge()
	if err != nil {
		slog.WarnContext(ctx, "me: offer dbsc registration", "error", err)
		return ""
	}
	offered, err := srv.store.OfferDBSCRegistration(ctx, sessionID, challenge, time.Now(),
		dbscRegistrationChallengeTTL, dbscOfferInterval, dbscRegistrationLapse)
	if err != nil {
		slog.WarnContext(ctx, "me: offer dbsc registration", "session_id", sessionID, "error", err)
		return ""
	}
	if !offered {
		return ""
	}
	return registrationHeader(challenge)
}

// dbscRegisterHandler handles POST /api/v1/auth/dbsc/register, the request
// Chrome sends after a registration offer, carrying a proof signed with the new
// key in Secure-Session-Response. It is a plain handler rather than a huma
// operation because Chrome acts on the status code: 400 ends the registration
// attempt, 429 and 503 are temporary.
//
// The session comes from the challenge the proof signs, never from the access
// cookie the request carries, which may be another session's (results Q9). On
// success it sets an access cookie with the bound lifetime and sends the first
// refresh challenge in advance; the refresh cookie stays, because the session
// keeps renewing through it until its first DBSC refresh confirms it.
//
// Nothing here logs the proof, a challenge or a cookie value.
func (srv *Server) dbscRegisterHandler(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Sec-Fetch-Site") != "same-origin" {
		writeProblem(w, http.StatusBadRequest, "DBSC requests must be same-origin")
		return
	}
	if !srv.rateLimiter.Allow(clientIP(r.Context())) {
		w.Header().Set("Retry-After", "60")
		writeProblem(w, http.StatusTooManyRequests, "rate limit exceeded; retry after 60 seconds")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), srv.dbscDeadline)
	defer cancel()

	proof, err := auth.VerifyDBSCRegistration(r.Header.Get("Secure-Session-Response"), srv.cfg.ExternalURL+dbscRegisterPath)
	if err != nil {
		slog.WarnContext(ctx, "dbsc register: proof refused", "error", err)
		writeProblem(w, http.StatusBadRequest, "invalid registration proof")
		return
	}
	next, err := newDBSCChallenge()
	if err != nil {
		slog.ErrorContext(ctx, "dbsc register: challenge", "error", err)
		writeProblem(w, http.StatusServiceUnavailable, "registration temporarily unavailable")
		return
	}
	res, err := srv.store.RegisterDBSCKey(ctx, store.RegisterDBSCKeyParams{
		Challenge:     proof.JTI,
		PublicKeyJWK:  proof.JWK,
		Alg:           proof.Alg,
		Now:           time.Now(),
		Lapse:         dbscRegistrationLapse,
		NextChallenge: next,
		NextTTL:       dbscRefreshChallengeTTL,
	})
	if err != nil {
		slog.ErrorContext(ctx, "dbsc register: store", "error", err)
		writeProblem(w, http.StatusServiceUnavailable, "registration temporarily unavailable")
		return
	}
	if res.Refused != store.DBSCAccepted {
		writeProblem(w, http.StatusBadRequest, "registration refused")
		return
	}
	ctx = logpkg.Enrich(ctx, "user_id", res.User.ID)

	token, err := auth.IssueAccessToken(srv.jwtSecret(), res.User.ID, int(res.User.TokenVersion), res.SessionID, boundAccessTokenTTL)
	if err != nil {
		slog.ErrorContext(ctx, "dbsc register: issue access token", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}
	w.Header().Add("Set-Cookie", accessCookie(token, boundAccessTokenTTL, srv.cfg.CookieSecure))
	w.Header().Set("Secure-Session-Challenge", challengeHeader(next, res.SessionID))
	w.Header().Set("Cache-Control", "no-store")
	writeEncoded(w, http.StatusOK, "application/json", sessionInstructions(res.SessionID, srv.cfg.CookieSecure))
}
