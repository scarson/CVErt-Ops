// ABOUTME: DBSC (Device Bound Session Credentials) wire formats, the registration offer, the registration
// ABOUTME: endpoint that stores the browser's public key, and the refresh endpoint that renews bound sessions.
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
	"github.com/scarson/cvert-ops/internal/secure"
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

// dbscRefreshHandler handles POST /api/v1/auth/dbsc/refresh, the request Chrome
// sends to renew a bound session's access cookie, naming the session in
// Sec-Secure-Session-Id. Without a proof it answers 403 with a fresh challenge;
// with a proof signed by the session's key for an unused challenge it answers 200
// with an empty body, a new access cookie with the bound lifetime and the next
// challenge in advance. The first renewal confirms the session, which retires its
// refresh tokens, so the response also expires the refresh cookie.
//
// It is a plain handler because Chrome acts on the status code (results Q7, Q8):
// 403 makes it sign the challenge it holds; 429 and 5xx are temporary, and the
// held request goes on without the cookie; other 4xx end the session. Chrome
// counts an empty 200 as a successful refresh even without a cookie, so every
// refusal that should end the browser's session answers termination
// instructions: 200 with the session identifier and "continue": false. Every
// store error, and the deadline, answers 503.
//
// Nothing here logs the proof, a challenge or a cookie value.
func (srv *Server) dbscRefreshHandler(w http.ResponseWriter, r *http.Request) {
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

	sid := r.Header.Get("Sec-Secure-Session-Id")
	if sid == "" {
		writeProblem(w, http.StatusBadRequest, "Sec-Secure-Session-Id required")
		return
	}
	sessionID, err := uuid.Parse(sid)
	if err != nil {
		writeDBSCTermination(w, sid)
		return
	}
	now := time.Now()
	sess, err := srv.store.LoadDBSCKey(ctx, sessionID, now)
	if err != nil {
		slog.ErrorContext(ctx, "dbsc refresh: load key", "session_id", sessionID, "error", err)
		writeDBSCUnavailable(w)
		return
	}
	// A live session without a key keeps renewing through its refresh token: the
	// browser holds a DBSC session the server cannot verify, so only the browser's
	// session ends.
	if sess == nil || !sess.Live || !sess.Registered {
		writeDBSCTermination(w, sid)
		return
	}

	ended, err := srv.endSessionOlderThanAccessCookie(ctx, r, sess, now)
	if err != nil {
		slog.ErrorContext(ctx, "dbsc refresh: end older session", "session_id", sessionID, "error", err)
		writeDBSCUnavailable(w)
		return
	}
	if ended {
		writeDBSCTermination(w, sid)
		return
	}

	rawProof := r.Header.Get("Secure-Session-Response")
	if rawProof == "" {
		srv.answerDBSCChallenge(ctx, w, sessionID, sid)
		return
	}
	proof, err := auth.VerifyDBSCRefresh(rawProof, sess.PublicKeyJWK, sess.Alg, srv.cfg.ExternalURL+dbscRefreshPath)
	if err != nil {
		srv.endSessionForInvalidProof(ctx, w, sessionID, sid, err)
		return
	}

	next, err := newDBSCChallenge()
	if err != nil {
		slog.ErrorContext(ctx, "dbsc refresh: challenge", "session_id", sessionID, "error", err)
		writeDBSCUnavailable(w)
		return
	}
	res, err := srv.store.RenewDBSCSession(ctx, store.RenewDBSCParams{
		SessionID:       sessionID,
		Challenge:       proof.JTI,
		KeyRegisteredAt: sess.RegisteredAt,
		Now:             now,
		IdleTTL:         sessionIdleTTL,
		NextChallenge:   next,
		NextTTL:         dbscRefreshChallengeTTL,
	})
	if err != nil {
		slog.ErrorContext(ctx, "dbsc refresh: renew session", "session_id", sessionID, "error", err)
		writeDBSCUnavailable(w)
		return
	}
	switch res.Refused {
	case store.DBSCChallengeInvalid, store.DBSCKeyChanged:
		// A proof for a used or unknown challenge is Chrome resending its cached
		// proof (results Q5). A key replaced since LoadDBSCKey is refused at the
		// next proof. Neither ends the session: ask for a proof of a fresh challenge.
		srv.answerDBSCChallenge(ctx, w, sessionID, sid)
	case store.DBSCSessionEnded, store.DBSCSessionNotRegistered:
		writeDBSCTermination(w, sid)
	case store.DBSCAccepted:
		// The proof is accepted: later records of this request name its user.
		ctx = logpkg.Enrich(ctx, "user_id", res.User.ID)
		token, err := auth.IssueAccessToken(srv.jwtSecret(), res.User.ID, int(res.User.TokenVersion), sessionID, boundAccessTokenTTL)
		if err != nil {
			slog.ErrorContext(ctx, "dbsc refresh: issue access token", "error", err)
			writeProblem(w, http.StatusInternalServerError, "internal error")
			return
		}
		w.Header().Add("Set-Cookie", accessCookie(token, boundAccessTokenTTL, srv.cfg.CookieSecure))
		if res.ConfirmedNow {
			w.Header().Add("Set-Cookie", clearRefreshCookie(srv.cfg.CookieSecure))
		}
		w.Header().Set("Secure-Session-Challenge", challengeHeader(next, sessionID))
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
	default:
		slog.ErrorContext(ctx, "dbsc refresh: unknown renewal result", "session_id", sessionID, "result", res.Refused.String())
		writeProblem(w, http.StatusInternalServerError, "internal error")
	}
}

// endSessionOlderThanAccessCookie applies the newer-session rule (results Q9): when
// the request carries an unexpired access cookie of another session that is live
// and was created after the refreshing session sess, a sign-in has replaced sess
// in this browser while sess was refreshing. It ends sess (reason "sign_in") and
// returns true, so a late answer to this refresh cannot set sess's cookie over
// the newer sign-in's cookie.
func (srv *Server) endSessionOlderThanAccessCookie(ctx context.Context, r *http.Request, sess *store.DBSCSessionKey, now time.Time) (bool, error) {
	c, err := r.Cookie("access_token")
	if err != nil {
		return false, nil
	}
	other := srv.sessionNamedByAccessToken(c.Value)
	if other == uuid.Nil || other == sess.SessionID {
		return false, nil
	}
	newer, err := srv.store.LoadDBSCKey(ctx, other, now)
	if err != nil {
		return false, err
	}
	if newer == nil || !newer.Live || !newer.CreatedAt.After(sess.CreatedAt) {
		return false, nil
	}
	if err := srv.endBrowserSession(ctx, sess.SessionID, "sign_in"); err != nil {
		return false, err
	}
	return true, nil
}

// answerDBSCChallenge stores a fresh refresh challenge for the session and answers
// 403 with it in Secure-Session-Challenge and an empty body, which makes Chrome
// sign it. A session the store finds ended or without a key gets termination
// instructions instead.
func (srv *Server) answerDBSCChallenge(ctx context.Context, w http.ResponseWriter, sessionID uuid.UUID, sid string) {
	challenge, err := newDBSCChallenge()
	if err != nil {
		slog.ErrorContext(ctx, "dbsc refresh: challenge", "session_id", sessionID, "error", err)
		writeDBSCUnavailable(w)
		return
	}
	refused, err := srv.store.IssueDBSCRefreshChallenge(ctx, sessionID, challenge, time.Now(), dbscRefreshChallengeTTL)
	if err != nil {
		slog.ErrorContext(ctx, "dbsc refresh: issue challenge", "session_id", sessionID, "error", err)
		writeDBSCUnavailable(w)
		return
	}
	switch refused {
	case store.DBSCAccepted:
		w.Header().Set("Secure-Session-Challenge", challengeHeader(challenge, sessionID))
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusForbidden)
	case store.DBSCSessionEnded, store.DBSCSessionNotRegistered:
		writeDBSCTermination(w, sid)
	default:
		slog.ErrorContext(ctx, "dbsc refresh: unknown challenge result", "session_id", sessionID, "result", refused.String())
		writeProblem(w, http.StatusInternalServerError, "internal error")
	}
}

// endSessionForInvalidProof handles a proof that failed verification against the
// session's stored key, verifyErr. Such a proof can never become valid, and
// Chrome would otherwise retry up to its round-trip limit, so it records an
// auth.dbsc_proof_invalid event, ends the session (reason "invalid_proof") and
// answers termination instructions; a store error answers 503.
func (srv *Server) endSessionForInvalidProof(ctx context.Context, w http.ResponseWriter, sessionID uuid.UUID, sid string, verifyErr error) {
	slog.WarnContext(ctx, "dbsc refresh: proof refused", "session_id", sessionID, "error", verifyErr)
	if srv.eventWriter != nil {
		srv.eventWriter.Write(ctx, secure.Event{
			Type:     secure.EventAuthDBSCProofInvalid,
			Severity: secure.SeverityWarning,
			ActorIP:  clientIP(ctx),
			Details:  map[string]any{"session_id": sessionID},
		})
	}
	if err := srv.endBrowserSession(ctx, sessionID, "invalid_proof"); err != nil {
		slog.ErrorContext(ctx, "dbsc refresh: end session after invalid proof", "session_id", sessionID, "error", err)
		writeDBSCUnavailable(w)
		return
	}
	writeDBSCTermination(w, sid)
}

// writeDBSCTermination answers termination instructions for the browser's DBSC
// session sessionIdentifier, which Chrome deletes (results Q7).
func writeDBSCTermination(w http.ResponseWriter, sessionIdentifier string) {
	w.Header().Set("Cache-Control", "no-store")
	writeEncoded(w, http.StatusOK, "application/json", terminationInstructions(sessionIdentifier))
}

// writeDBSCUnavailable answers 503, which Chrome treats as a temporary failure: the
// held request goes on without the bound cookie and the session stays.
func writeDBSCUnavailable(w http.ResponseWriter) {
	writeProblem(w, http.StatusServiceUnavailable, "refresh temporarily unavailable")
}
