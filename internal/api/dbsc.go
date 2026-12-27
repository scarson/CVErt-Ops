// ABOUTME: DBSC (Device Bound Session Credentials) wire formats, the registration offer, the registration
// ABOUTME: endpoint that stores the browser's public key, and the refresh endpoint that renews bound sessions.
package api

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/google/uuid"
	"golang.org/x/time/rate"

	"github.com/scarson/cvert-ops/internal/auth"
	logpkg "github.com/scarson/cvert-ops/internal/log"
	"github.com/scarson/cvert-ops/internal/metrics"
	"github.com/scarson/cvert-ops/internal/secure"
	"github.com/scarson/cvert-ops/internal/store"
)

// The wire formats below follow what Chrome 158 accepted in the prototype
// (dev/plans/2026-12-13-dbsc-prototype-results.md, Q2).

const (
	dbscRegisterPath = "/api/v1/auth/dbsc/register"
	dbscRefreshPath  = "/api/v1/auth/dbsc/refresh"
)

// DBSC rate limits, separate from the sign-in limiter so that renewing bound
// sessions never spends an address's sign-in budget. The per-IP limit, shared by
// both endpoints, leaves room for many browsers behind one NAT address. The
// per-session limit on the refresh endpoint is above what Chrome sends (it signs
// at most 6 times per 9 minutes) and bounds load from one session identifier.
const (
	dbscIPRate              = rate.Limit(300.0 / 60) // 300 requests a minute
	dbscIPBurst             = 100
	dbscSessionInterval     = 10 * time.Second // one refresh request per interval
	dbscSessionBurst        = 10
	dbscRateLimitRetryAfter = "60"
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

// dbscActive reports whether the server offers DBSC registration: DBSC_ENABLED
// is on, and so is COOKIE_SECURE, because Chrome processes DBSC only over TLS
// and a deployment served over HTTPS sets COOKIE_SECURE. It gates offers only:
// the registration and refresh endpoints keep serving when it is false, so
// sessions already bound keep renewing.
func (srv *Server) dbscActive() bool {
	return srv.cfg.DBSCEnabled && srv.cfg.CookieSecure
}

// dbscAudience returns the absolute URL of the DBSC endpoint at path, the aud a
// browser signs: EXTERNAL_URL followed by path.
func (srv *Server) dbscAudience(path string) string {
	return srv.cfg.ExternalURL + path
}

// allowDBSCRequest applies the checks both DBSC endpoints run first. A request
// whose Sec-Fetch-Site is not same-origin answers 400; one over the per-IP DBSC
// limit answers 429, which Chrome treats as temporary. It reports whether the
// handler goes on.
func (srv *Server) allowDBSCRequest(w http.ResponseWriter, r *http.Request) bool {
	if r.Header.Get("Sec-Fetch-Site") != "same-origin" {
		writeProblem(w, http.StatusBadRequest, "DBSC requests must be same-origin")
		return false
	}
	if !srv.dbscIPLimiter.Allow(clientIP(r.Context())) {
		writeDBSCRateLimited(w)
		return false
	}
	return true
}

// dbscSessionLimitKey is the per-session limiter's key for a refresh of
// sessionID from client address ip. The address is part of the key so that a
// sender who knows a session identifier cannot spend the budget of the
// session's own browser from another address; the per-IP limiter bounds the
// total from each address.
func dbscSessionLimitKey(sessionID uuid.UUID, ip string) string {
	return sessionID.String() + " " + ip
}

// writeDBSCRateLimited answers 429 with Retry-After, which Chrome treats as a
// temporary failure (results Q8).
func writeDBSCRateLimited(w http.ResponseWriter) {
	w.Header().Set("Retry-After", dbscRateLimitRetryAfter)
	writeProblem(w, http.StatusTooManyRequests, "rate limit exceeded; retry after 60 seconds")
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
// A request whose Sec-Fetch-Mode is not no-cors answers 400. Page script can read
// the offered challenge from /auth/me and make a key of its own, one it can send
// to another machine, and its requests carry the session's cookies. But a POST that
// script makes with fetch or XMLHttpRequest carries Secure-Session-Response only in
// mode cors or same-origin: a no-cors request drops it, and script cannot set Sec-Fetch-Mode.
// Chrome's own request is always no-cors (results Q10). The refresh endpoint needs
// no such check, because script cannot send Sec-Secure-Session-Id.
//
// The session comes from the challenge the proof signs, never from the access
// cookie the request carries, which may be another session's (results Q9). The
// request must also present that session's refresh cookie (its path,
// /api/v1/auth, covers this endpoint, so Chrome sends it: results Q10): the
// access cookie alone reads the offered challenge from /auth/me, and must not be
// enough to bind the session to a key the caller holds. When the access cookie
// names another live session created after this one, a sign-in has replaced
// this session in the browser, and the registration is refused so that its
// response does not set this session's cookie over the newer one.
//
// On success it sets an access cookie with the bound lifetime and sends the
// first refresh challenge in advance; the refresh cookie stays, because the
// session keeps renewing through it until its first DBSC refresh confirms it.
// A proof whose aud is not EXTERNAL_URL's registration endpoint answers 503 and
// logs a warning: EXTERNAL_URL is misconfigured, but a registration proof is
// signed with a key of the sender's choosing, so the log must not be an ERROR
// that any account holder can raise.
//
// Nothing here logs the proof, a challenge or a cookie value.
func (srv *Server) dbscRegisterHandler(w http.ResponseWriter, r *http.Request) {
	if !srv.allowDBSCRequest(w, r) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), srv.dbscDeadline)
	defer cancel()

	refreshCookie, err := r.Cookie("refresh_token")
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "refresh token required")
		return
	}
	active, previous := srv.jwtVerifySecrets()
	refresh, err := auth.ParseRefreshToken(refreshCookie.Value, active, previous)
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "invalid or expired refresh token")
		return
	}
	if r.Header.Get("Sec-Fetch-Mode") != "no-cors" {
		slog.WarnContext(ctx, "dbsc register: Sec-Fetch-Mode is not no-cors")
		writeProblem(w, http.StatusBadRequest, "registration requests must come from the browser, not from page script")
		return
	}
	proof, err := auth.VerifyDBSCRegistration(r.Header.Get("Secure-Session-Response"), srv.dbscAudience(dbscRegisterPath))
	if errors.Is(err, auth.ErrDBSCAudience) {
		// WARN, not ERROR: a registration proof is signed with a key the sender
		// chose, so any account holder can send one with another aud.
		slog.WarnContext(ctx, "dbsc register: proof aud is not EXTERNAL_URL", "error", err)
		writeProblem(w, http.StatusServiceUnavailable, "registration temporarily unavailable")
		return
	}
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
		Challenge:       proof.JTI,
		RefreshJTI:      refresh.JTI,
		RefreshGrace:    gracePeriod,
		CookieSessionID: srv.sessionNamedByAccessCookie(r),
		PublicKeyJWK:    proof.JWK,
		Alg:             proof.Alg,
		Now:             time.Now(),
		Lapse:           dbscRegistrationLapse,
		NextChallenge:   next,
		NextTTL:         dbscRefreshChallengeTTL,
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
// refresh tokens, so every renewal also expires the refresh cookie: a browser
// that lost the confirming response, or stored a late /auth/refresh response,
// still holds a retired one.
//
// The newer-session rule (results Q9) is applied by RenewDBSCSession, under the
// session lock, only after a proof signed by the session's key consumed an unused
// challenge: when the request's unexpired access cookie names another live
// session created after this one, a sign-in replaced this session in the browser,
// so the store ends it (reason "sign_in") and the answer is termination, and a
// late answer cannot set this session's cookie over the newer one. A replayed
// proof for a used challenge gets a fresh challenge and ends nothing. A proof
// whose aud is not EXTERNAL_URL's refresh endpoint answers 503 and logs an
// error, ending nothing: the proof is the browser's own, and EXTERNAL_URL is
// misconfigured.
//
// It is a plain handler because Chrome acts on the status code (results Q7, Q8):
// 403 makes it sign the challenge it holds; 429 and 5xx are temporary, and the
// held request goes on without the cookie; other 4xx end the session. Chrome
// counts an empty 200 as a successful refresh even without a cookie, so every
// refusal that should end the browser's session answers termination
// instructions: 200 with the session identifier and "continue": false. Every
// store error, and the deadline, answers 503. Past the per-IP limit, and past
// the per-session limit checked once the session identifier parses, it answers
// 429 before any store read.
//
// Nothing here logs the proof, a challenge or a cookie value.
func (srv *Server) dbscRefreshHandler(w http.ResponseWriter, r *http.Request) {
	if !srv.allowDBSCRequest(w, r) {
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
	if !srv.dbscSessionLimiter.Allow(dbscSessionLimitKey(sessionID, clientIP(r.Context()))) {
		writeDBSCRateLimited(w)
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

	rawProof := r.Header.Get("Secure-Session-Response")
	if rawProof == "" {
		srv.answerDBSCChallenge(ctx, w, sessionID, sid)
		return
	}
	proof, err := auth.VerifyDBSCRefresh(rawProof, sess.PublicKeyJWK, sess.Alg, srv.dbscAudience(dbscRefreshPath))
	if errors.Is(err, auth.ErrDBSCAudience) {
		slog.ErrorContext(ctx, "dbsc refresh: proof aud is not EXTERNAL_URL", "session_id", sessionID, "error", err)
		writeDBSCUnavailable(w)
		return
	}
	if err != nil {
		srv.terminateForInvalidProof(ctx, w, sessionID, sid, err)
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
		CookieSessionID: srv.sessionNamedByAccessCookie(r),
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
	case store.DBSCSessionEnded, store.DBSCSessionNotRegistered, store.DBSCNewerSession:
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
		w.Header().Add("Set-Cookie", clearRefreshCookie(srv.cfg.CookieSecure))
		w.Header().Set("Secure-Session-Challenge", challengeHeader(next, sessionID))
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
	default:
		slog.ErrorContext(ctx, "dbsc refresh: unknown renewal result", "session_id", sessionID, "result", res.Refused.String())
		writeProblem(w, http.StatusInternalServerError, "internal error")
	}
}

// sessionNamedByAccessCookie returns the browser session the request's access
// cookie names, or uuid.Nil when it carries none, or one that is expired,
// unparseable or without sid. The DBSC endpoints pass it to the store for the
// newer-session rule.
func (srv *Server) sessionNamedByAccessCookie(r *http.Request) uuid.UUID {
	c, err := r.Cookie("access_token")
	if err != nil {
		return uuid.Nil
	}
	return srv.sessionNamedByAccessToken(c.Value)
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

// terminateForInvalidProof handles a proof that failed verification against the
// session's stored key, verifyErr. Such a proof can never become valid, and
// Chrome would otherwise retry up to its round-trip limit, so it records an
// auth.dbsc_proof_invalid event and answers termination instructions. It leaves
// the server session alone: anyone who knows the session identifier can send an
// invalid proof. A session whose browser holds no valid key cannot renew through
// DBSC, and once confirmed it has no refresh token either, so it idle-expires.
func (srv *Server) terminateForInvalidProof(ctx context.Context, w http.ResponseWriter, sessionID uuid.UUID, sid string, verifyErr error) {
	slog.WarnContext(ctx, "dbsc refresh: proof refused", "session_id", sessionID, "error", verifyErr)
	if srv.eventWriter != nil {
		srv.eventWriter.Write(ctx, secure.Event{
			Type:     secure.EventAuthDBSCProofInvalid,
			Severity: secure.SeverityWarning,
			ActorIP:  clientIP(ctx),
			Details:  map[string]any{"session_id": sessionID},
		})
	}
	writeDBSCTermination(w, sid)
}

// countDBSCRequests wraps the DBSC handler of endpoint ("register" or "refresh")
// so that each response it writes raises metrics.DBSCRequestsTotal once, under
// the outcome dbscOutcome gives it. A handler that panics writes no response of
// its own and is not counted; chi's Recoverer answers 500 for it.
func countDBSCRequests(endpoint string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sw := &statusWriter{ResponseWriter: w, code: http.StatusOK}
		next(sw, r)
		metrics.DBSCRequestsTotal.WithLabelValues(endpoint, dbscOutcome(sw.code, sw.Header())).Inc()
	}
}

// dbscOutcome classifies a DBSC response for metrics.DBSCRequestsTotal by what
// Chrome does with it (results Q7, Q8). The status decides first:
//   - accepted: 200 that sets a cookie. A registration, or a renewal of the
//     bound access cookie.
//   - terminated: 200 without a cookie. Termination instructions, after which
//     Chrome deletes its session: an unknown, ended, unregistered or replaced
//     session, an invalid refresh proof, or a user who may no longer sign in.
//   - challenge: 403. A fresh refresh challenge for Chrome to sign.
//   - temporary: 429 and every 5xx. A rate limit, a store error, the deadline
//     or a proof aud that is not EXTERNAL_URL (503), a token-signing or encoding
//     failure or an unknown store result (500). Chrome keeps the session and lets the held request go on
//     without the cookie.
//   - refused: every other status, which the handlers send only as 400. A
//     request that is not same-origin, a refresh without Sec-Secure-Session-Id,
//     or a registration without a usable refresh cookie, whose Sec-Fetch-Mode is
//     not no-cors, or whose proof or challenge is refused. Chrome ends the registration attempt or the session.
func dbscOutcome(status int, header http.Header) string {
	switch {
	case status == http.StatusOK && len(header.Values("Set-Cookie")) > 0:
		return "accepted"
	case status == http.StatusOK:
		return "terminated"
	case status == http.StatusForbidden:
		return "challenge"
	case status == http.StatusTooManyRequests || status >= http.StatusInternalServerError:
		return "temporary"
	default:
		return "refused"
	}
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
