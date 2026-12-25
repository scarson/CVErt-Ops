// ABOUTME: HTTP handlers for MFA challenge, verify, enrollment, and management.
// ABOUTME: All MFA endpoints live at /api/v1/auth/mfa/... and consume pending token cookies.
package api

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net/http"
	"slices"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/google/uuid"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"

	"github.com/scarson/cvert-ops/internal/auth"
	"github.com/scarson/cvert-ops/internal/crypto"
	logpkg "github.com/scarson/cvert-ops/internal/log"
	"github.com/scarson/cvert-ops/internal/notify"
	"github.com/scarson/cvert-ops/internal/secure"
	"github.com/scarson/cvert-ops/internal/store"
	generated "github.com/scarson/cvert-ops/internal/store/generated"
)

// enrollmentTokenTTL is the duration a TOTP enrollment token is valid.
const enrollmentTokenTTL = 5 * time.Minute

// recentSignInWindow is how long after signing in an account without a password can start to
// add an MFA method or to link an SSO identity (reauthenticate).
const recentSignInWindow = 10 * time.Minute

// TOTP time step length and the number of steps accepted either side of the
// server's current step.
const (
	totpPeriodSeconds = 30
	totpSkewSteps     = 1
)

// totpValidateOpts are the TOTP validation parameters used for both
// login verification and enrollment confirmation.
var totpValidateOpts = totp.ValidateOpts{
	Period:    totpPeriodSeconds,
	Skew:      totpSkewSteps,
	Digits:    6,
	Algorithm: otp.AlgorithmSHA1,
}

// matchingTOTPStep returns the time step whose code equals the submitted code,
// searching every step totpValidateOpts accepts at now. When one code value
// occurs in several of those steps it returns the latest, so that recording the
// result also blocks the value at the earlier steps. A code of the wrong length
// is a mismatch: its length comes from the submitter, so callers must handle it
// as a wrong code and not as a server fault.
func matchingTOTPStep(code, secret string, now time.Time) (int64, bool, error) {
	singleStepOpts := totpValidateOpts
	singleStepOpts.Skew = 0

	currentStep := now.Unix() / totpPeriodSeconds
	for step := currentStep + totpSkewSteps; step >= currentStep-totpSkewSteps; step-- {
		matched, err := totp.ValidateCustom(code, secret, time.Unix(step*totpPeriodSeconds, 0), singleStepOpts)
		if errors.Is(err, otp.ErrValidateInputInvalidLength) {
			return 0, false, nil
		}
		if err != nil {
			return 0, false, err
		}
		if matched {
			return step, true, nil
		}
	}
	return 0, false, nil
}

// ── MFA Challenge ────────────────────────────────────────────────────────────

type mfaChallengeInput struct {
	MFAPendingToken string `cookie:"mfa_pending_token"`
	Body            struct {
		Method string `json:"method" enum:"totp,email_otp" doc:"MFA method to challenge"`
	}
}

type mfaChallengeOutput struct {
	SetCookie []string `header:"Set-Cookie"`
}

// mfaChallengeHandler handles POST /api/v1/auth/mfa/challenge.
// For email_otp: generates and sends a 6-digit code.
// For totp: acknowledges readiness (no server action needed).
func (srv *Server) mfaChallengeHandler(ctx context.Context, input *mfaChallengeInput) (*mfaChallengeOutput, error) {
	if err := srv.checkAuthRateLimit(ctx); err != nil {
		return nil, err
	}

	claims, err := srv.validatePendingToken(input.MFAPendingToken, "mfa_challenge")
	if err != nil {
		return nil, typedProblem(http.StatusUnauthorized, problemTypePendingSessionInvalid, "invalid or expired pending token")
	}

	// Refuse a stale pending token or a disabled account.
	ctx, user, err := srv.pendingSessionUser(ctx, claims)
	if err != nil {
		return nil, err
	}
	available, err := srv.mfaMethodAvailable(ctx, claims, input.Body.Method)
	if err != nil {
		slog.ErrorContext(ctx, "mfa-challenge: check method", "method", input.Body.Method, "error", err)
		return nil, huma.Error500InternalServerError("internal error")
	}
	if !available {
		return nil, errMFAMethodNotAvailable()
	}

	if input.Body.Method == "totp" {
		// TOTP is client-side — just reissue the pending token with fresh TTL.
		// Renewal needs no cap: mfaVerifyHandler counts each wrong code toward
		// the account lockout, which bounds guesses however long the token lives.
		cookies, reissueErr := srv.reissuePendingTokenCookies(claims)
		if reissueErr != nil {
			slog.ErrorContext(ctx, "mfa-challenge: reissue pending token", "error", reissueErr)
			return nil, huma.Error500InternalServerError("internal error")
		}
		out := &mfaChallengeOutput{}
		out.SetCookie = cookies
		return out, nil
	}

	// Email OTP: generate code, store hash, send email.
	// Rate-limit: max N codes per hour per user.
	since := time.Now().Add(-1 * time.Hour)
	count, countErr := srv.store.CountRecentEmailOTPChallenges(ctx, claims.UserID, since)
	if countErr != nil {
		slog.ErrorContext(ctx, "mfa-challenge: count recent OTPs", "error", countErr)
		return nil, huma.Error500InternalServerError("internal error")
	}
	if count >= int64(srv.cfg.MFAEmailOTPMaxPerHour) {
		if srv.eventWriter != nil {
			srv.eventWriter.Write(ctx, secure.Event{
				Type:     secure.EventMFAEmailOTPRateLimited,
				Severity: secure.SeverityWarning,
				ActorIP:  clientIP(ctx),
				UserID:   &claims.UserID,
			})
		}
		return nil, hourlyMailLimitError("too many email OTP requests — try again later")
	}

	code, err := generateEmailOTPCode()
	if err != nil {
		slog.ErrorContext(ctx, "mfa-challenge: generate code", "error", err)
		return nil, huma.Error500InternalServerError("internal error")
	}

	codeHash := sha256Hex(code)
	expiresAt := time.Now().Add(srv.cfg.MFAEmailOTPTTL)
	if err := srv.store.CreateEmailOTPChallenge(ctx, claims.UserID, codeHash, expiresAt); err != nil {
		slog.ErrorContext(ctx, "mfa-challenge: create challenge", "error", err)
		return nil, huma.Error500InternalServerError("internal error")
	}

	// Send email (non-blocking if SMTP not configured — code is still in DB for testing).
	if err := srv.sendMFAOTPEmail(ctx, user.Email, code); err != nil {
		slog.WarnContext(ctx, "mfa-challenge: send email", "error", err)
		// Don't fail the request — the code is in the DB.
	}

	if srv.eventWriter != nil {
		srv.eventWriter.Write(ctx, secure.Event{
			Type:     secure.EventMFAChallengeRequested,
			Severity: secure.SeverityInfo,
			ActorIP:  clientIP(ctx),
			UserID:   &claims.UserID,
			Details:  map[string]any{"method": "email_otp"},
		})
	}

	cookies, reissueErr := srv.reissuePendingTokenCookies(claims)
	if reissueErr != nil {
		slog.ErrorContext(ctx, "mfa-challenge: reissue pending token", "error", reissueErr)
		return nil, huma.Error500InternalServerError("internal error")
	}
	out := &mfaChallengeOutput{}
	out.SetCookie = cookies
	return out, nil
}

// ── MFA Verify ───────────────────────────────────────────────────────────────

type mfaVerifyInput struct {
	MFAPendingToken string `cookie:"mfa_pending_token"`
	AccessToken     string `cookie:"access_token" doc:"Access token cookie of an earlier session, which completing the sign-in ends (optional)"`
	Body            struct {
		Method         string `json:"method"          enum:"totp,email_otp,recovery" doc:"MFA method"`
		Code           string `json:"code"            minLength:"1" maxLength:"20"    doc:"Verification code"`
		RememberDevice *bool  `json:"remember_device,omitempty" doc:"Issue remember-device token"`
	}
}

type mfaVerifyOutput struct {
	SetCookie []string `header:"Set-Cookie"`
	Body      struct {
		UserID  uuid.UUID `json:"user_id"`
		Pending []string  `json:"pending"`
		Methods []string  `json:"methods,omitempty"`
	}
}

// mfaVerifyHandler handles POST /api/v1/auth/mfa/verify.
// Validates the submitted code against the enrolled MFA method, then either
// progresses the pending token or issues full auth tokens.
func (srv *Server) mfaVerifyHandler(ctx context.Context, input *mfaVerifyInput) (*mfaVerifyOutput, error) {
	if err := srv.checkAuthRateLimit(ctx); err != nil {
		return nil, err
	}

	claims, err := srv.validatePendingToken(input.MFAPendingToken, "mfa_challenge")
	if err != nil {
		return nil, typedProblem(http.StatusUnauthorized, problemTypePendingSessionInvalid, "invalid or expired pending token")
	}

	// Refuse a stale pending token or a disabled account.
	ctx, user, err := srv.pendingSessionUser(ctx, claims)
	if err != nil {
		return nil, err
	}
	// A recovery code is accepted for any pending MFA challenge: it is checked
	// against the user's own unused recovery codes.
	if input.Body.Method != "recovery" {
		available, err := srv.mfaMethodAvailable(ctx, claims, input.Body.Method)
		if err != nil {
			slog.ErrorContext(ctx, "mfa-verify: check method", "method", input.Body.Method, "error", err)
			return nil, huma.Error500InternalServerError("internal error")
		}
		if !available {
			if srv.eventWriter != nil {
				srv.eventWriter.Write(ctx, secure.Event{
					Type:     secure.EventMFAVerifyFailed,
					Severity: secure.SeverityWarning,
					ActorIP:  clientIP(ctx),
					UserID:   &claims.UserID,
					Details:  map[string]any{"method": input.Body.Method, "reason": "method not available"},
				})
			}
			return nil, errMFAMethodNotAvailable()
		}
	}

	// Account lockout check — failed codes count toward the same lockout as
	// failed passwords, so a locked account gets no further guesses here.
	if allowed, retryAfter := srv.lockout.Check(ctx, user.Email); !allowed {
		if srv.eventWriter != nil {
			srv.eventWriter.Write(ctx, secure.Event{
				Type:     secure.EventMFAVerifyFailed,
				Severity: secure.SeverityWarning,
				ActorIP:  clientIP(ctx),
				UserID:   &claims.UserID,
				Details:  map[string]any{"method": input.Body.Method, "reason": "account locked"},
			})
		}
		return nil, accountLockedError(retryAfter)
	}

	var code store.MFACode
	switch input.Body.Method {
	case "totp":
		code, err = srv.matchTOTP(ctx, claims.UserID, input.Body.Code, time.Now())
	case "email_otp":
		code = store.EmailCode{
			Hash:        sha256Hex(input.Body.Code),
			MaxAttempts: int32(srv.cfg.MFAChallengeMaxAttempts), //nolint:gosec // G115: config value, bounded by env default (3)
		}
	case "recovery":
		code = store.RecoveryCode(input.Body.Code)
	default:
		return nil, huma.Error400BadRequest("unsupported MFA method")
	}
	if err != nil {
		slog.ErrorContext(ctx, "mfa-verify: check code", "method", input.Body.Method, "error", err)
		return nil, huma.Error500InternalServerError("internal error")
	}

	// What the sign-in gets for a good code is signed first, so that nothing after the
	// code is consumed can fail and lose it.
	var (
		cookies []string
		session *store.SignInSession
	)
	remaining := removePendingItem(claims.Pending, "mfa_challenge")
	if len(remaining) > 0 {
		// More steps needed: a pending token with the remaining ones. Its methods are
		// no longer relevant once the MFA challenge is done.
		next := *claims
		next.Pending, next.Methods = remaining, nil
		cookies, err = srv.reissuePendingTokenCookies(&next)
	} else {
		session, cookies, err = srv.signSession(user)
	}
	if err != nil {
		slog.ErrorContext(ctx, "mfa-verify: sign tokens", "error", err)
		return nil, huma.Error500InternalServerError("internal error")
	}
	if session != nil {
		session.PriorSessionID = srv.sessionNamedByAccessToken(input.AccessToken)
	}

	var result store.MFACodeResult
	if code != nil {
		result, err = srv.store.AcceptMFACode(ctx, claims.UserID, code, session)
		if err != nil {
			slog.ErrorContext(ctx, "mfa-verify: accept code", "method", input.Body.Method, "error", err)
			return nil, huma.Error500InternalServerError("internal error")
		}
	}
	if input.Body.Method == "recovery" {
		srv.reportRecoveryCodeUse(ctx, claims.UserID, result)
	}
	if result.EmailCodeExhausted {
		srv.reportEmailCodeExhausted(ctx, claims.UserID)
	}
	if !result.Accepted {
		srv.lockout.RecordFailure(ctx, user.Email)
		if srv.eventWriter != nil {
			srv.eventWriter.Write(ctx, secure.Event{
				Type:     secure.EventMFAVerifyFailed,
				Severity: secure.SeverityWarning,
				ActorIP:  clientIP(ctx),
				UserID:   &claims.UserID,
				Details:  map[string]any{"method": input.Body.Method},
			})
		}
		srv.reportAccountLocked(ctx, user)
		return nil, typedProblem(http.StatusUnauthorized, problemTypeInvalidCode, "invalid verification code")
	}

	// MFA verified — clear lockout counter.
	srv.lockout.RecordSuccess(ctx, user.Email)

	// Emit success event.
	if srv.eventWriter != nil {
		srv.eventWriter.Write(ctx, secure.Event{
			Type:     secure.EventMFAVerifySuccess,
			Severity: secure.SeverityInfo,
			ActorIP:  clientIP(ctx),
			UserID:   &claims.UserID,
			Details:  map[string]any{"method": input.Body.Method},
		})
	}

	out := &mfaVerifyOutput{SetCookie: cookies}
	out.Body.UserID = claims.UserID
	out.Body.Pending = remaining
	if len(remaining) > 0 {
		return out, nil
	}
	out.Body.Pending = []string{}

	// Handle remember-device if requested.
	if input.Body.RememberDevice != nil && *input.Body.RememberDevice {
		deviceCookie, rdErr := srv.issueRememberDeviceToken(ctx, user)
		if rdErr != nil {
			slog.WarnContext(ctx, "mfa-verify: issue device token", "error", rdErr)
		} else if deviceCookie != "" {
			out.SetCookie = append(out.SetCookie, deviceCookie)
			if srv.eventWriter != nil {
				srv.eventWriter.Write(ctx, secure.Event{
					Type:     secure.EventMFARememberDeviceIssued,
					Severity: secure.SeverityInfo,
					ActorIP:  clientIP(ctx),
					UserID:   &claims.UserID,
				})
			}
		}
	}

	return out, nil
}

// ── Helpers ──────────────────────────────────────────────────────────────────

// parsePendingToken parses the pending token, checking its signature against the
// current and previous JWT secrets and its expiry, and requires at least one
// pending step.
func (srv *Server) parsePendingToken(tokenStr string) (*auth.PendingClaims, error) {
	if tokenStr == "" {
		return nil, fmt.Errorf("missing pending token")
	}
	active, previous := srv.jwtVerifySecrets()
	claims, err := auth.ParsePendingToken(tokenStr, active, previous)
	if err != nil {
		return nil, err
	}
	if len(claims.Pending) == 0 {
		return nil, fmt.Errorf("pending token has no pending steps")
	}
	return claims, nil
}

// validatePendingToken parses the pending token and checks that the expected
// step is the first item in the pending array.
func (srv *Server) validatePendingToken(tokenStr string, expectedStep string) (*auth.PendingClaims, error) {
	claims, err := srv.parsePendingToken(tokenStr)
	if err != nil {
		return nil, err
	}
	if claims.Pending[0] != expectedStep {
		return nil, fmt.Errorf("unexpected pending step: want %s, got %v", expectedStep, claims.Pending)
	}
	return claims, nil
}

// sessionInvalidatedDetail tells the user that the session or the sign-in in
// progress has ended because the account's credentials or status changed.
const sessionInvalidatedDetail = "session invalidated — please log in again"

// errPendingSessionInvalidated is the refusal of a pending sign-in whose user has
// changed since it began. Its type tells a client in the middle of sign-in to start over.
func errPendingSessionInvalidated() error {
	return typedProblem(http.StatusUnauthorized, problemTypePendingSessionInvalid, sessionInvalidatedDetail)
}

// pendingSessionUser loads the user a pending token was issued to and checks
// that the token's token_version matches the user row, so a pending token
// issued before an admin action (forced reset, MFA reset, disable) stops
// working. It also refuses a disabled user explicitly, so a disabled
// account's pending token is refused whatever its token_version, rather than
// only because disabling incremented the version. Every refusal (unknown
// user, store error, version mismatch, disabled account) is the same typed
// 401 with the same detail, which tells a client in the middle of sign-in to
// start over and does not say which check failed.
//
// On success it also returns ctx with the user as the log user_id, so the
// handler's later records name the caller. Otherwise it returns ctx unchanged.
func (srv *Server) pendingSessionUser(ctx context.Context, claims *auth.PendingClaims) (context.Context, *generated.User, error) {
	refused := errPendingSessionInvalidated()
	user, err := srv.store.GetUserByID(ctx, claims.UserID)
	if err != nil {
		slog.ErrorContext(ctx, "pending session: get user", "user_id", claims.UserID, "error", err)
		return ctx, nil, refused
	}
	if user == nil {
		return ctx, nil, refused
	}
	if int(user.TokenVersion) != claims.TokenVersion || user.DisabledAt.Valid {
		return ctx, nil, refused
	}
	return logpkg.Enrich(ctx, "user_id", user.ID), user, nil
}

// mfaMethodAvailable reports whether method ("totp" or "email_otp") can
// answer this pending MFA challenge: the pending token must offer it, and the
// user must still have it enrolled. Without this check an email code could
// stand in for the TOTP factor of an account that never enrolled email codes.
func (srv *Server) mfaMethodAvailable(ctx context.Context, claims *auth.PendingClaims, method string) (bool, error) {
	if !slices.Contains(claims.Methods, method) {
		return false, nil
	}
	cred, err := srv.store.GetMFACredentialByUserAndMethod(ctx, claims.UserID, method)
	if err != nil {
		return false, err
	}
	return cred != nil, nil
}

// errMFAMethodNotAvailable is the refusal of an MFA method that the pending
// sign-in does not offer. The sign-in response already lists the offered
// methods, so naming the refusal reveals nothing more.
func errMFAMethodNotAvailable() error {
	return huma.Error400BadRequest("MFA method not available for this sign-in")
}

// reissuePendingTokenCookies reissues the pending token with a fresh TTL.
func (srv *Server) reissuePendingTokenCookies(claims *auth.PendingClaims) ([]string, error) {
	secret := srv.jwtSecret()
	token, err := auth.IssuePendingToken(
		secret, claims.UserID, claims.TokenVersion,
		claims.Pending, claims.Methods, claims.Reasons, srv.cfg.MFAPendingTokenTTL,
	)
	if err != nil {
		return nil, fmt.Errorf("reissue pending token: %w", err)
	}
	return pendingTokenCookies(token, srv.cfg.CookieSecure, srv.cfg.MFAPendingTokenTTL), nil
}

// issueFullAuthTokens starts a browser session for user and returns its access +
// refresh token cookies, plus expirations for the sign-in cookies the completed
// sign-in no longer needs. It first ends the browser session priorAccessToken
// (the request's access cookie, "" when absent) names: a sign-in that cannot end
// it answers 500, because that session could renew and overwrite the new cookies.
func (srv *Server) issueFullAuthTokens(ctx context.Context, user *generated.User, priorAccessToken string) ([]string, error) {
	if err := srv.endSessionNamedByAccessCookie(ctx, priorAccessToken, "sign_in"); err != nil {
		slog.ErrorContext(ctx, "sign-in: end earlier session", "error", err)
		return nil, huma.Error500InternalServerError("internal error")
	}
	session, cookies, err := srv.signSession(user)
	if err != nil {
		slog.ErrorContext(ctx, "sign-in: sign session tokens", "error", err)
		return nil, huma.Error500InternalServerError("internal error")
	}
	if err := srv.store.CreateBrowserSession(ctx, session.NewBrowserSession); err != nil {
		slog.ErrorContext(ctx, "sign-in: create browser session", "error", err)
		return nil, huma.Error500InternalServerError("internal error")
	}
	return cookies, nil
}

// signSession signs the access and refresh tokens of a session for user that is not stored
// yet. It returns the session to store and the cookies of a sign-in that starts it: both
// tokens, and expirations for the sign-in cookies a completed sign-in no longer needs.
func (srv *Server) signSession(user *generated.User) (*store.SignInSession, []string, error) {
	secret := srv.jwtSecret()
	sessionID := uuid.New()
	jti := uuid.New()
	accessToken, err := auth.IssueAccessToken(secret, user.ID, int(user.TokenVersion), sessionID, accessTokenTTL)
	if err != nil {
		return nil, nil, fmt.Errorf("issue access token: %w", err)
	}
	// One clock reading for the refresh JWT and its row, so both expire together.
	now := time.Now()
	refreshToken, err := auth.IssueRefreshTokenUntil(secret, user.ID, int(user.TokenVersion), jti, now.Add(refreshTokenTTL))
	if err != nil {
		return nil, nil, fmt.Errorf("issue refresh token: %w", err)
	}
	session := &store.SignInSession{NewBrowserSession: store.NewBrowserSession{
		SessionID:        sessionID,
		UserID:           user.ID,
		TokenVersion:     int(user.TokenVersion),
		Now:              now,
		IdleTTL:          sessionIdleTTL,
		RefreshJTI:       jti,
		RefreshExpiresAt: now.Add(refreshTokenTTL),
	}}
	return session, append(
		authCookies(accessToken, refreshToken, srv.cfg.CookieSecure),
		clearSignInCookies(srv.cfg.CookieSecure)...,
	), nil
}

// matchTOTP returns the time step of the user's enrolled TOTP credential that code belongs
// to at now, for AcceptMFACode, or nil when the code matches none or the user has no
// credential. AcceptMFACode refuses a step already used. It compares the code's own step
// because that stays fixed for as long as the code is valid, while a step derived from
// the clock advances past the value recorded earlier.
func (srv *Server) matchTOTP(ctx context.Context, userID uuid.UUID, code string, now time.Time) (store.MFACode, error) {
	cred, err := srv.store.GetMFACredentialByUserAndMethod(ctx, userID, "totp")
	if err != nil {
		return nil, fmt.Errorf("get TOTP credential: %w", err)
	}
	if cred == nil {
		return nil, nil
	}

	// Decrypt the TOTP secret.
	encKey, err := srv.ssoEncryptionKey()
	if err != nil {
		return nil, fmt.Errorf("encryption key: %w", err)
	}
	prevKey := srv.ssoEncryptionKeyPrevious()
	secretBytes, err := crypto.DecryptWithFallback(encKey, prevKey, cred.SecretEnc, userID[:])
	if err != nil {
		return nil, fmt.Errorf("decrypt TOTP secret: %w", err)
	}

	// Validate the TOTP code and identify the step it belongs to.
	step, valid, err := matchingTOTPStep(code, string(secretBytes), now)
	if err != nil {
		return nil, fmt.Errorf("validate TOTP: %w", err)
	}
	if !valid {
		return nil, nil
	}
	return store.TOTPStep(step), nil
}

// reportRecoveryCodeUse records the event of a recovery code accepted or refused at sign-in.
func (srv *Server) reportRecoveryCodeUse(ctx context.Context, userID uuid.UUID, result store.MFACodeResult) {
	event := secure.Event{
		Type:     secure.EventMFARecoveryCodeFailed,
		Severity: secure.SeverityWarning,
		ActorIP:  clientIP(ctx),
		UserID:   &userID,
	}
	if result.Accepted {
		event.Type = secure.EventMFARecoveryCodeUsed
		event.Details = map[string]any{"codes_remaining": result.RecoveryCodesLeft}
		slog.InfoContext(ctx, "mfa-verify: recovery code used", "user_id", userID, "remaining", result.RecoveryCodesLeft)
		if result.RecoveryCodesLeft <= 2 {
			slog.WarnContext(ctx, "mfa-verify: recovery codes running low", "user_id", userID, "remaining", result.RecoveryCodesLeft)
		}
	}
	if srv.eventWriter != nil {
		srv.eventWriter.Write(ctx, event)
	}
}

// reportEmailCodeExhausted records the event of an emailed code deleted after too many
// wrong guesses.
func (srv *Server) reportEmailCodeExhausted(ctx context.Context, userID uuid.UUID) {
	if srv.eventWriter == nil {
		return
	}
	srv.eventWriter.Write(ctx, secure.Event{
		Type:     secure.EventMFAChallengeExhausted,
		Severity: secure.SeverityWarning,
		ActorIP:  clientIP(ctx),
		UserID:   &userID,
	})
}

// generateEmailOTPCode generates a cryptographically random 6-digit code.
func generateEmailOTPCode() (string, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(1000000))
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%06d", n.Int64()), nil
}

// generateSecureToken returns n random bytes as a hex string.
func generateSecureToken(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// sendMFAOTPEmail sends a verification code email to the user.
func (srv *Server) sendMFAOTPEmail(ctx context.Context, email, code string) error {
	smtpCfg := srv.smtpConfig()
	if smtpCfg.Host == "" {
		slog.WarnContext(ctx, "mfa-otp: SMTP not configured, skipping email", "email", email)
		return nil
	}

	subject, htmlBody, textBody, err := notify.RenderMFAOTP(notify.MFAOTPData{
		Code:      code,
		ExpiresIn: formatTTL(srv.cfg.MFAEmailOTPTTL),
	})
	if err != nil {
		return fmt.Errorf("render MFA OTP email: %w", err)
	}

	return notify.EmailSend(ctx, smtpCfg, []string{email}, subject, htmlBody, textBody)
}

// removePendingItem returns a new slice without the specified item.
func removePendingItem(pending []string, item string) []string {
	result := make([]string, 0, len(pending))
	for _, p := range pending {
		if p != item {
			result = append(result, p)
		}
	}
	return result
}

// issueRememberDeviceToken creates a device token if the user's orgs allow it. user
// is the row the sign-in was accepted with: a password change or MFA reset since then
// makes it an error. Returns the Set-Cookie value, or "" if not allowed.
func (srv *Server) issueRememberDeviceToken(ctx context.Context, user *generated.User) (string, error) {
	allowed, err := srv.store.AllUserOrgsAllowRememberDevice(ctx, user.ID)
	if err != nil {
		return "", fmt.Errorf("check remember-device: %w", err)
	}
	if !allowed {
		return "", nil
	}

	days, err := srv.store.MinRememberDeviceDays(ctx, user.ID)
	if err != nil {
		return "", fmt.Errorf("get remember-device days: %w", err)
	}

	token, err := generateSecureToken(32)
	if err != nil {
		return "", fmt.Errorf("generate device token: %w", err)
	}
	tokenHash := sha256Hex(token)
	expiresAt := time.Now().AddDate(0, 0, int(days))
	if err := srv.store.CreateRememberDeviceToken(ctx, user.ID, user.TokenVersion, tokenHash, expiresAt); err != nil {
		return "", fmt.Errorf("store device token: %w", err)
	}

	// The path covers every sign-in route: password sign-in and the GitHub,
	// Google and OIDC callbacks are all under /api/v1/auth.
	cookie := &http.Cookie{ //nolint:gosec // G124: HttpOnly and SameSite=Lax are set; Secure follows COOKIE_SECURE, which validateConfig requires for HTTPS deployments
		Name:     "mfa_device_token",
		Value:    token,
		Path:     "/api/v1/auth",
		HttpOnly: true,
		Secure:   srv.cfg.CookieSecure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(days) * 86400,
	}
	return cookie.String(), nil
}

// ── TOTP Enrollment ──────────────────────────────────────────────────────────

// mfaSetupBody is the body of the requests that start enrolling an MFA method. It is
// optional because an enrollment that a sign-in requires sends none.
type mfaSetupBody struct {
	CurrentPassword *string `json:"current_password,omitempty" minLength:"1" maxLength:"1024" doc:"Current password. Required for an account that has one, except to enroll as a step of signing in"`
}

// reauthenticateToAddMethod asks a signed-in user for the current password before an MFA
// method is added, as removing one does: otherwise whoever holds a stolen session could
// add a factor of their own. A user without a password must have signed in within
// recentSignInWindow, in the browser session that accessToken names. An enrollment that a
// sign-in requires (pending is its pending token) needs neither, because the user has just
// signed in.
//
// The setup handlers call it and the confirm handlers do not: a confirmation needs what only
// a setup hands out, the enrollment token or the emailed code, and both expire within minutes.
// So a setup begun in time can be finished.
func (srv *Server) reauthenticateToAddMethod(ctx context.Context, userID uuid.UUID, pending *auth.PendingClaims, accessToken string, body *mfaSetupBody) error {
	if pending != nil {
		return nil
	}
	var password *string
	if body != nil {
		password = body.CurrentPassword
	}
	return srv.reauthenticate(ctx, userID, srv.sessionNamedByAccessToken(accessToken), password, "mfa-add", "add the method")
}

// reauthenticate asks a signed-in user to show again that they are the account's user before
// an action that gives another way to sign in: with the current password, or, for a user
// without one, by having signed in within recentSignInWindow in the browser session
// sessionID. logPrefix names the caller in log records; action completes the refusal "sign out
// and sign in again, then ... within 10 minutes".
func (srv *Server) reauthenticate(ctx context.Context, userID, sessionID uuid.UUID, password *string, logPrefix, action string) error {
	state, err := srv.store.GetSignInState(ctx, userID, sessionID, recentSignInWindow)
	if err != nil {
		slog.ErrorContext(ctx, logPrefix+": get sign-in state", "error", err)
		return huma.Error500InternalServerError("internal error")
	}
	if !state.HasPassword {
		if !state.SignedInRecently {
			return typedProblem(http.StatusForbidden, problemTypeRecentSignInRequired, "sign out and sign in again, then "+action+" within 10 minutes")
		}
		return nil
	}
	if password == nil {
		return huma.Error422UnprocessableEntity("current_password is required")
	}
	_, err = srv.reauthenticatePassword(ctx, userID, *password, logPrefix)
	return err
}

// mfaSetupDescription says what the operations that start enrolling a method ask of the caller.
const mfaSetupDescription = "Starts adding an MFA method. A signed-in user whose account has a password sends current_password. " +
	"One whose account has none must have signed in at most 10 minutes ago; otherwise the answer is 403 with problem type " +
	problemTypeRecentSignInRequired + ": sign out, sign in again and repeat the request. " +
	"A renewed session is as old as its sign-in. A setup begun in time can be confirmed later. " +
	"An enrollment that a sign-in requires needs neither."

type mfaTOTPSetupInput struct {
	AccessToken     string `cookie:"access_token"`
	MFAPendingToken string `cookie:"mfa_pending_token"`
	Body            *mfaSetupBody
}

type mfaTOTPSetupOutput struct {
	SetCookie []string `header:"Set-Cookie"`
	Body      struct {
		QRCodeURI string `json:"qr_code_uri" doc:"otpauth:// URI for QR code"`
		Secret    string `json:"secret"      doc:"Base32-encoded TOTP secret (manual entry)"`
	}
}

// mfaTOTPSetupHandler handles POST /auth/mfa/totp/setup.
// Generates a TOTP secret/QR URI and stores the encrypted secret in a
// short-lived enrollment cookie. The secret is NOT persisted to the DB
// until the user confirms with a valid code.
func (srv *Server) mfaTOTPSetupHandler(ctx context.Context, input *mfaTOTPSetupInput) (*mfaTOTPSetupOutput, error) {
	ctx, userID, pending, err := srv.resolveEnrollmentUserID(ctx, input.AccessToken, input.MFAPendingToken)
	if err != nil {
		return nil, err
	}

	if err := srv.reauthenticateToAddMethod(ctx, userID, pending, input.AccessToken, input.Body); err != nil {
		return nil, err
	}

	// Check not already enrolled.
	if err := srv.checkNotAlreadyEnrolled(ctx, userID, "totp", "totp-setup"); err != nil {
		return nil, err
	}

	// Look up user email for the TOTP account name.
	user, err := srv.store.GetUserByID(ctx, userID)
	if err != nil || user == nil {
		slog.ErrorContext(ctx, "totp-setup: get user", "error", err)
		return nil, huma.Error500InternalServerError("internal error")
	}

	// Generate TOTP key.
	key, err := totp.Generate(totp.GenerateOpts{
		Issuer:      "CVErt Ops",
		AccountName: user.Email,
		Period:      30,
		SecretSize:  20,
		Digits:      otp.DigitsSix,
		Algorithm:   otp.AlgorithmSHA1,
	})
	if err != nil {
		slog.ErrorContext(ctx, "totp-setup: generate key", "error", err)
		return nil, huma.Error500InternalServerError("internal error")
	}

	// Validate URI round-trip (design doc requirement).
	parsed, err := otp.NewKeyFromURL(key.URL())
	if err != nil || parsed.Secret() != key.Secret() {
		slog.ErrorContext(ctx, "totp-setup: URI round-trip failed")
		return nil, huma.Error500InternalServerError("internal error")
	}

	// Encrypt secret for enrollment cookie.
	encKey, err := srv.ssoEncryptionKey()
	if err != nil {
		slog.ErrorContext(ctx, "totp-setup: encryption key", "error", err)
		return nil, huma.Error500InternalServerError("encryption key not configured")
	}
	secretEnc, err := crypto.Encrypt(encKey, []byte(key.Secret()), userID[:])
	if err != nil {
		slog.ErrorContext(ctx, "totp-setup: encrypt secret", "error", err)
		return nil, huma.Error500InternalServerError("internal error")
	}

	// Issue enrollment token (short-lived JWT containing encrypted secret).
	jwtSecret := srv.jwtSecret()
	enrollToken, err := auth.IssueEnrollmentToken(jwtSecret, userID, secretEnc, enrollmentTokenTTL)
	if err != nil {
		slog.ErrorContext(ctx, "totp-setup: issue enrollment token", "error", err)
		return nil, huma.Error500InternalServerError("internal error")
	}

	out := &mfaTOTPSetupOutput{}
	out.Body.QRCodeURI = key.URL()
	out.Body.Secret = key.Secret()
	out.SetCookie = enrollmentTokenCookies(enrollToken, srv.cfg.CookieSecure)

	// Reissue the pending token with a fresh TTL so scanning the QR code does not
	// run the restricted session out before confirm.
	if pending != nil {
		cookies, reissueErr := srv.reissuePendingTokenCookies(pending)
		if reissueErr != nil {
			slog.ErrorContext(ctx, "totp-setup: reissue pending token", "error", reissueErr)
		} else {
			out.SetCookie = append(out.SetCookie, cookies...)
		}
	}
	return out, nil
}

type mfaTOTPConfirmInput struct {
	AccessToken     string `cookie:"access_token"`
	MFAPendingToken string `cookie:"mfa_pending_token"`
	MFAEnrollToken  string `cookie:"mfa_enroll_token"`
	Body            struct {
		Code string `json:"code" minLength:"6" maxLength:"6" doc:"6-digit TOTP code from authenticator app"`
	}
}

type mfaTOTPConfirmOutput struct {
	SetCookie []string `header:"Set-Cookie"`
	Body      struct {
		RecoveryCodes []string `json:"recovery_codes,omitempty" doc:"One-time recovery codes (only on first MFA enrollment)"`
	}
}

// mfaTOTPConfirmHandler handles POST /auth/mfa/totp/confirm.
// Validates the TOTP code against the provisional secret from the enrollment
// cookie, then persists the credential and generates recovery codes.
func (srv *Server) mfaTOTPConfirmHandler(ctx context.Context, input *mfaTOTPConfirmInput) (*mfaTOTPConfirmOutput, error) {
	ctx, userID, pending, err := srv.resolveEnrollmentUserID(ctx, input.AccessToken, input.MFAPendingToken)
	if err != nil {
		return nil, err
	}

	// Parse enrollment token.
	if input.MFAEnrollToken == "" {
		return nil, typedProblem(http.StatusUnauthorized, problemTypeEnrollmentExpired, "enrollment token required — call setup first")
	}
	active, previous := srv.jwtVerifySecrets()
	enrollClaims, err := auth.ParseEnrollmentToken(input.MFAEnrollToken, active, previous)
	if err != nil {
		return nil, typedProblem(http.StatusUnauthorized, problemTypeEnrollmentExpired, "invalid or expired enrollment token")
	}
	if enrollClaims.UserID != userID {
		return nil, typedProblem(http.StatusUnauthorized, problemTypeEnrollmentExpired, "enrollment token user mismatch")
	}

	// Decrypt the provisional secret.
	encKey, err := srv.ssoEncryptionKey()
	if err != nil {
		slog.ErrorContext(ctx, "totp-confirm: encryption key", "error", err)
		return nil, huma.Error500InternalServerError("internal error")
	}
	prevKey := srv.ssoEncryptionKeyPrevious()
	secretBytes, err := crypto.DecryptWithFallback(encKey, prevKey, enrollClaims.SecretEnc, userID[:])
	if err != nil {
		slog.ErrorContext(ctx, "totp-confirm: decrypt secret", "error", err)
		return nil, huma.Error500InternalServerError("internal error")
	}

	// Validate the TOTP code against the provisional secret.
	confirmedStep, valid, err := matchingTOTPStep(input.Body.Code, string(secretBytes), time.Now())
	if err != nil {
		slog.ErrorContext(ctx, "totp-confirm: validate code", "error", err)
		return nil, huma.Error500InternalServerError("internal error")
	}
	if !valid {
		if srv.eventWriter != nil {
			srv.eventWriter.Write(ctx, secure.Event{
				Type:     secure.EventMFAEnrollmentFailed,
				Severity: secure.SeverityWarning,
				ActorIP:  clientIP(ctx),
				UserID:   &userID,
				Details:  map[string]any{"method": "totp", "reason": "invalid_code"},
			})
		}
		return nil, typedProblem(http.StatusUnauthorized, problemTypeInvalidCode, "invalid TOTP code")
	}

	// Check not already enrolled (race condition guard).
	if err := srv.checkNotAlreadyEnrolled(ctx, userID, "totp", "totp-confirm"); err != nil {
		return nil, err
	}

	// Re-encrypt secret for DB storage (enrollment cookie used same key, but
	// re-encrypt to get a fresh nonce for defense in depth).
	secretEncDB, err := crypto.Encrypt(encKey, secretBytes, userID[:])
	if err != nil {
		slog.ErrorContext(ctx, "totp-confirm: re-encrypt secret", "error", err)
		return nil, huma.Error500InternalServerError("internal error")
	}

	// Persist the credential, marking the confirming code as used.
	if err := srv.store.CreateTOTPCredential(ctx, userID, secretEncDB, confirmedStep); err != nil {
		slog.ErrorContext(ctx, "totp-confirm: create credential", "error", err)
		return nil, huma.Error500InternalServerError("internal error")
	}

	if srv.eventWriter != nil {
		srv.eventWriter.Write(ctx, secure.Event{
			Type:     secure.EventMFAMethodEnrolled,
			Severity: secure.SeverityInfo,
			ActorIP:  clientIP(ctx),
			UserID:   &userID,
			Details:  map[string]any{"method": "totp"},
		})
	}

	out := &mfaTOTPConfirmOutput{}

	// Generate recovery codes on first enrollment (non-fatal).
	out.Body.RecoveryCodes = srv.generateFirstEnrollmentRecoveryCodes(ctx, userID, "totp-confirm")

	// Clear enrollment cookie.
	out.SetCookie = []string{clearEnrollmentCookie(srv.cfg.CookieSecure)}

	// If this was a restricted enrollment session, clear mfa_enrollment_required.
	if pending != nil {
		cookies, clearErr := srv.clearEnrollmentPending(ctx, pending, input.AccessToken)
		if clearErr != nil {
			slog.ErrorContext(ctx, "totp-confirm: clear enrollment pending", "error", clearErr)
			return nil, huma.Error500InternalServerError("internal error")
		}
		out.SetCookie = append(out.SetCookie, cookies...)
	}

	return out, nil
}

// ── Email OTP Enrollment ─────────────────────────────────────────────────────

type mfaEmailOTPSetupInput struct {
	AccessToken     string `cookie:"access_token"`
	MFAPendingToken string `cookie:"mfa_pending_token"`
	Body            *mfaSetupBody
}

type mfaEmailOTPSetupOutput struct {
	SetCookie []string `header:"Set-Cookie"`
}

// mfaEmailOTPSetupHandler handles POST /auth/mfa/email-otp/setup.
// Sends a verification code to the user's email address.
func (srv *Server) mfaEmailOTPSetupHandler(ctx context.Context, input *mfaEmailOTPSetupInput) (*mfaEmailOTPSetupOutput, error) {
	ctx, userID, pending, err := srv.resolveEnrollmentUserID(ctx, input.AccessToken, input.MFAPendingToken)
	if err != nil {
		return nil, err
	}

	if err := srv.reauthenticateToAddMethod(ctx, userID, pending, input.AccessToken, input.Body); err != nil {
		return nil, err
	}

	// Check not already enrolled.
	if err := srv.checkNotAlreadyEnrolled(ctx, userID, "email_otp", "email-otp-setup"); err != nil {
		return nil, err
	}

	user, err := srv.store.GetUserByID(ctx, userID)
	if err != nil || user == nil {
		slog.ErrorContext(ctx, "email-otp-setup: get user", "error", err)
		return nil, huma.Error500InternalServerError("internal error")
	}

	// Rate-limit email OTP codes per hour.
	since := time.Now().Add(-1 * time.Hour)
	count, countErr := srv.store.CountRecentEmailOTPChallenges(ctx, userID, since)
	if countErr != nil {
		slog.ErrorContext(ctx, "email-otp-setup: count recent", "error", countErr)
		return nil, huma.Error500InternalServerError("internal error")
	}
	if count >= int64(srv.cfg.MFAEmailOTPMaxPerHour) {
		if srv.eventWriter != nil {
			srv.eventWriter.Write(ctx, secure.Event{
				Type:     secure.EventMFAEmailOTPRateLimited,
				Severity: secure.SeverityWarning,
				ActorIP:  clientIP(ctx),
				UserID:   &userID,
			})
		}
		return nil, hourlyMailLimitError("too many email OTP requests — try again later")
	}

	// Generate and store OTP code.
	code, err := generateEmailOTPCode()
	if err != nil {
		slog.ErrorContext(ctx, "email-otp-setup: generate code", "error", err)
		return nil, huma.Error500InternalServerError("internal error")
	}
	codeHash := sha256Hex(code)
	expiresAt := time.Now().Add(srv.cfg.MFAEmailOTPTTL)
	if err := srv.store.CreateEmailOTPChallenge(ctx, userID, codeHash, expiresAt); err != nil {
		slog.ErrorContext(ctx, "email-otp-setup: create challenge", "error", err)
		return nil, huma.Error500InternalServerError("internal error")
	}

	// Send the code.
	if err := srv.sendMFAOTPEmail(ctx, user.Email, code); err != nil {
		slog.WarnContext(ctx, "email-otp-setup: send email", "error", err)
	}

	out := &mfaEmailOTPSetupOutput{}

	// Reissue the pending token with fresh TTL to prevent expiry during setup-confirm window.
	if pending != nil {
		cookies, reissueErr := srv.reissuePendingTokenCookies(pending)
		if reissueErr != nil {
			slog.ErrorContext(ctx, "email-otp-setup: reissue pending token", "error", reissueErr)
		} else {
			out.SetCookie = append(out.SetCookie, cookies...)
		}
	}

	return out, nil
}

type mfaEmailOTPConfirmInput struct {
	AccessToken     string `cookie:"access_token"`
	MFAPendingToken string `cookie:"mfa_pending_token"`
	Body            struct {
		Code string `json:"code" minLength:"6" maxLength:"6" doc:"6-digit code from email"`
	}
}

type mfaEmailOTPConfirmOutput struct {
	SetCookie []string `header:"Set-Cookie"`
	Body      struct {
		RecoveryCodes []string `json:"recovery_codes,omitempty" doc:"One-time recovery codes (only on first MFA enrollment)"`
	}
}

// mfaEmailOTPConfirmHandler handles POST /auth/mfa/email-otp/confirm.
// Verifies the email OTP code and creates the email_otp credential.
func (srv *Server) mfaEmailOTPConfirmHandler(ctx context.Context, input *mfaEmailOTPConfirmInput) (*mfaEmailOTPConfirmOutput, error) {
	ctx, userID, pending, err := srv.resolveEnrollmentUserID(ctx, input.AccessToken, input.MFAPendingToken)
	if err != nil {
		return nil, err
	}

	// Check not already enrolled.
	if err := srv.checkNotAlreadyEnrolled(ctx, userID, "email_otp", "email-otp-confirm"); err != nil {
		return nil, err
	}

	// Verify the code.
	codeHash := sha256Hex(input.Body.Code)
	maxAttempts := int32(srv.cfg.MFAChallengeMaxAttempts) //nolint:gosec // G115: config value, bounded by env default (3)
	matched, exhausted, err := srv.store.VerifyEmailOTPChallenge(ctx, userID, codeHash, maxAttempts)
	if err != nil {
		slog.ErrorContext(ctx, "email-otp-confirm: verify", "error", err)
		return nil, huma.Error500InternalServerError("internal error")
	}
	if exhausted {
		srv.reportEmailCodeExhausted(ctx, userID)
	}
	if !matched {
		if srv.eventWriter != nil {
			srv.eventWriter.Write(ctx, secure.Event{
				Type:     secure.EventMFAEnrollmentFailed,
				Severity: secure.SeverityWarning,
				ActorIP:  clientIP(ctx),
				UserID:   &userID,
				Details:  map[string]any{"method": "email_otp", "reason": "invalid_code"},
			})
		}
		return nil, typedProblem(http.StatusUnauthorized, problemTypeInvalidCode, "invalid verification code")
	}

	// Persist the credential (no secret for email OTP).
	if _, err := srv.store.CreateMFACredential(ctx, userID, "email_otp", nil); err != nil {
		slog.ErrorContext(ctx, "email-otp-confirm: create credential", "error", err)
		return nil, huma.Error500InternalServerError("internal error")
	}

	if srv.eventWriter != nil {
		srv.eventWriter.Write(ctx, secure.Event{
			Type:     secure.EventMFAMethodEnrolled,
			Severity: secure.SeverityInfo,
			ActorIP:  clientIP(ctx),
			UserID:   &userID,
			Details:  map[string]any{"method": "email_otp"},
		})
	}

	out := &mfaEmailOTPConfirmOutput{}

	// Generate recovery codes on first enrollment (non-fatal).
	out.Body.RecoveryCodes = srv.generateFirstEnrollmentRecoveryCodes(ctx, userID, "email-otp-confirm")

	// If this was a restricted enrollment session, clear mfa_enrollment_required.
	if pending != nil {
		cookies, clearErr := srv.clearEnrollmentPending(ctx, pending, input.AccessToken)
		if clearErr != nil {
			slog.ErrorContext(ctx, "email-otp-confirm: clear enrollment pending", "error", clearErr)
			return nil, huma.Error500InternalServerError("internal error")
		}
		out.SetCookie = cookies
	}

	return out, nil
}

// ── MFA Management ───────────────────────────────────────────────────────────

type mfaMethodsInput struct {
	AccessToken string `cookie:"access_token"`
}

type mfaMethodEntry struct {
	Method    string    `json:"method"     doc:"MFA method name (totp, email_otp)"`
	CreatedAt time.Time `json:"created_at" doc:"When this method was enrolled"`
}

type mfaMethodsOutput struct {
	Body struct {
		Methods                []mfaMethodEntry         `json:"methods"`
		RecoveryCodesRemaining int                      `json:"recovery_codes_remaining"`
		Required               bool                     `json:"required"          doc:"Whether MFA is required for this user"`
		RequiredReasons        []auth.MFARequiredReason `json:"required_reasons"  doc:"Why MFA is required"`
	}
}

// mfaMethodsHandler handles GET /auth/mfa/methods.
// Returns enrolled MFA methods, recovery code count, and enforcement status.
func (srv *Server) mfaMethodsHandler(ctx context.Context, input *mfaMethodsInput) (*mfaMethodsOutput, error) {
	ctx, userID, err := srv.resolveAccessTokenUserID(ctx, input.AccessToken)
	if err != nil {
		return nil, err
	}

	creds, err := srv.store.GetMFACredentialsByUserID(ctx, userID)
	if err != nil {
		slog.ErrorContext(ctx, "mfa-methods: get credentials", "error", err)
		return nil, huma.Error500InternalServerError("internal error")
	}

	remaining, err := srv.store.CountUnusedRecoveryCodes(ctx, userID)
	if err != nil {
		slog.ErrorContext(ctx, "mfa-methods: count recovery codes", "error", err)
		return nil, huma.Error500InternalServerError("internal error")
	}

	reasons := srv.buildMFARequiredReasons(ctx, userID)

	out := &mfaMethodsOutput{}
	out.Body.Methods = make([]mfaMethodEntry, len(creds))
	for i, c := range creds {
		out.Body.Methods[i] = mfaMethodEntry{
			Method:    c.Method,
			CreatedAt: c.CreatedAt,
		}
	}
	out.Body.RecoveryCodesRemaining = int(remaining)
	out.Body.Required = len(reasons) > 0
	out.Body.RequiredReasons = reasons
	return out, nil
}

type mfaRemoveMethodInput struct {
	AccessToken string `cookie:"access_token"`
	Method      string `path:"method" enum:"totp,email_otp" doc:"MFA method to remove"`
	Body        struct {
		CurrentPassword string `json:"current_password" minLength:"1" doc:"Current password for re-authentication"`
	}
}

// mfaRemoveMethodHandler handles DELETE /auth/mfa/methods/{method}.
// Removes an MFA method after password re-authentication. Blocks removal
// of the last method when MFA is mandated.
func (srv *Server) mfaRemoveMethodHandler(ctx context.Context, input *mfaRemoveMethodInput) (*struct{}, error) {
	ctx, userID, err := srv.resolveAccessTokenUserID(ctx, input.AccessToken)
	if err != nil {
		return nil, err
	}

	// Re-authenticate with current password.
	if _, err := srv.reauthenticatePassword(ctx, userID, input.Body.CurrentPassword, "mfa-remove"); err != nil {
		return nil, err
	}

	// The last method cannot be removed when MFA is mandated.
	isSiteAdmin, err := srv.store.IsSiteAdmin(ctx, userID)
	if err != nil {
		slog.ErrorContext(ctx, "mfa-remove: check site admin", "error", err)
		return nil, huma.Error500InternalServerError("internal error")
	}
	mfaCfg := store.MFAConfig{
		RequiredSiteAdmins: srv.cfg.MFARequiredSiteAdmins,
		RequiredOrgOwners:  srv.cfg.MFARequiredOrgOwners,
	}
	required, err := srv.store.UserMFARequired(ctx, userID, isSiteAdmin, mfaCfg)
	if err != nil {
		slog.ErrorContext(ctx, "mfa-remove: check mandate", "error", err)
		return nil, huma.Error500InternalServerError("internal error")
	}

	lastRemoved, err := srv.store.RemoveMFAMethod(ctx, userID, input.Method, required)
	switch {
	case errors.Is(err, store.ErrMFAMethodNotEnrolled):
		return nil, huma.Error404NotFound("method not enrolled")
	case errors.Is(err, store.ErrMFARequired):
		if srv.eventWriter != nil {
			srv.eventWriter.Write(ctx, secure.Event{
				Type:     secure.EventMFADisableBlocked,
				Severity: secure.SeverityWarning,
				ActorIP:  clientIP(ctx),
				UserID:   &userID,
				Details:  map[string]any{"method": input.Method},
			})
		}
		return nil, huma.Error403Forbidden("MFA is required and cannot be disabled")
	case err != nil:
		slog.ErrorContext(ctx, "mfa-remove: remove method", "error", err)
		return nil, huma.Error500InternalServerError("internal error")
	}

	if srv.eventWriter != nil {
		srv.eventWriter.Write(ctx, secure.Event{
			Type:     secure.EventMFAMethodRemoved,
			Severity: secure.SeverityInfo,
			ActorIP:  clientIP(ctx),
			UserID:   &userID,
			Details:  map[string]any{"method": input.Method},
		})
		if lastRemoved {
			srv.eventWriter.Write(ctx, secure.Event{
				Type:     secure.EventMFAAllMethodsRemoved,
				Severity: secure.SeverityWarning,
				ActorIP:  clientIP(ctx),
				UserID:   &userID,
			})
		}
	}

	return nil, nil
}

// ── Recovery Code Regeneration ───────────────────────────────────────────────

type mfaRegenerateCodesInput struct {
	AccessToken string `cookie:"access_token"`
	Body        struct {
		CurrentPassword string `json:"current_password" minLength:"1" doc:"Current password for re-authentication"`
	}
}

type mfaRegenerateCodesOutput struct {
	Body struct {
		RecoveryCodes []string `json:"recovery_codes" doc:"10 new one-time recovery codes"`
	}
}

// mfaRegenerateCodesHandler handles POST /auth/mfa/recovery-codes/regenerate.
// Requires active MFA enrollment and password re-authentication.
func (srv *Server) mfaRegenerateCodesHandler(ctx context.Context, input *mfaRegenerateCodesInput) (*mfaRegenerateCodesOutput, error) {
	ctx, userID, err := srv.resolveAccessTokenUserID(ctx, input.AccessToken)
	if err != nil {
		return nil, err
	}

	// Verify user has MFA enrolled.
	hasMFA, err := srv.store.UserHasMFACredentials(ctx, userID)
	if err != nil {
		slog.ErrorContext(ctx, "recovery-regen: check MFA", "error", err)
		return nil, huma.Error500InternalServerError("internal error")
	}
	if !hasMFA {
		return nil, huma.Error409Conflict("no MFA methods enrolled")
	}

	// Re-authenticate with current password.
	if _, err := srv.reauthenticatePassword(ctx, userID, input.Body.CurrentPassword, "recovery-regen"); err != nil {
		return nil, err
	}

	// Regenerate codes (deletes old, creates new).
	codes, err := srv.store.RegenerateRecoveryCodes(ctx, userID)
	if err != nil {
		slog.ErrorContext(ctx, "recovery-regen: regenerate", "error", err)
		return nil, huma.Error500InternalServerError("internal error")
	}

	if srv.eventWriter != nil {
		srv.eventWriter.Write(ctx, secure.Event{
			Type:     secure.EventMFARecoveryCodesGenerated,
			Severity: secure.SeverityInfo,
			ActorIP:  clientIP(ctx),
			UserID:   &userID,
		})
	}

	out := &mfaRegenerateCodesOutput{}
	out.Body.RecoveryCodes = codes
	return out, nil
}

// ── Password Re-Auth ─────────────────────────────────────────────────────────

// reauthenticatePassword verifies the current password of the signed-in user
// userID, under the auth rate limit and the account lockout. Returns the user on
// success, or an appropriate huma error.
func (srv *Server) reauthenticatePassword(ctx context.Context, userID uuid.UUID, password, logPrefix string) (*generated.User, error) {
	if err := srv.checkAuthRateLimit(ctx); err != nil {
		return nil, err
	}
	user, err := srv.store.GetUserByID(ctx, userID)
	if err != nil || user == nil {
		slog.ErrorContext(ctx, logPrefix+": get user", "error", err)
		return nil, huma.Error500InternalServerError("internal error")
	}
	if !user.PasswordHash.Valid {
		return nil, huma.Error400BadRequest("account uses OAuth — password re-auth not available")
	}
	if err := srv.verifyCurrentPassword(ctx, user, password, logPrefix); err != nil {
		return nil, err
	}
	return user, nil
}

// verifyCurrentPassword checks the current password of a signed-in user, whose
// account must have one, using the argon2 semaphore. Returns nil when it matches,
// or an appropriate huma error. logPrefix names the caller in log records and in
// the "method" detail of failure events.
//
// It counts failures in the counter password sign-in and MFA verification use, and
// refuses a locked account before checking the password: a stolen session would
// otherwise allow unlimited guesses here. A correct password clears the counter only
// for an account without MFA, as password sign-in does; clearing it on the password
// alone would also clear failed guesses at the MFA code. The caller applies the auth
// rate limit.
func (srv *Server) verifyCurrentPassword(ctx context.Context, user *generated.User, password, logPrefix string) error {
	if allowed, retryAfter := srv.lockout.Check(ctx, user.Email); !allowed {
		srv.reportCurrentPasswordFailure(ctx, user, logPrefix, "account locked")
		return accountLockedError(retryAfter)
	}
	if !srv.acquireArgon2() {
		return huma.Error503ServiceUnavailable("server busy, please retry")
	}
	var ok bool
	var err error
	func() {
		defer srv.releaseArgon2()
		ok, err = auth.VerifyPassword(password, user.PasswordHash.String)
	}()
	if err != nil {
		slog.ErrorContext(ctx, logPrefix+": verify password", "error", err)
		return huma.Error500InternalServerError("internal error")
	}
	if !ok {
		srv.lockout.RecordFailure(ctx, user.Email)
		srv.reportCurrentPasswordFailure(ctx, user, logPrefix, "invalid credentials")
		srv.reportAccountLocked(ctx, user)
		return typedProblem(http.StatusUnauthorized, problemTypeInvalidPassword, "current password incorrect")
	}

	hasMFA, err := srv.store.UserHasMFACredentials(ctx, user.ID)
	if err != nil {
		// The password is correct; the counter keeps its value.
		slog.ErrorContext(ctx, logPrefix+": check MFA credentials", "error", err)
		return nil
	}
	if !hasMFA {
		srv.lockout.RecordSuccess(ctx, user.Email)
	}
	return nil
}

// reportCurrentPasswordFailure records a refused current password as a failed
// sign-in, as loginHandler does for a refused sign-in password.
func (srv *Server) reportCurrentPasswordFailure(ctx context.Context, user *generated.User, method, reason string) {
	if srv.eventWriter == nil {
		return
	}
	srv.eventWriter.Write(ctx, secure.Event{
		Type:       secure.EventAuthLoginFailed,
		Severity:   secure.SeverityWarning,
		ActorIP:    clientIP(ctx),
		ActorEmail: user.Email,
		UserID:     &user.ID,
		Details:    map[string]any{"reason": reason, "method": method},
	})
}

// reportAccountLocked writes the account-locked event when the account is locked.
// Called after recording a failure, which may have reached the threshold.
func (srv *Server) reportAccountLocked(ctx context.Context, user *generated.User) {
	if allowed, _ := srv.lockout.Check(ctx, user.Email); allowed || srv.eventWriter == nil {
		return
	}
	srv.eventWriter.Write(ctx, secure.Event{
		Type:       secure.EventAuthAccountLocked,
		Severity:   secure.SeverityCritical,
		ActorIP:    clientIP(ctx),
		ActorEmail: user.Email,
		UserID:     &user.ID,
	})
}

// checkNotAlreadyEnrolled returns an error if the user already has a credential
// for the given method. Returns nil if enrollment can proceed.
func (srv *Server) checkNotAlreadyEnrolled(ctx context.Context, userID uuid.UUID, method, logPrefix string) error {
	existing, err := srv.store.GetMFACredentialByUserAndMethod(ctx, userID, method)
	if err != nil {
		slog.ErrorContext(ctx, logPrefix+": check existing", "error", err)
		return huma.Error500InternalServerError("internal error")
	}
	if existing != nil {
		return huma.Error409Conflict(method + " already enrolled")
	}
	return nil
}

// generateFirstEnrollmentRecoveryCodes generates recovery codes if this is the
// user's first MFA enrollment (credential count == 1). Returns the codes, or
// nil if this isn't the first enrollment or if generation fails (non-fatal).
func (srv *Server) generateFirstEnrollmentRecoveryCodes(ctx context.Context, userID uuid.UUID, logPrefix string) []string {
	credCount, countErr := srv.store.CountMFACredentialsByUser(ctx, userID)
	if countErr != nil {
		slog.ErrorContext(ctx, logPrefix+": count credentials", "error", countErr)
		return nil
	}
	if credCount != 1 {
		return nil
	}
	codes, err := srv.store.GenerateRecoveryCodes(ctx, userID)
	if err != nil {
		slog.ErrorContext(ctx, logPrefix+": generate recovery codes", "error", err)
		return nil
	}
	if srv.eventWriter != nil {
		srv.eventWriter.Write(ctx, secure.Event{
			Type:     secure.EventMFARecoveryCodesGenerated,
			Severity: secure.SeverityInfo,
			ActorIP:  clientIP(ctx),
			UserID:   &userID,
		})
	}
	return codes
}

// ── Enrollment/Management Helpers ────────────────────────────────────────────

// resolveEnrollmentUserID extracts the user ID from either an access token
// or a pending enrollment token. Returns 401 if neither is valid.
//
// The returned pending claims are non-nil only when the request's pending
// token passes validateEnrollmentPendingToken and belongs to the resolved
// user. Only those claims may be reissued or progressed by the enrollment
// handlers. A pending token whose next step is not mandated enrollment, or
// that is expired or unparseable, is ignored when an access token is valid.
//
// A valid access token and a mandated-enrollment pending token that name
// different users are refused with the typed pending-session 401, which
// tells the client to sign in again: the browser holds one user's pending
// sign-in and another user's access cookie (one that Chrome renewed for a
// device-bound session, for example), and the request may not enroll either
// account. The refusal also expires the pending cookie: that sign-in cannot
// go on in this browser, and the signed-in user's next attempt then succeeds.
//
// On success it also returns ctx with the resolved user as the log user_id.
func (srv *Server) resolveEnrollmentUserID(ctx context.Context, accessToken, pendingToken string) (context.Context, uuid.UUID, *auth.PendingClaims, error) {
	// Try access token first (fully authenticated user). A token whose account
	// is disabled or at another token_version counts as no token.
	if accessToken != "" {
		if userCtx, claims, ok := srv.activeAccessToken(ctx, accessToken); ok {
			// The pending token's user is compared with the caller before that
			// account is read, so a refusal leaves no record of this request
			// naming that user.
			var pending *auth.PendingClaims
			if pc, err := srv.validatePendingToken(pendingToken, "mfa_enrollment_required"); err == nil {
				if pc.UserID != claims.UserID {
					return ctx, uuid.Nil, nil, huma.ErrorWithHeaders(errPendingSessionInvalidated(),
						http.Header{"Set-Cookie": {clearPendingTokenCookie(srv.cfg.CookieSecure)}})
				}
				if _, err := srv.enrollingSessionUser(userCtx, pc); err == nil {
					pending = pc
				}
			}
			return userCtx, claims.UserID, pending, nil
		}
	}

	if pendingToken != "" {
		userCtx, pending, err := srv.validateEnrollmentPendingToken(ctx, pendingToken)
		if err != nil {
			return ctx, uuid.Nil, nil, err
		}
		return userCtx, pending.UserID, pending, nil
	}

	return ctx, uuid.Nil, nil, huma.Error401Unauthorized("authentication required")
}

// activeAccessToken parses an access token and reports whether it is valid, its
// account enabled and the account still at the token's token_version. Handlers that
// read the access token cookie themselves, outside RequireAuthenticated, call it, so
// that disabling an account or invalidating its sessions takes effect there too. For
// such a token it also returns ctx with the token's user as the log user_id, as
// RequireAuthenticated does, so the handler's later records name the caller.
// Otherwise it returns ctx unchanged.
func (srv *Server) activeAccessToken(ctx context.Context, token string) (context.Context, *auth.AccessClaims, bool) {
	claims, status, ok := srv.accessTokenOfEnabledUser(ctx, token)
	if !ok || status.TokenVersion != claims.TokenVersion {
		return ctx, nil, false
	}
	return logpkg.Enrich(ctx, "user_id", claims.UserID), claims, true
}

// validateEnrollmentPendingToken checks that the pending token's next step is
// "mfa_enrollment_required" and that enrollingSessionUser accepts its user.
// Failures are typed so a client in the middle of sign-in knows to start over.
// On success it also returns ctx with the token's user as the log user_id.
func (srv *Server) validateEnrollmentPendingToken(ctx context.Context, pendingToken string) (context.Context, *auth.PendingClaims, error) {
	claims, err := srv.validatePendingToken(pendingToken, "mfa_enrollment_required")
	if err != nil {
		return ctx, nil, typedProblem(http.StatusUnauthorized, problemTypePendingSessionInvalid, "invalid or expired pending token")
	}
	ctx, err = srv.enrollingSessionUser(ctx, claims)
	if err != nil {
		return ctx, nil, err
	}
	return ctx, claims, nil
}

// enrollingSessionUser checks the user of a pending token whose next step is
// "mfa_enrollment_required": as pendingSessionUser does, and that the user still has no
// MFA method. The step is for such users only and ends with the first method, whichever
// sign-in enrolled it. From then on a sign-in needs the MFA challenge, so a user who has
// a method gets the same refusal, and so does one whose methods cannot be read.
// On success it also returns ctx with the user as the log user_id.
func (srv *Server) enrollingSessionUser(ctx context.Context, claims *auth.PendingClaims) (context.Context, error) {
	userCtx, _, err := srv.pendingSessionUser(ctx, claims)
	if err != nil {
		return ctx, err
	}
	hasMFA, err := srv.store.UserHasMFACredentials(ctx, claims.UserID)
	if err != nil {
		slog.ErrorContext(ctx, "pending enrollment: check MFA credentials", "user_id", claims.UserID, "error", err)
	}
	if err != nil || hasMFA {
		return ctx, errPendingSessionInvalidated()
	}
	return userCtx, nil
}

// resolveAccessTokenUserID extracts the user ID from an access token only.
// Used by management endpoints that require full authentication. A token
// whose account is disabled or at another token_version is refused like an
// invalid token. On success it also returns ctx with the user as the log user_id.
func (srv *Server) resolveAccessTokenUserID(ctx context.Context, accessToken string) (context.Context, uuid.UUID, error) {
	if accessToken == "" {
		return ctx, uuid.Nil, huma.Error401Unauthorized("authentication required")
	}
	ctx, claims, ok := srv.activeAccessToken(ctx, accessToken)
	if !ok {
		return ctx, uuid.Nil, huma.Error401Unauthorized("invalid or expired access token")
	}
	return ctx, claims.UserID, nil
}

// enrollmentTokenCookies creates the mfa_enroll_token Set-Cookie header.
func enrollmentTokenCookies(token string, secure bool) []string {
	c := &http.Cookie{ //nolint:gosec // G124: HttpOnly and SameSite=Lax are set; Secure follows COOKIE_SECURE, which validateConfig requires for HTTPS deployments
		Name:     "mfa_enroll_token",
		Value:    token,
		Path:     "/api/v1/auth/mfa",
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(enrollmentTokenTTL.Seconds()),
	}
	return []string{c.String()}
}

// clearEnrollmentCookie expires the mfa_enroll_token cookie.
func clearEnrollmentCookie(secure bool) string {
	c := &http.Cookie{ //nolint:gosec // G124: HttpOnly and SameSite=Lax are set; Secure follows COOKIE_SECURE, which validateConfig requires for HTTPS deployments
		Name:     "mfa_enroll_token",
		Value:    "",
		Path:     "/api/v1/auth/mfa",
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	}
	return c.String()
}

// clearEnrollmentPending removes "mfa_enrollment_required" from the pending
// token and reissues it. If no items remain, issues full auth tokens, which ends
// the browser session priorAccessToken names. The claims must come from
// resolveEnrollmentUserID.
func (srv *Server) clearEnrollmentPending(ctx context.Context, claims *auth.PendingClaims, priorAccessToken string) ([]string, error) {
	remaining := removePendingItem(claims.Pending, "mfa_enrollment_required")
	if len(remaining) > 0 {
		secret := srv.jwtSecret()
		token, err := auth.IssuePendingToken(secret, claims.UserID, claims.TokenVersion, remaining, nil, claims.Reasons, srv.cfg.MFAPendingTokenTTL)
		if err != nil {
			slog.ErrorContext(ctx, "mfa: reissue pending after enrollment", "error", err)
			return nil, fmt.Errorf("reissue pending token: %w", err)
		}
		return pendingTokenCookies(token, srv.cfg.CookieSecure, srv.cfg.MFAPendingTokenTTL), nil
	}

	// All pending items cleared — issue full auth tokens.
	user, err := srv.store.GetUserByID(ctx, claims.UserID)
	if err != nil || user == nil {
		slog.ErrorContext(ctx, "mfa: enrollment complete, re-read user", "error", err)
		return nil, fmt.Errorf("re-read user: %w", err)
	}
	// The session carries the version the pending token was accepted at, so it is
	// stale if the user's sessions have been ended since.
	user.TokenVersion = int32(claims.TokenVersion) //nolint:gosec // G115: token_version is an int4 column
	// issueFullAuthTokens also expires the pending and enrollment cookies.
	return srv.issueFullAuthTokens(ctx, user, priorAccessToken)
}

// buildMFARequiredReasons returns the list of reasons why MFA is required
// for this user (empty if not required). Fail-closed: DB errors add a
// "db_error" reason so MFA appears mandatory when status is unknown.
func (srv *Server) buildMFARequiredReasons(ctx context.Context, userID uuid.UUID) []auth.MFARequiredReason {
	var reasons []auth.MFARequiredReason
	var dbErr bool

	isSiteAdmin, err := srv.store.IsSiteAdmin(ctx, userID)
	if err != nil {
		slog.WarnContext(ctx, "mfa-reasons: check site admin", "error", err)
		dbErr = true
	}

	if srv.cfg.MFARequiredSiteAdmins && isSiteAdmin {
		reasons = append(reasons, auth.MFARequiredReason{Source: "site_admin"})
	}

	if srv.cfg.MFARequiredOrgOwners {
		isOwner, err := srv.store.IsOrgOwner(ctx, userID)
		if err != nil {
			slog.WarnContext(ctx, "mfa-reasons: check org owner", "error", err)
			dbErr = true
		}
		if isOwner {
			reasons = append(reasons, auth.MFARequiredReason{Source: "org_owner"})
		}
	}

	orgPolicyNames, err := srv.store.UserMFARequiredOrgNames(ctx, userID)
	if err != nil {
		slog.WarnContext(ctx, "mfa-reasons: check org-wide", "error", err)
		dbErr = true
	}
	for _, name := range orgPolicyNames {
		reasons = append(reasons, auth.MFARequiredReason{Source: "org_policy", OrgName: name})
	}

	perMemberNames, err := srv.store.UserMFARequirementOrgNames(ctx, userID)
	if err != nil {
		slog.WarnContext(ctx, "mfa-reasons: check per-member", "error", err)
		dbErr = true
	}
	for _, name := range perMemberNames {
		reasons = append(reasons, auth.MFARequiredReason{Source: "per_member", OrgName: name})
	}

	// Fail-closed: if any DB check failed and no explicit reason was found,
	// report MFA as required so the UI doesn't show "not required" when we
	// can't determine the real status.
	if dbErr && len(reasons) == 0 {
		reasons = append(reasons, auth.MFARequiredReason{Source: "db_error"})
	}

	return reasons
}

// ── Route registration ────────────────────────────────────────────────────────

// registerMFARoutes registers MFA challenge, verify, enrollment, and management routes.
func registerMFARoutes(api huma.API, srv *Server) {
	huma.Register(api, huma.Operation{
		OperationID:   "mfa-challenge",
		Method:        http.MethodPost,
		Path:          "/auth/mfa/challenge",
		Tags:          []string{"auth", "mfa"},
		Summary:       "Request MFA challenge (email OTP code or signal TOTP readiness)",
		DefaultStatus: http.StatusOK,
	}, srv.mfaChallengeHandler)

	huma.Register(api, huma.Operation{
		OperationID:   "mfa-verify",
		Method:        http.MethodPost,
		Path:          "/auth/mfa/verify",
		Tags:          []string{"auth", "mfa"},
		Summary:       "Submit MFA verification code",
		DefaultStatus: http.StatusOK,
	}, srv.mfaVerifyHandler)

	// TOTP enrollment.
	huma.Register(api, huma.Operation{
		OperationID:   "mfa-totp-setup",
		Method:        http.MethodPost,
		Path:          "/auth/mfa/totp/setup",
		Tags:          []string{"auth", "mfa"},
		Summary:       "Generate TOTP secret and QR code URI",
		Description:   mfaSetupDescription,
		DefaultStatus: http.StatusOK,
	}, srv.mfaTOTPSetupHandler)

	huma.Register(api, huma.Operation{
		OperationID:   "mfa-totp-confirm",
		Method:        http.MethodPost,
		Path:          "/auth/mfa/totp/confirm",
		Tags:          []string{"auth", "mfa"},
		Summary:       "Verify TOTP code and finalize enrollment",
		DefaultStatus: http.StatusOK,
	}, srv.mfaTOTPConfirmHandler)

	// Email OTP enrollment.
	huma.Register(api, huma.Operation{
		OperationID:   "mfa-email-otp-setup",
		Method:        http.MethodPost,
		Path:          "/auth/mfa/email-otp/setup",
		Tags:          []string{"auth", "mfa"},
		Summary:       "Send email OTP verification code for enrollment",
		Description:   mfaSetupDescription,
		DefaultStatus: http.StatusOK,
	}, srv.mfaEmailOTPSetupHandler)

	huma.Register(api, huma.Operation{
		OperationID:   "mfa-email-otp-confirm",
		Method:        http.MethodPost,
		Path:          "/auth/mfa/email-otp/confirm",
		Tags:          []string{"auth", "mfa"},
		Summary:       "Verify email OTP code and finalize enrollment",
		DefaultStatus: http.StatusOK,
	}, srv.mfaEmailOTPConfirmHandler)

	// MFA management.
	huma.Register(api, huma.Operation{
		OperationID:   "mfa-methods-list",
		Method:        http.MethodGet,
		Path:          "/auth/mfa/methods",
		Tags:          []string{"auth", "mfa"},
		Summary:       "List enrolled MFA methods and enforcement status",
		DefaultStatus: http.StatusOK,
	}, srv.mfaMethodsHandler)

	huma.Register(api, huma.Operation{
		OperationID:   "mfa-method-remove",
		Method:        http.MethodDelete,
		Path:          "/auth/mfa/methods/{method}",
		Tags:          []string{"auth", "mfa"},
		Summary:       "Remove an MFA method (requires password re-auth)",
		DefaultStatus: http.StatusNoContent,
	}, srv.mfaRemoveMethodHandler)

	// Recovery code regeneration.
	huma.Register(api, huma.Operation{
		OperationID:   "mfa-recovery-codes-regenerate",
		Method:        http.MethodPost,
		Path:          "/auth/mfa/recovery-codes/regenerate",
		Tags:          []string{"auth", "mfa"},
		Summary:       "Regenerate recovery codes (requires password re-auth)",
		DefaultStatus: http.StatusOK,
	}, srv.mfaRegenerateCodesHandler)
}
