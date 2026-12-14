// ABOUTME: HTTP handlers for authentication: register, login, refresh, logout, me.
// ABOUTME: All auth endpoints live at /api/v1/auth/... and are rate-limited.
package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/scarson/cvert-ops/internal/audit"
	"github.com/scarson/cvert-ops/internal/auth"
	logpkg "github.com/scarson/cvert-ops/internal/log"
	"github.com/scarson/cvert-ops/internal/secure"
	"github.com/scarson/cvert-ops/internal/store"
	generated "github.com/scarson/cvert-ops/internal/store/generated"
)

// Token TTLs per PLAN.md §7.1.
const (
	accessTokenTTL  = 15 * time.Minute
	refreshTokenTTL = 7 * 24 * time.Hour
	gracePeriod     = 30 * time.Second

	// dummyPasswordHash is a valid PHC-format argon2id hash used for login timing
	// normalization. Running VerifyPassword against this for nonexistent users
	// prevents email enumeration via response time differences.
	dummyPasswordHash = "$argon2id$v=19$m=19456,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" //nolint:gosec // G101 false positive: public dummy hash for timing normalization, not a real credential
)

// pgErrCode extracts the Postgres error code from err, or "" if err is not a pg error.
func pgErrCode(err error) string {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return pgErr.Code
	}
	return ""
}

// authCookies returns Set-Cookie header values for the access and refresh tokens.
// refresh_token is scoped to /api/v1/auth to limit its transmission surface.
func authCookies(accessToken, refreshToken string, secure bool) []string {
	access := &http.Cookie{ //nolint:gosec // G124: HttpOnly and SameSite=Lax are set; Secure follows COOKIE_SECURE, which validateConfig requires for HTTPS deployments
		Name:     "access_token",
		Value:    accessToken,
		Path:     "/",
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(accessTokenTTL.Seconds()),
	}
	refresh := &http.Cookie{ //nolint:gosec // G124: HttpOnly and SameSite=Lax are set; Secure follows COOKIE_SECURE, which validateConfig requires for HTTPS deployments
		Name:     "refresh_token",
		Value:    refreshToken,
		Path:     "/api/v1/auth",
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(refreshTokenTTL.Seconds()),
	}
	return []string{access.String(), refresh.String()}
}

// clearAuthCookies returns Set-Cookie headers that immediately expire both auth cookies.
func clearAuthCookies(secure bool) []string {
	access := &http.Cookie{ //nolint:gosec // G124: HttpOnly and SameSite=Lax are set; Secure follows COOKIE_SECURE, which validateConfig requires for HTTPS deployments
		Name:     "access_token",
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	}
	refresh := &http.Cookie{ //nolint:gosec // G124: HttpOnly and SameSite=Lax are set; Secure follows COOKIE_SECURE, which validateConfig requires for HTTPS deployments
		Name:     "refresh_token",
		Value:    "",
		Path:     "/api/v1/auth",
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	}
	return []string{access.String(), refresh.String()}
}

// ── Register ──────────────────────────────────────────────────────────────────

// registerInput is the request body for POST /auth/register.
type registerInput struct {
	Body struct {
		Email       string `json:"email"        format:"email" maxLength:"254"  doc:"User email address"`
		Password    string `json:"password"     minLength:"16" maxLength:"1024" doc:"Password (min 16 characters)"`
		DisplayName string `json:"display_name,omitempty"       doc:"Display name (optional)"`
	}
}

// registerOutput is the response body for POST /auth/register.
type registerOutput struct {
	Status int
	Body   struct {
		UserID string `json:"user_id"`
		OrgID  string `json:"org_id,omitempty"`
	}
}

// registerHandler handles POST /api/v1/auth/register.
// In "open" mode the first registered user gets a default org (owner role).
func (srv *Server) registerHandler(ctx context.Context, input *registerInput) (*registerOutput, error) {
	if err := srv.checkAuthRateLimit(ctx); err != nil {
		return nil, err
	}
	if srv.cfg.RegistrationMode != "open" {
		// Allow first user to bootstrap even in invite-only mode.
		// Mutex serializes concurrent bootstrap attempts to prevent TOCTOU races
		// where two requests both see userCount==0 and both proceed.
		srv.bootstrapMu.Lock()
		userCount, err := srv.store.CountUsers(ctx)
		if err != nil {
			srv.bootstrapMu.Unlock()
			slog.ErrorContext(ctx, "register: count users", "error", err)
			return nil, huma.Error403Forbidden("registration is disabled — use an invitation link")
		}
		if userCount > 0 {
			srv.bootstrapMu.Unlock()
			return nil, huma.Error403Forbidden("registration is disabled — use an invitation link")
		}
		// Hold mutex through user creation + bootstrap. Released by defer.
		defer srv.bootstrapMu.Unlock()
	}

	// Reject duplicate email before the expensive hash.
	existing, err := srv.store.GetUserByEmail(ctx, input.Body.Email)
	if err != nil {
		slog.ErrorContext(ctx, "register: lookup email", "error", err)
		return nil, huma.Error500InternalServerError("internal error")
	}
	if existing != nil {
		return nil, huma.Error409Conflict("email already registered")
	}

	if !srv.acquireArgon2() {
		return nil, huma.Error503ServiceUnavailable("server busy, please retry")
	}
	defer srv.releaseArgon2()

	hash, err := auth.HashPassword(input.Body.Password)
	if err != nil {
		slog.ErrorContext(ctx, "register: hash password", "error", err)
		return nil, huma.Error500InternalServerError("internal error")
	}

	displayName := input.Body.DisplayName
	if displayName == "" {
		// Derive a display name from the email local-part.
		if at := strings.Index(input.Body.Email, "@"); at > 0 {
			displayName = input.Body.Email[:at]
		} else {
			displayName = input.Body.Email
		}
	}

	user, err := srv.store.CreateUser(ctx, input.Body.Email, displayName, hash, 1)
	if err != nil {
		if pgErrCode(err) == "23505" { // unique_violation — race on concurrent register
			return nil, huma.Error409Conflict("email already registered")
		}
		slog.ErrorContext(ctx, "register: create user", "error", err)
		return nil, huma.Error500InternalServerError("internal error")
	}

	// Promote first user to site admin (atomic — no-op if one already exists).
	if err := srv.store.SetFirstSiteAdmin(ctx, user.ID); err != nil {
		slog.ErrorContext(ctx, "register: set first site admin", "error", err)
		// Non-fatal — user is created, they just won't be admin.
	}

	out := &registerOutput{}
	out.Status = http.StatusCreated
	out.Body.UserID = user.ID.String()

	// Atomically bootstrap a default org for the first user.
	orgName := displayName + "'s Organization"
	org, err := srv.store.BootstrapFirstUserOrg(ctx, user.ID, orgName)
	if err != nil {
		// Non-fatal: user is created and can log in. Org can be created manually.
		slog.ErrorContext(ctx, "register: bootstrap org", "error", err)
	}
	if org != nil {
		out.Body.OrgID = org.ID.String()
	}

	// Send email verification (non-blocking — failure doesn't prevent registration).
	if err := srv.sendVerificationEmail(ctx, user.ID, input.Body.Email); err != nil {
		slog.WarnContext(ctx, "register: send verification email failed", "email", input.Body.Email, "error", err)
	}

	return out, nil
}

// ── Login ─────────────────────────────────────────────────────────────────────

// loginInput is the request body for POST /auth/login.
type loginInput struct {
	MFADeviceToken string `cookie:"mfa_device_token" doc:"Remember-device token (optional)"`
	Body           struct {
		Email    string `json:"email"    format:"email" maxLength:"254"  doc:"User email"`
		Password string `json:"password" minLength:"16" maxLength:"1024" doc:"Password"`
	}
}

// loginOutput returns auth cookies and MFA pending state.
type loginOutput struct {
	SetCookie []string `header:"Set-Cookie"`
	Body      struct {
		UserID  uuid.UUID `json:"user_id"           doc:"Authenticated user ID"`
		Pending []string  `json:"pending"            doc:"Remaining auth steps (empty = fully authenticated)"`
		Methods []string  `json:"methods,omitempty"   doc:"Available MFA methods (only when pending contains mfa_challenge)"`
	}
}

// sha256Hex returns the hex-encoded SHA-256 hash of s.
func sha256Hex(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// pendingTokenCookies creates the mfa_pending_token Set-Cookie header.
func pendingTokenCookies(token string, secure bool, ttl time.Duration) []string {
	c := &http.Cookie{ //nolint:gosec // G124: HttpOnly and SameSite=Lax are set; Secure follows COOKIE_SECURE, which validateConfig requires for HTTPS deployments
		Name:     "mfa_pending_token",
		Value:    token,
		Path:     "/api/v1/auth",
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(ttl.Seconds()),
	}
	return []string{c.String()}
}

// clearPendingTokenCookie expires the mfa_pending_token cookie.
func clearPendingTokenCookie(secure bool) string {
	c := &http.Cookie{ //nolint:gosec // G124: HttpOnly and SameSite=Lax are set; Secure follows COOKIE_SECURE, which validateConfig requires for HTTPS deployments
		Name:     "mfa_pending_token",
		Value:    "",
		Path:     "/api/v1/auth",
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	}
	return c.String()
}

// clearSignInCookies expires the cookies of an in-progress sign-in (the
// pending token and the TOTP enrollment token). Sent whenever full tokens are
// issued or the session ends, so a half-finished sign-in cannot outlive it.
func clearSignInCookies(secure bool) []string {
	return []string{clearPendingTokenCookie(secure), clearEnrollmentCookie(secure)}
}

// loginHandler handles POST /api/v1/auth/login.
// Nonexistent users still run argon2 to normalize response timing (prevents email enumeration).
func (srv *Server) loginHandler(ctx context.Context, input *loginInput) (*loginOutput, error) {
	if err := srv.checkAuthRateLimit(ctx); err != nil {
		return nil, err
	}

	user, err := srv.store.GetUserByEmail(ctx, input.Body.Email)
	if err != nil {
		slog.ErrorContext(ctx, "login: lookup email", "error", err)
		return nil, huma.Error500InternalServerError("internal error")
	}

	// Reject disabled users with the same response as nonexistent users
	// to prevent account status enumeration.
	if user != nil && user.DisabledAt.Valid {
		if !srv.acquireArgon2() {
			return nil, huma.Error503ServiceUnavailable("server busy, please retry")
		}
		func() {
			defer srv.releaseArgon2()
			_, _ = auth.VerifyPassword(input.Body.Password, dummyPasswordHash)
		}()
		srv.lockout.RecordFailure(ctx, input.Body.Email)
		if srv.eventWriter != nil {
			srv.eventWriter.Write(ctx, secure.Event{
				Type:       secure.EventAuthLoginFailed,
				Severity:   secure.SeverityWarning,
				ActorIP:    clientIP(ctx),
				ActorEmail: input.Body.Email,
				UserID:     &user.ID,
				Details:    map[string]any{"reason": "account disabled"},
			})
		}
		return nil, huma.Error401Unauthorized("invalid credentials")
	}

	// Account lockout check — before argon2 to save CPU on locked accounts.
	// Still normalize timing for locked accounts to prevent lockout status enumeration.
	allowed, retryAfter := srv.lockout.Check(ctx, input.Body.Email)
	if !allowed {
		time.Sleep(50 * time.Millisecond) // timing normalization
		if srv.eventWriter != nil {
			var uid *uuid.UUID
			if user != nil {
				uid = &user.ID
			}
			srv.eventWriter.Write(ctx, secure.Event{
				Type:       secure.EventAuthLoginFailed,
				Severity:   secure.SeverityWarning,
				ActorIP:    clientIP(ctx),
				ActorEmail: input.Body.Email,
				UserID:     uid,
				Details:    map[string]any{"reason": "account locked"},
			})
		}
		return nil, accountLockedError(retryAfter)
	}

	// Timing normalization: always spend argon2 time regardless of whether the user exists.
	if user == nil || !user.PasswordHash.Valid {
		if !srv.acquireArgon2() {
			return nil, huma.Error503ServiceUnavailable("server busy, please retry")
		}
		func() {
			defer srv.releaseArgon2()
			_, _ = auth.VerifyPassword(input.Body.Password, dummyPasswordHash)
		}()
		srv.lockout.RecordFailure(ctx, input.Body.Email)
		if srv.eventWriter != nil {
			srv.eventWriter.Write(ctx, secure.Event{
				Type:       secure.EventAuthLoginFailed,
				Severity:   secure.SeverityWarning,
				ActorIP:    clientIP(ctx),
				ActorEmail: input.Body.Email,
				Details:    map[string]any{"reason": "invalid credentials"},
			})
		}
		return nil, huma.Error401Unauthorized("invalid credentials")
	}

	if !srv.acquireArgon2() {
		return nil, huma.Error503ServiceUnavailable("server busy, please retry")
	}
	var ok bool
	func() {
		defer srv.releaseArgon2()
		ok, err = auth.VerifyPassword(input.Body.Password, user.PasswordHash.String)
	}()
	if err != nil {
		slog.ErrorContext(ctx, "login: verify password", "error", err)
		return nil, huma.Error500InternalServerError("internal error")
	}
	if !ok {
		srv.lockout.RecordFailure(ctx, input.Body.Email)
		if srv.eventWriter != nil {
			srv.eventWriter.Write(ctx, secure.Event{
				Type:       secure.EventAuthLoginFailed,
				Severity:   secure.SeverityWarning,
				ActorIP:    clientIP(ctx),
				ActorEmail: input.Body.Email,
				UserID:     &user.ID,
				Details:    map[string]any{"reason": "invalid credentials"},
			})
		}
		// Check if this failure triggered account lockout.
		if locked, _ := srv.lockout.Check(ctx, input.Body.Email); !locked {
			if srv.eventWriter != nil {
				srv.eventWriter.Write(ctx, secure.Event{
					Type:       secure.EventAuthAccountLocked,
					Severity:   secure.SeverityCritical,
					ActorIP:    clientIP(ctx),
					ActorEmail: input.Body.Email,
					UserID:     &user.ID,
				})
			}
		}
		return nil, huma.Error401Unauthorized("invalid credentials")
	}

	pending, methods, err := srv.signInSteps(ctx, user, input.MFADeviceToken)
	if err != nil {
		slog.ErrorContext(ctx, "login: sign-in steps", "error", err)
		return nil, huma.Error500InternalServerError("internal error")
	}

	// Reset the lockout counter only when no MFA challenge remains. Password
	// and MFA failures share the counter, so a reset on the password alone
	// would let someone holding the password log in again to clear failed
	// MFA guesses. mfaVerifyHandler resets it once the challenge passes.
	if !slices.Contains(pending, "mfa_challenge") {
		srv.lockout.RecordSuccess(ctx, input.Body.Email)
	}

	cookies, err := srv.issueSignInTokens(ctx, user, input.Body.Email, pending, methods)
	if err != nil {
		return nil, err
	}

	out := &loginOutput{}
	out.Body.UserID = user.ID
	out.Body.Pending = pending
	out.Body.Methods = methods
	if len(pending) == 0 {
		out.Body.Pending = []string{}
	}
	out.SetCookie = cookies
	return out, nil
}

// signInSteps returns the steps a user must complete before full tokens are
// issued, in the order the client presents them, and the MFA methods the user
// can answer a challenge with. deviceToken is the remember-device cookie, or
// "" when the request has none; a valid one skips the MFA challenge.
func (srv *Server) signInSteps(ctx context.Context, user *generated.User, deviceToken string) (pending, methods []string, err error) {
	hasMFA, err := srv.store.UserHasMFACredentials(ctx, user.ID)
	if err != nil {
		return nil, nil, fmt.Errorf("check MFA credentials: %w", err)
	}

	if hasMFA {
		// Check remember-device cookie before requiring MFA challenge.
		skipMFA := false
		if deviceToken != "" {
			tokenHash := sha256Hex(deviceToken)
			valid, valErr := srv.store.ValidateRememberDeviceToken(ctx, user.ID, tokenHash)
			if valErr != nil {
				slog.WarnContext(ctx, "sign-in: check device token", "error", valErr)
			}
			if valid {
				skipMFA = true
				if srv.eventWriter != nil {
					srv.eventWriter.Write(ctx, secure.Event{
						Type:     secure.EventMFARememberDeviceUsed,
						Severity: secure.SeverityInfo,
						ActorIP:  clientIP(ctx),
						UserID:   &user.ID,
					})
				}
			}
		}
		if !skipMFA {
			pending = append(pending, "mfa_challenge")
			creds, credErr := srv.store.GetMFACredentialsByUserID(ctx, user.ID)
			if credErr != nil {
				return nil, nil, fmt.Errorf("get MFA methods: %w", credErr)
			}
			for _, c := range creds {
				methods = append(methods, c.Method)
			}
		}
	}

	// An admin can force a reset only on an account with a password
	// (adminForcePasswordResetHandler, adminResetPasswordHandler), so the step
	// needs no special case for accounts that sign in only through a provider.
	if user.ForcePasswordReset {
		pending = append(pending, "password_reset")
	}

	if !hasMFA {
		isSiteAdmin, saErr := srv.store.IsSiteAdmin(ctx, user.ID)
		if saErr != nil {
			return nil, nil, fmt.Errorf("check site admin: %w", saErr)
		}
		mfaCfg := store.MFAConfig{
			RequiredSiteAdmins: srv.cfg.MFARequiredSiteAdmins,
			RequiredOrgOwners:  srv.cfg.MFARequiredOrgOwners,
		}
		required, mfaErr := srv.store.UserMFARequired(ctx, user.ID, isSiteAdmin, mfaCfg)
		if mfaErr != nil {
			return nil, nil, fmt.Errorf("check MFA mandate: %w", mfaErr)
		}
		if required {
			pending = append(pending, "mfa_enrollment_required")
		}
	}

	return pending, methods, nil
}

// issueSignInTokens finishes a sign-in whose credentials have been verified.
// With steps pending it issues the pending token, which carries pending and
// methods, and expires any full session in the browser; otherwise it issues
// full tokens. Either way it records the last login time and writes the
// login-success event, with actorEmail as the event's actor. It returns the
// Set-Cookie values. Errors are logged here and returned as a 500 problem.
// The lockout counter is the caller's: only a password sign-in touches it.
func (srv *Server) issueSignInTokens(ctx context.Context, user *generated.User, actorEmail string, pending, methods []string) ([]string, error) {
	// Non-fatal — last_login_at is informational only.
	if err := srv.store.UpdateLastLogin(ctx, user.ID); err != nil {
		slog.WarnContext(ctx, "sign-in: update last login", "error", err)
	}

	if len(pending) == 0 {
		cookies, err := srv.issueFullAuthTokens(ctx, user)
		if err != nil {
			return nil, err
		}
		if srv.eventWriter != nil {
			srv.eventWriter.Write(ctx, secure.Event{
				Type:       secure.EventAuthLoginSuccess,
				Severity:   secure.SeverityInfo,
				ActorIP:    clientIP(ctx),
				ActorEmail: actorEmail,
				UserID:     &user.ID,
			})
		}
		return cookies, nil
	}

	// Build MFA requirement reasons for the pending token claims.
	var reasons []auth.MFARequiredReason
	for _, p := range pending {
		if p == "mfa_challenge" || p == "mfa_enrollment_required" {
			reasons = srv.buildMFARequiredReasons(ctx, user.ID)
			break
		}
	}

	// Issue restricted pending token instead of full auth tokens.
	pendingToken, err := auth.IssuePendingToken(
		srv.jwtSecret(), user.ID, int(user.TokenVersion),
		pending, methods, reasons, srv.cfg.MFAPendingTokenTTL,
	)
	if err != nil {
		slog.ErrorContext(ctx, "sign-in: issue pending token", "error", err)
		return nil, huma.Error500InternalServerError("internal error")
	}
	if srv.eventWriter != nil {
		srv.eventWriter.Write(ctx, secure.Event{
			Type:       secure.EventAuthLoginSuccess,
			Severity:   secure.SeverityInfo,
			ActorIP:    clientIP(ctx),
			ActorEmail: actorEmail,
			UserID:     &user.ID,
			Details:    map[string]any{"pending": pending},
		})
	}
	// Expire any full session in this browser so the pending steps cannot
	// be resolved against another user's access token.
	return append(
		pendingTokenCookies(pendingToken, srv.cfg.CookieSecure, srv.cfg.MFAPendingTokenTTL),
		clearAuthCookies(srv.cfg.CookieSecure)...,
	), nil
}

// ── Refresh ───────────────────────────────────────────────────────────────────

// refreshInput reads the refresh_token cookie.
type refreshInput struct {
	RefreshToken string `cookie:"refresh_token" doc:"Refresh token cookie"`
}

// refreshOutput returns new auth cookies.
type refreshOutput struct {
	SetCookie []string `header:"Set-Cookie"`
}

// refreshHandler handles POST /api/v1/auth/refresh.
// Implements JTI rotation with 30-second grace window and theft detection per PLAN.md §7.1.
func (srv *Server) refreshHandler(ctx context.Context, input *refreshInput) (*refreshOutput, error) {
	if err := srv.checkAuthRateLimit(ctx); err != nil {
		return nil, err
	}
	if input.RefreshToken == "" {
		return nil, huma.Error401Unauthorized("refresh token required")
	}

	secret := srv.jwtSecret()
	claims, err := auth.ParseRefreshToken(input.RefreshToken, secret, srv.jwtPreviousSecretBytes())
	if err != nil {
		return nil, huma.Error401Unauthorized("invalid or expired refresh token")
	}

	stored, err := srv.store.GetRefreshToken(ctx, claims.JTI)
	if err != nil {
		slog.ErrorContext(ctx, "refresh: get token", "error", err)
		return nil, huma.Error500InternalServerError("internal error")
	}
	if stored == nil {
		return nil, huma.Error401Unauthorized("unknown refresh token")
	}

	if stored.UsedAt.Valid {
		return srv.refreshUsedToken(ctx, stored, secret)
	}

	// Normal path: token not yet used.
	user, err := srv.store.GetUserByID(ctx, stored.UserID)
	if err != nil || user == nil {
		slog.ErrorContext(ctx, "refresh: get user", "error", err)
		return nil, huma.Error500InternalServerError("internal error")
	}
	if user.DisabledAt.Valid {
		return nil, srv.refuseDisabledRefresh(ctx, user)
	}
	// Version check detects logout-all and password changes.
	if int(user.TokenVersion) != int(stored.TokenVersion) {
		return nil, huma.Error401Unauthorized("session invalidated")
	}
	// The session is valid: later records of this request name its user.
	ctx = logpkg.Enrich(ctx, "user_id", user.ID)

	out, consumed, err := srv.issueRefreshPair(ctx, user, stored.Jti, secret)
	if err != nil || consumed {
		return out, err
	}

	// Another request consumed the token after this one read it as unused: the
	// request is a reuse of a used token, decided on the row as it is now.
	stored, err = srv.store.GetRefreshToken(ctx, claims.JTI)
	if err != nil {
		slog.ErrorContext(ctx, "refresh: re-read consumed token", "error", err)
		return nil, huma.Error500InternalServerError("internal error")
	}
	if stored == nil {
		return nil, huma.Error401Unauthorized("unknown refresh token")
	}
	if !stored.UsedAt.Valid {
		slog.ErrorContext(ctx, "refresh: token reported not consumable is stored as unused")
		return nil, huma.Error500InternalServerError("internal error")
	}
	return srv.refreshUsedToken(ctx, stored, secret)
}

// refreshUsedToken handles a presented token that was already used. Inside the
// 30-second grace window it re-signs the token's replacement without consuming it,
// and answers 401 when the replacement is not usable: there is none, it is already
// used, its token_version does not match the user's, or the account is disabled.
// After the window, the reuse
// is treated as theft and every session of the user is revoked.
func (srv *Server) refreshUsedToken(ctx context.Context, stored *generated.RefreshToken, secret []byte) (*refreshOutput, error) {
	if time.Since(stored.UsedAt.Time) <= gracePeriod {
		// Grace window: concurrent-tab scenario — re-sign the replacement.
		return srv.refreshGrace(ctx, stored, secret)
	}
	// Outside grace window: token reuse without grace → treat as theft.
	if _, incrErr := srv.store.IncrementTokenVersion(ctx, stored.UserID); incrErr != nil {
		slog.ErrorContext(ctx, "refresh: increment token version on theft", "error", incrErr)
	}
	if srv.eventWriter != nil {
		srv.eventWriter.Write(ctx, secure.Event{
			Type:     secure.EventAuthTokenReuseDetected,
			Severity: secure.SeverityCritical,
			ActorIP:  clientIP(ctx),
			UserID:   &stored.UserID,
		})
	}
	return nil, huma.Error401Unauthorized("refresh token already used")
}

// refreshGrace handles a used token presented within the 30-second grace window. If
// orig's replacement exists, is unused and matches the token_version of an
// enabled user, it
// returns a fresh access token and a refresh token re-signed for the replacement,
// with the replacement's stored expiry. It consumes no refresh token and stores
// no refresh token row.
func (srv *Server) refreshGrace(ctx context.Context, orig *generated.RefreshToken, secret []byte) (*refreshOutput, error) {
	if !orig.ReplacedByJti.Valid {
		return nil, huma.Error401Unauthorized("refresh token invalid")
	}
	tokenB, err := srv.store.GetRefreshToken(ctx, orig.ReplacedByJti.UUID)
	if err != nil {
		slog.ErrorContext(ctx, "refresh grace: get replacement", "error", err)
		return nil, huma.Error500InternalServerError("internal error")
	}
	if tokenB == nil || tokenB.UsedAt.Valid {
		return nil, huma.Error401Unauthorized("refresh token invalid")
	}
	user, err := srv.store.GetUserByID(ctx, tokenB.UserID)
	if err != nil || user == nil {
		slog.ErrorContext(ctx, "refresh grace: get user", "error", err)
		return nil, huma.Error500InternalServerError("internal error")
	}
	if user.DisabledAt.Valid {
		return nil, srv.refuseDisabledRefresh(ctx, user)
	}
	if int(user.TokenVersion) != int(tokenB.TokenVersion) {
		return nil, huma.Error401Unauthorized("session invalidated")
	}
	// The session is valid: later records of this request name its user.
	ctx = logpkg.Enrich(ctx, "user_id", user.ID)
	// Re-sign token B without consuming it or storing a row: every tab that presents
	// orig inside the window gets a cookie for the same live token B, whichever
	// response its browser keeps in the shared cookie jar.
	cookies, err := srv.signRefreshCookies(ctx, user, tokenB.Jti, tokenB.ExpiresAt, secret)
	if err != nil {
		return nil, err
	}
	return &refreshOutput{SetCookie: cookies}, nil
}

// refuseDisabledRefresh records a refresh attempted for a disabled account as a
// failed sign-in, as loginHandler does for a disabled account's password, and
// returns the 401 to answer with. The caller issues and consumes nothing.
func (srv *Server) refuseDisabledRefresh(ctx context.Context, user *generated.User) error {
	if srv.eventWriter != nil {
		srv.eventWriter.Write(ctx, secure.Event{
			Type:       secure.EventAuthLoginFailed,
			Severity:   secure.SeverityWarning,
			ActorIP:    clientIP(ctx),
			ActorEmail: user.Email,
			UserID:     &user.ID,
			Details:    map[string]any{"reason": "account disabled", "method": "refresh"},
		})
	}
	return huma.Error401Unauthorized("session invalidated")
}

// issueRefreshPair signs a new access + refresh JWT pair, then consumes oldJTI: it
// stores the new refresh token and marks oldJTI used by it, in one transaction.
// consumed is false, with no output and no error, when oldJTI was already used or
// does not exist; nothing was stored and the caller must not issue cookies. Any
// error answers 500, so a token whose consume was not confirmed is never handed out.
func (srv *Server) issueRefreshPair(ctx context.Context, user *generated.User, oldJTI uuid.UUID, secret []byte) (out *refreshOutput, consumed bool, err error) {
	newJTI := uuid.New()
	expiresAt := time.Now().Add(refreshTokenTTL)
	cookies, err := srv.signRefreshCookies(ctx, user, newJTI, expiresAt, secret)
	if err != nil {
		return nil, false, err
	}
	consumed, err = srv.store.ConsumeRefreshToken(ctx, oldJTI, newJTI, user.ID, int(user.TokenVersion), expiresAt)
	if err != nil {
		slog.ErrorContext(ctx, "refresh: consume old token", "error", err)
		return nil, false, huma.Error500InternalServerError("internal error")
	}
	if !consumed {
		return nil, false, nil
	}
	return &refreshOutput{SetCookie: cookies}, true, nil
}

// signRefreshCookies signs a fresh access token for user and a refresh token for
// the refresh token row jti, expiring at expiresAt, and returns them as auth
// cookies. A signing failure is logged and answers 500.
func (srv *Server) signRefreshCookies(ctx context.Context, user *generated.User, jti uuid.UUID, expiresAt time.Time, secret []byte) ([]string, error) {
	accessToken, err := auth.IssueAccessToken(secret, user.ID, int(user.TokenVersion), accessTokenTTL)
	if err != nil {
		slog.ErrorContext(ctx, "refresh: issue access token", "error", err)
		return nil, huma.Error500InternalServerError("internal error")
	}
	refreshToken, err := auth.IssueRefreshTokenUntil(secret, user.ID, int(user.TokenVersion), jti, expiresAt)
	if err != nil {
		slog.ErrorContext(ctx, "refresh: issue refresh token", "error", err)
		return nil, huma.Error500InternalServerError("internal error")
	}
	return authCookies(accessToken, refreshToken, srv.cfg.CookieSecure), nil
}

// ── Logout ────────────────────────────────────────────────────────────────────

// logoutInput reads the refresh_token cookie for invalidation.
type logoutInput struct {
	RefreshToken string `cookie:"refresh_token" doc:"Refresh token cookie"`
}

// logoutOutput clears auth cookies.
type logoutOutput struct {
	SetCookie []string `header:"Set-Cookie"`
}

// logoutHandler handles POST /api/v1/auth/logout.
// Marks the refresh token as used (no replacement) and clears auth cookies.
func (srv *Server) logoutHandler(ctx context.Context, input *logoutInput) (*logoutOutput, error) {
	if input.RefreshToken != "" {
		claims, err := auth.ParseRefreshToken(input.RefreshToken, srv.jwtSecret(), srv.jwtPreviousSecretBytes())
		if err == nil {
			// Mark the token used with itself as the "replacement" to close the chain.
			if err := srv.store.MarkRefreshTokenUsed(ctx, claims.JTI, claims.JTI); err != nil {
				slog.WarnContext(ctx, "logout: mark token used", "error", err)
				// Non-fatal — cookies are cleared regardless.
			}
		}
	}
	return &logoutOutput{SetCookie: append(
		clearAuthCookies(srv.cfg.CookieSecure),
		clearSignInCookies(srv.cfg.CookieSecure)...,
	)}, nil
}

// ── Me ────────────────────────────────────────────────────────────────────────

// meInput reads the access_token cookie for authentication.
type meInput struct {
	AccessToken string `cookie:"access_token" doc:"Access token cookie"`
}

// orgEntry is an org membership summary in the /auth/me response.
type orgEntry struct {
	OrgID     string `json:"org_id"`
	Name      string `json:"name"`
	Role      string `json:"role"`
	Suspended bool   `json:"suspended" doc:"True when a site admin has suspended the org; requests in it get 403 with problem type urn:cvert:error:org_suspended"`
}

// meOutput is the response body for GET /auth/me.
type meOutput struct {
	Body struct {
		UserID             string     `json:"user_id"`
		Email              string     `json:"email"`
		DisplayName        string     `json:"display_name"`
		IsSiteAdmin        bool       `json:"is_site_admin"`
		ForcePasswordReset bool       `json:"force_password_reset"`
		HasPassword        bool       `json:"has_password" doc:"False for accounts that sign in only through an external identity provider"`
		Orgs               []orgEntry `json:"orgs"`
	}
}

// meHandler handles GET /api/v1/auth/me.
func (srv *Server) meHandler(ctx context.Context, input *meInput) (*meOutput, error) {
	if input.AccessToken == "" {
		return nil, huma.Error401Unauthorized("authentication required")
	}
	// A token whose account is disabled or at another token_version is
	// refused like an invalid token.
	ctx, claims, ok := srv.activeAccessToken(ctx, input.AccessToken)
	if !ok {
		return nil, huma.Error401Unauthorized("invalid or expired access token")
	}

	user, err := srv.store.GetUserByID(ctx, claims.UserID)
	if err != nil || user == nil {
		slog.ErrorContext(ctx, "me: get user", "error", err)
		return nil, huma.Error500InternalServerError("internal error")
	}

	orgRows, err := srv.store.ListUserOrgs(ctx, user.ID)
	if err != nil {
		slog.ErrorContext(ctx, "me: list orgs", "error", err)
		return nil, huma.Error500InternalServerError("internal error")
	}

	isSiteAdmin, err := srv.store.IsSiteAdmin(ctx, user.ID)
	if err != nil {
		slog.ErrorContext(ctx, "me: check site admin", "error", err)
		return nil, huma.Error500InternalServerError("internal error")
	}

	out := &meOutput{}
	out.Body.UserID = user.ID.String()
	out.Body.Email = user.Email
	out.Body.DisplayName = user.DisplayName
	out.Body.IsSiteAdmin = isSiteAdmin
	out.Body.ForcePasswordReset = user.ForcePasswordReset
	out.Body.HasPassword = user.PasswordHash.Valid
	out.Body.Orgs = make([]orgEntry, 0, len(orgRows))
	for _, row := range orgRows {
		out.Body.Orgs = append(out.Body.Orgs, orgEntry{
			OrgID:     row.OrgID.String(),
			Name:      row.Name,
			Role:      row.Role,
			Suspended: row.OrgSuspended,
		})
	}
	return out, nil
}

// ── Change password ───────────────────────────────────────────────────────────

// changePasswordInput reads the access token or pending token cookie and the
// password change body. In restricted session mode (force_password_reset via
// pending token), current_password is optional.
type changePasswordInput struct {
	AccessToken     string `cookie:"access_token"       doc:"Access token cookie"`
	MFAPendingToken string `cookie:"mfa_pending_token"   doc:"Pending token cookie (restricted session)"`
	Body            struct {
		CurrentPassword *string `json:"current_password,omitempty" maxLength:"1024" doc:"Current password (required in normal mode, optional in restricted mode)"`
		NewPassword     string  `json:"new_password"               minLength:"16" maxLength:"1024" doc:"New password (min 16 characters)"`
	}
}

// changePasswordOutput returns tokens when completing a restricted session.
type changePasswordOutput struct {
	SetCookie []string `header:"Set-Cookie"`
	Body      struct {
		Pending []string `json:"pending,omitempty" doc:"Remaining pending items (if any)"`
	}
}

// changePasswordHandler handles POST /api/v1/auth/change-password.
// Supports two modes:
//   - Normal: access_token + current_password → verify old password, set new one.
//   - Restricted: mfa_pending_token whose first pending item is "password_reset" → skip current_password
//     (password may be compromised). Issues full tokens or reissues pending token.
func (srv *Server) changePasswordHandler(ctx context.Context, input *changePasswordInput) (*changePasswordOutput, error) {
	var (
		userID        uuid.UUID
		user          *generated.User
		pendingClaims *auth.PendingClaims
		isRestricted  bool
		err           error
	)

	// Resolve auth context: access token or pending token whose next step is
	// "password_reset". Earlier steps (mfa_challenge) must be cleared first so
	// a password-only holder cannot change the password before proving MFA.
	if input.AccessToken != "" {
		// A token whose account is disabled or at another token_version
		// counts as no token.
		if userCtx, claims, ok := srv.activeAccessToken(ctx, input.AccessToken); ok {
			ctx = userCtx
			userID = claims.UserID
		}
	}
	if userID == uuid.Nil && input.MFAPendingToken != "" {
		claims, parseErr := srv.validatePendingToken(input.MFAPendingToken, "password_reset")
		if parseErr != nil {
			return nil, typedProblem(http.StatusUnauthorized, problemTypePendingSessionInvalid,
				"invalid or expired pending token")
		}
		// Refuse a stale pending token or a disabled account.
		ctx, user, err = srv.pendingSessionUser(ctx, claims)
		if err != nil {
			return nil, err
		}
		userID = claims.UserID
		pendingClaims = claims
		isRestricted = true
	}
	if userID == uuid.Nil {
		return nil, huma.Error401Unauthorized("authentication required")
	}

	// Access-token mode: the pending-token mode has already loaded the user.
	if user == nil {
		user, err = srv.store.GetUserByID(ctx, userID)
		if err != nil || user == nil {
			slog.ErrorContext(ctx, "change-password: get user", "error", err)
			return nil, huma.Error500InternalServerError("internal error")
		}
	}
	if !user.PasswordHash.Valid {
		return nil, huma.Error400BadRequest("account uses OAuth authentication — password change not supported")
	}

	// In normal mode, verify current password. In restricted mode, skip — the
	// password may be compromised (admin forced reset).
	if !isRestricted {
		if input.Body.CurrentPassword == nil || *input.Body.CurrentPassword == "" {
			return nil, huma.Error422UnprocessableEntity("current_password is required")
		}
		if !srv.acquireArgon2() {
			return nil, huma.Error503ServiceUnavailable("server busy, please retry")
		}
		var ok bool
		func() {
			defer srv.releaseArgon2()
			ok, err = auth.VerifyPassword(*input.Body.CurrentPassword, user.PasswordHash.String)
		}()
		if err != nil {
			slog.ErrorContext(ctx, "change-password: verify", "error", err)
			return nil, huma.Error500InternalServerError("internal error")
		}
		if !ok {
			return nil, typedProblem(http.StatusUnauthorized, problemTypeInvalidPassword, "current password incorrect")
		}
	}

	// Hash the new password.
	if !srv.acquireArgon2() {
		return nil, huma.Error503ServiceUnavailable("server busy, please retry")
	}
	var newHash string
	func() {
		defer srv.releaseArgon2()
		newHash, err = auth.HashPassword(input.Body.NewPassword)
	}()
	if err != nil {
		slog.ErrorContext(ctx, "change-password: hash", "error", err)
		return nil, huma.Error500InternalServerError("internal error")
	}

	// UpdatePasswordHash also increments token_version, invalidating all refresh tokens.
	if err := srv.store.UpdatePasswordHash(ctx, user.ID, newHash, 1); err != nil {
		slog.ErrorContext(ctx, "change-password: update hash", "error", err)
		return nil, huma.Error500InternalServerError("internal error")
	}

	// Clear force_password_reset if it was set.
	if err := srv.store.ClearForcePasswordReset(ctx, user.ID); err != nil {
		slog.ErrorContext(ctx, "change-password: clear force reset", "error", err)
		// Non-fatal — password is already changed.
	}

	// Delete remember-device tokens (password change invalidates them).
	if err := srv.store.DeleteRememberDeviceTokens(ctx, user.ID); err != nil {
		slog.WarnContext(ctx, "change-password: delete device tokens", "error", err)
	}

	if srv.eventWriter != nil {
		method := "change_password"
		if isRestricted {
			method = "forced_reset"
		}
		srv.eventWriter.Write(ctx, secure.Event{
			Type:       secure.EventAuthPasswordChanged,
			Severity:   secure.SeverityInfo,
			ActorIP:    clientIP(ctx),
			ActorEmail: user.Email,
			UserID:     &user.ID,
			Details:    map[string]any{"method": method},
		})
		if isRestricted {
			srv.eventWriter.Write(ctx, secure.Event{
				Type:     secure.EventAuthPasswordResetForcedCompleted,
				Severity: secure.SeverityInfo,
				ActorIP:  clientIP(ctx),
				UserID:   &user.ID,
			})
		}
	}

	out := &changePasswordOutput{}

	// In restricted session, progress the pending token.
	if isRestricted && pendingClaims != nil {
		remaining := removePendingItem(pendingClaims.Pending, "password_reset")
		if len(remaining) > 0 {
			// Re-read user to get the incremented token_version.
			freshUser, ruErr := srv.store.GetUserByID(ctx, userID)
			if ruErr != nil || freshUser == nil {
				slog.ErrorContext(ctx, "change-password: re-read user for tv", "error", ruErr)
				return nil, huma.Error500InternalServerError("internal error")
			}
			token, ptErr := auth.IssuePendingToken(
				srv.jwtSecret(), userID, int(freshUser.TokenVersion),
				remaining, nil, pendingClaims.Reasons, srv.cfg.MFAPendingTokenTTL,
			)
			if ptErr != nil {
				slog.ErrorContext(ctx, "change-password: reissue pending token", "error", ptErr)
				return nil, huma.Error500InternalServerError("internal error")
			}
			out.Body.Pending = remaining
			out.SetCookie = pendingTokenCookies(token, srv.cfg.CookieSecure, srv.cfg.MFAPendingTokenTTL)
			return out, nil
		}

		// All pending items cleared — re-read user (token_version was incremented).
		user, err = srv.store.GetUserByID(ctx, userID)
		if err != nil || user == nil {
			slog.ErrorContext(ctx, "change-password: re-read user", "error", err)
			return nil, huma.Error500InternalServerError("internal error")
		}
		cookies, tokErr := srv.issueFullAuthTokens(ctx, user)
		if tokErr != nil {
			return nil, tokErr
		}
		out.SetCookie = cookies
	}

	return out, nil
}

// ── Invitations (public + authenticated) ──────────────────────────────────────

// getInvitationInput reads the token path parameter.
type getInvitationInput struct {
	Token string `path:"token" doc:"Invitation token"`
}

// getInvitationOutput is the response for GET /auth/invitations/{token}.
// Returns org name, role, and expiry. Does NOT expose org_id or email.
type getInvitationOutput struct {
	Body struct {
		OrgName   string `json:"org_name"`
		Role      string `json:"role"`
		ExpiresAt string `json:"expires_at"`
	}
}

// getInvitationHandler handles GET /api/v1/auth/invitations/{token}.
// Public endpoint — no authentication required.
func (srv *Server) getInvitationHandler(ctx context.Context, input *getInvitationInput) (*getInvitationOutput, error) {
	inv, err := srv.store.GetInvitationByToken(ctx, input.Token)
	if err != nil {
		slog.ErrorContext(ctx, "get invitation", "error", err)
		return nil, huma.Error500InternalServerError("internal error")
	}
	if inv == nil {
		return nil, huma.Error404NotFound("invitation not found")
	}
	if time.Now().After(inv.ExpiresAt) || inv.AcceptedAt.Valid {
		return nil, huma.NewError(http.StatusGone, "invitation has expired or has already been used")
	}

	org, err := srv.store.GetOrgByID(ctx, inv.OrgID)
	if err != nil || org == nil {
		slog.ErrorContext(ctx, "get invitation org", "error", err)
		return nil, huma.Error500InternalServerError("internal error")
	}

	out := &getInvitationOutput{}
	out.Body.OrgName = org.Name
	out.Body.Role = inv.Role
	out.Body.ExpiresAt = inv.ExpiresAt.Format(time.RFC3339)
	return out, nil
}

// acceptInvitationInput reads the token path parameter and access_token cookie.
type acceptInvitationInput struct {
	Token       string `path:"token"        doc:"Invitation token"`
	AccessToken string `cookie:"access_token" doc:"Access token cookie"`
}

// acceptInvitationOutput has no body — 200 on success.
type acceptInvitationOutput struct{}

// acceptInvitationHandler handles POST /api/v1/auth/invitations/{token}/accept.
// Requires authentication. Idempotent — if the caller is already a member, returns 200.
func (srv *Server) acceptInvitationHandler(ctx context.Context, input *acceptInvitationInput) (*acceptInvitationOutput, error) {
	if input.AccessToken == "" {
		return nil, huma.Error401Unauthorized("authentication required")
	}
	// A token whose account is disabled or at another token_version is
	// refused like an invalid token.
	ctx, claims, ok := srv.activeAccessToken(ctx, input.AccessToken)
	if !ok {
		return nil, huma.Error401Unauthorized("invalid or expired access token")
	}

	inv, err := srv.store.GetInvitationByToken(ctx, input.Token)
	if err != nil {
		slog.ErrorContext(ctx, "accept invitation: get", "error", err)
		return nil, huma.Error500InternalServerError("internal error")
	}
	if inv == nil {
		return nil, huma.Error404NotFound("invitation not found")
	}
	if time.Now().After(inv.ExpiresAt) {
		return nil, huma.NewError(http.StatusGone, "invitation has expired")
	}

	// Verify the accepting user's email matches the invitation's target email.
	user, err := srv.store.GetUserByID(ctx, claims.UserID)
	if err != nil || user == nil {
		slog.ErrorContext(ctx, "accept invitation: get user", "error", err)
		return nil, huma.Error500InternalServerError("internal error")
	}
	if !strings.EqualFold(user.Email, inv.Email) {
		return nil, huma.Error403Forbidden("invitation was sent to a different email address")
	}

	// Idempotency: if the caller is already a member, return success immediately,
	// unless the org is suspended, which refuses acceptance for members too.
	member, err := srv.store.GetOrgMemberRoleAndStatus(ctx, inv.OrgID, claims.UserID)
	if err != nil {
		slog.ErrorContext(ctx, "accept invitation: check membership", "error", err)
		return nil, huma.Error500InternalServerError("internal error")
	}
	if member != nil {
		if member.OrgSuspended {
			return nil, typedProblem(http.StatusForbidden, problemTypeOrgSuspended, orgSuspendedDetail)
		}
		return &acceptInvitationOutput{}, nil
	}

	// Invitation already accepted by someone else.
	if inv.AcceptedAt.Valid {
		return nil, huma.NewError(http.StatusGone, "invitation has already been used")
	}

	if err := srv.store.AcceptOrgInvitation(ctx, inv.OrgID, claims.UserID, inv.Role, inv.ID); err != nil {
		if errors.Is(err, store.ErrOrgSuspended) {
			return nil, typedProblem(http.StatusForbidden, problemTypeOrgSuspended, orgSuspendedDetail)
		}
		slog.ErrorContext(ctx, "accept invitation: accept", "error", err)
		return nil, huma.Error500InternalServerError("internal error")
	}

	// Auto-verify email — the invitation proves the user controls this email address.
	if !user.EmailVerified {
		if err := srv.store.SetEmailVerified(ctx, claims.UserID); err != nil {
			slog.ErrorContext(ctx, "accept invitation: set email verified", "error", err)
			// Non-fatal — membership is already created.
		}
	}

	if srv.auditWriter != nil {
		srv.auditWriter.Log(ctx, audit.Entry{
			OrgID:      inv.OrgID,
			ActorID:    &claims.UserID,
			ActorEmail: user.Email,
			Action:     "create",
			EntityType: "member",
			EntityID:   claims.UserID.String(),
			EntityName: user.DisplayName,
			Success:    true,
			NewState:   map[string]any{"role": inv.Role},
		})
	}

	return &acceptInvitationOutput{}, nil
}

// ── Auth providers ────────────────────────────────────────────────────────────

// authProvidersOutput is the response body for GET /auth/providers.
type authProvidersOutput struct {
	Body struct {
		GitHub           bool   `json:"github"`
		Google           bool   `json:"google"`
		RegistrationMode string `json:"registration_mode"`
	}
}

// authProvidersHandler handles GET /api/v1/auth/providers.
// Returns which OAuth providers are configured so the frontend can
// conditionally render login buttons.
func (srv *Server) authProvidersHandler(_ context.Context, _ *struct{}) (*authProvidersOutput, error) {
	out := &authProvidersOutput{}
	out.Body.GitHub = srv.ghOAuth != nil
	out.Body.Google = srv.googleOIDC != nil
	out.Body.RegistrationMode = srv.cfg.RegistrationMode
	return out, nil
}

// ── Route registration ────────────────────────────────────────────────────────

// registerAuthRoutes registers all auth-related routes on the huma API.
func registerAuthRoutes(api huma.API, srv *Server) {
	huma.Register(api, huma.Operation{
		OperationID:   "register",
		Method:        http.MethodPost,
		Path:          "/auth/register",
		Tags:          []string{"auth"},
		Summary:       "Register a new user account",
		DefaultStatus: http.StatusCreated,
	}, srv.registerHandler)

	huma.Register(api, huma.Operation{
		OperationID:   "login",
		Method:        http.MethodPost,
		Path:          "/auth/login",
		Tags:          []string{"auth"},
		Summary:       "Log in and receive auth cookies",
		DefaultStatus: http.StatusOK,
	}, srv.loginHandler)

	huma.Register(api, huma.Operation{
		OperationID:   "auth-sign-in-state",
		Method:        http.MethodGet,
		Path:          "/auth/sign-in-state",
		Tags:          []string{"auth"},
		Summary:       "Get the remaining steps and email of the pending sign-in",
		DefaultStatus: http.StatusOK,
	}, srv.signInStateHandler)

	huma.Register(api, huma.Operation{
		OperationID:   "refresh-token",
		Method:        http.MethodPost,
		Path:          "/auth/refresh",
		Tags:          []string{"auth"},
		Summary:       "Rotate the refresh token and issue a new access token",
		DefaultStatus: http.StatusOK,
	}, srv.refreshHandler)

	huma.Register(api, huma.Operation{
		OperationID:   "logout",
		Method:        http.MethodPost,
		Path:          "/auth/logout",
		Tags:          []string{"auth"},
		Summary:       "Log out and clear auth cookies",
		DefaultStatus: http.StatusOK,
	}, srv.logoutHandler)

	huma.Register(api, huma.Operation{
		OperationID: "get-me",
		Method:      http.MethodGet,
		Path:        "/auth/me",
		Tags:        []string{"auth"},
		Summary:     "Get the current user's profile and org memberships",
	}, srv.meHandler)

	huma.Register(api, huma.Operation{
		OperationID:   "change-password",
		Method:        http.MethodPost,
		Path:          "/auth/change-password",
		Tags:          []string{"auth"},
		Summary:       "Change the authenticated user's password",
		DefaultStatus: http.StatusOK,
	}, srv.changePasswordHandler)

	huma.Register(api, huma.Operation{
		OperationID: "get-invitation",
		Method:      http.MethodGet,
		Path:        "/auth/invitations/{token}",
		Tags:        []string{"auth"},
		Summary:     "Get invitation details (public)",
	}, srv.getInvitationHandler)

	huma.Register(api, huma.Operation{
		OperationID:   "accept-invitation",
		Method:        http.MethodPost,
		Path:          "/auth/invitations/{token}/accept",
		Tags:          []string{"auth"},
		Summary:       "Accept an invitation and join the org",
		DefaultStatus: http.StatusOK,
	}, srv.acceptInvitationHandler)

	huma.Register(api, huma.Operation{
		OperationID: "get-auth-providers",
		Method:      http.MethodGet,
		Path:        "/auth/providers",
		Tags:        []string{"auth"},
		Summary:     "List configured auth providers and registration mode",
	}, srv.authProvidersHandler)

	// Password reset — public, no auth required.
	huma.Register(api, huma.Operation{
		OperationID:   "forgot-password",
		Method:        http.MethodPost,
		Path:          "/auth/forgot-password",
		Tags:          []string{"auth"},
		Summary:       "Request a password reset email",
		DefaultStatus: http.StatusOK,
	}, srv.forgotPasswordHandler)

	huma.Register(api, huma.Operation{
		OperationID:   "reset-password",
		Method:        http.MethodPost,
		Path:          "/auth/reset-password",
		Tags:          []string{"auth"},
		Summary:       "Reset password using a reset token",
		DefaultStatus: http.StatusOK,
	}, srv.resetPasswordHandler)

	// Email verification — verify-email is public, resend-verification requires auth.
	huma.Register(api, huma.Operation{
		OperationID:   "verify-email",
		Method:        http.MethodPost,
		Path:          "/auth/verify-email",
		Tags:          []string{"auth"},
		Summary:       "Verify email address using a verification token",
		DefaultStatus: http.StatusOK,
	}, srv.verifyEmailHandler)

	huma.Register(api, huma.Operation{
		OperationID:   "resend-verification",
		Method:        http.MethodPost,
		Path:          "/auth/resend-verification",
		Tags:          []string{"auth"},
		Summary:       "Resend email verification (requires authentication)",
		DefaultStatus: http.StatusOK,
	}, srv.resendVerificationHandler)
}
