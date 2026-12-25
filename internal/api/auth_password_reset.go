// ABOUTME: HTTP handlers for password reset: forgot-password and reset-password.
// ABOUTME: Public endpoints at /api/v1/auth/forgot-password and /api/v1/auth/reset-password.
package api

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/scarson/cvert-ops/internal/auth"
	"github.com/scarson/cvert-ops/internal/notify"
	"github.com/scarson/cvert-ops/internal/secure"
	"github.com/scarson/cvert-ops/internal/store"
	generated "github.com/scarson/cvert-ops/internal/store/generated"
)

// formatTTL converts a duration to a human-readable string for email templates.
func formatTTL(d time.Duration) string {
	if h := int(d.Hours()); h >= 24 && h%24 == 0 {
		days := h / 24
		if days == 1 {
			return "1 day"
		}
		return fmt.Sprintf("%d days", days)
	}
	if h := int(d.Hours()); h > 0 {
		if h == 1 {
			return "1 hour"
		}
		return fmt.Sprintf("%d hours", h)
	}
	m := int(d.Minutes())
	if m == 1 {
		return "1 minute"
	}
	return fmt.Sprintf("%d minutes", m)
}

// ── Forgot Password ────────────────────────────────────────────────────────────

// forgotPasswordInput is the request body for POST /auth/forgot-password.
type forgotPasswordInput struct {
	Body struct {
		Email string `json:"email" format:"email" maxLength:"254" doc:"Email address"`
	}
}

// forgotPasswordOutput always returns 200 regardless of whether the email exists.
type forgotPasswordOutput struct {
	Body struct {
		Message string `json:"message"`
	}
}

// forgotPasswordResponse is the constant response for all forgot-password outcomes.
// Every path (unknown user, rate-limited, success) returns this to prevent email enumeration.
const forgotPasswordResponse = "If an account with that email exists, a password reset link has been sent." //nolint:gosec // G101 false positive: user-facing response message, not a credential

// resetEmailTimeout bounds the background work of one reset email: storing its token and
// sending it.
const resetEmailTimeout = 30 * time.Second

// forgotPasswordHandler handles POST /api/v1/auth/forgot-password.
// Always returns 200 to prevent email enumeration. What only an address with an
// account needs, storing the token and sending the mail, happens after the answer.
func (srv *Server) forgotPasswordHandler(ctx context.Context, input *forgotPasswordInput) (*forgotPasswordOutput, error) {
	if err := srv.checkAuthRateLimit(ctx); err != nil {
		return nil, err
	}

	out := &forgotPasswordOutput{Body: struct {
		Message string `json:"message"`
	}{Message: forgotPasswordResponse}}

	// Fire regardless of whether the user exists (anti-enumeration).
	if srv.eventWriter != nil {
		srv.eventWriter.Write(ctx, secure.Event{
			Type:       secure.EventAuthPasswordResetReq,
			Severity:   secure.SeverityInfo,
			ActorIP:    clientIP(ctx),
			ActorEmail: input.Body.Email,
		})
	}

	user, err := srv.store.GetUserByEmail(ctx, input.Body.Email)
	if err != nil {
		// Return 200 even on DB error to preserve the anti-enumeration invariant.
		// A 500 here would reveal whether the code path reached the DB lookup
		// (which depends on the email format being valid).
		slog.ErrorContext(ctx, "forgot-password: lookup email", "error", err)
		return out, nil
	}

	// Unknown user, OAuth-only account or disabled account — return identical
	// 200. A disabled account gets no reset token: resetPasswordHandler would
	// refuse it.
	if user == nil || !user.PasswordHash.Valid || user.DisabledAt.Valid {
		return out, nil
	}

	// Store the token and deliver the email asynchronously so response time doesn't leak
	// user existence: the answer to an address with an account does not wait for the lock on
	// the user's row or for the mail server.
	// The background context has no cancellation: both must survive the HTTP response.
	srv.background.run(ctx, resetEmailTimeout, func(bgCtx context.Context) {
		srv.sendResetEmail(bgCtx, user)
	})
	return out, nil
}

// sendResetEmail stores a password reset token for the user and emails the link that holds
// it. It sends nothing to a user who was sent PASSWORD_RESET_MAX_PER_HOUR links in the last
// hour, or whose account was disabled meanwhile. It runs after the request was answered, so
// it only logs a failure.
func (srv *Server) sendResetEmail(ctx context.Context, user *generated.User) {
	// Generate 32-byte random token.
	tokenBytes := make([]byte, 32)
	if _, err := rand.Read(tokenBytes); err != nil {
		slog.ErrorContext(ctx, "forgot-password: generate token", "error", err)
		return
	}
	tokenHash := sha256.Sum256(tokenBytes)
	ttl := srv.cfg.PasswordResetTokenTTL

	err := srv.store.CreatePasswordResetToken(ctx, user.ID, tokenHash[:], time.Now().Add(ttl), srv.cfg.PasswordResetMaxPerHour)
	var limit *store.MailLimitError
	if errors.As(err, &limit) || errors.Is(err, store.ErrUserDisabled) {
		return
	}
	if err != nil {
		slog.ErrorContext(ctx, "forgot-password: create token", "error", err)
		return
	}
	email, err := srv.addressToMail(ctx, user.ID)
	if err != nil {
		slog.ErrorContext(ctx, "forgot-password: read address", "error", err)
		return
	}

	subject, htmlBody, textBody, err := notify.RenderPasswordReset(notify.PasswordResetData{
		Email:     email,
		ResetURL:  srv.cfg.ExternalURL + "/reset-password?token=" + hex.EncodeToString(tokenBytes),
		ExpiresIn: formatTTL(ttl),
	})
	if err != nil {
		slog.ErrorContext(ctx, "forgot-password: render email", "error", err)
		return
	}
	if err := notify.EmailSend(ctx, srv.smtpConfig(), []string{email}, subject, htmlBody, textBody); err != nil {
		slog.WarnContext(ctx, "forgot-password: send email failed", "email", email, "error", err)
	}
}

// ── Reset Password ─────────────────────────────────────────────────────────────

// resetPasswordInput is the request for POST /auth/reset-password: the body and
// the access cookie of any earlier session in the browser.
type resetPasswordInput struct {
	AccessToken string `cookie:"access_token" doc:"Access token cookie of an earlier session, which a reset that leaves an MFA step pending ends (optional)"`
	Body        struct {
		Token       string `json:"token"        minLength:"1"  maxLength:"128"  doc:"Password reset token (hex-encoded)"`
		NewPassword string `json:"new_password" minLength:"16" maxLength:"1024" doc:"New password (min 16 characters)"`
	}
}

// resetPasswordOutput returns MFA gating status after password reset.
type resetPasswordOutput struct {
	SetCookie []string `header:"Set-Cookie"`
	Body      struct {
		Pending []string `json:"pending"          doc:"Remaining auth steps (empty = no MFA required)"`
		Methods []string `json:"methods,omitempty" doc:"Available MFA methods (only when pending contains mfa_challenge)"`
	}
}

// resetPasswordHandler handles POST /api/v1/auth/reset-password.
func (srv *Server) resetPasswordHandler(ctx context.Context, input *resetPasswordInput) (*resetPasswordOutput, error) {
	if err := srv.checkAuthRateLimit(ctx); err != nil {
		return nil, err
	}

	// Decode and hash the token.
	tokenBytes, decodeErr := hex.DecodeString(input.Body.Token)
	if decodeErr != nil || len(tokenBytes) != 32 {
		return nil, huma.Error400BadRequest("invalid or expired reset token")
	}
	tokenHash := sha256.Sum256(tokenBytes)

	// Check the token before hashing, so an invalid one costs no password hash. The
	// token is consumed only with the password update below: a busy server (503)
	// leaves the link usable for the retry the response asks for.
	valid, err := srv.store.GetPasswordResetTokenByHash(ctx, tokenHash[:])
	if err != nil {
		slog.ErrorContext(ctx, "reset-password: look up token", "error", err)
		return nil, huma.Error500InternalServerError("internal error")
	}
	if valid == nil {
		return nil, huma.Error400BadRequest("invalid or expired reset token")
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
		slog.ErrorContext(ctx, "reset-password: hash password", "error", err)
		return nil, huma.Error500InternalServerError("internal error")
	}

	// Consume the token and update the password in one transaction, which also
	// increments token_version, invalidating all sessions, clears a forced password
	// reset, deletes the user's remember-device tokens and invalidates the user's
	// other reset tokens. A token another request used meanwhile is refused, and so
	// is a disabled account's, like an invalid one: no password is set and no
	// pending sign-in is issued.
	tok, tokenVersion, err := srv.store.ResetPassword(ctx, tokenHash[:], newHash, 1)
	if err != nil {
		slog.ErrorContext(ctx, "reset-password: set password", "error", err)
		return nil, huma.Error500InternalServerError("internal error")
	}
	if tok == nil {
		return nil, huma.Error400BadRequest("invalid or expired reset token")
	}

	if srv.eventWriter != nil {
		srv.eventWriter.Write(ctx, secure.Event{
			Type:     secure.EventAuthPasswordChanged,
			Severity: secure.SeverityInfo,
			ActorIP:  clientIP(ctx),
			UserID:   &tok.UserID,
			Details:  map[string]any{"method": "password_reset"},
		})
	}

	// ── MFA gating (mirrors login handler logic) ─────────────────────
	var pending []string
	var methods []string

	hasMFA, err := srv.store.UserHasMFACredentials(ctx, tok.UserID)
	if err != nil {
		slog.ErrorContext(ctx, "reset-password: check MFA credentials", "error", err)
		return nil, huma.Error500InternalServerError("internal error")
	}

	if hasMFA {
		pending = append(pending, "mfa_challenge")
		creds, credErr := srv.store.GetMFACredentialsByUserID(ctx, tok.UserID)
		if credErr != nil {
			slog.ErrorContext(ctx, "reset-password: get MFA methods", "error", credErr)
			return nil, huma.Error500InternalServerError("internal error")
		}
		for _, c := range creds {
			methods = append(methods, c.Method)
		}
	} else {
		isSiteAdmin, saErr := srv.store.IsSiteAdmin(ctx, tok.UserID)
		if saErr != nil {
			slog.ErrorContext(ctx, "reset-password: check site admin", "error", saErr)
			return nil, huma.Error500InternalServerError("internal error")
		}
		mfaCfg := store.MFAConfig{
			RequiredSiteAdmins: srv.cfg.MFARequiredSiteAdmins,
			RequiredOrgOwners:  srv.cfg.MFARequiredOrgOwners,
		}
		required, mfaErr := srv.store.UserMFARequired(ctx, tok.UserID, isSiteAdmin, mfaCfg)
		if mfaErr != nil {
			slog.ErrorContext(ctx, "reset-password: check MFA mandate", "error", mfaErr)
			return nil, huma.Error500InternalServerError("internal error")
		}
		if required {
			pending = append(pending, "mfa_enrollment_required")
		}
	}

	out := &resetPasswordOutput{}
	out.Body.Pending = pending
	out.Body.Methods = methods

	if len(pending) > 0 {
		// The reset token is verified, so end the browser session the access
		// cookie names before issuing the pending token, as a pending sign-in
		// does: that session could otherwise renew its access cookie and send it
		// with this user's pending steps. The new password is already set and
		// the reset token consumed, so a retry cannot succeed. The earlier
		// session, possibly another account's, is still live and the SPA keeps
		// it loaded, so the 500 tells the user to sign out first and then sign
		// in with the new password.
		if err := srv.endSessionNamedByAccessCookie(ctx, input.AccessToken, "sign_in"); err != nil {
			slog.ErrorContext(ctx, "reset-password: end earlier session", "error", err)
			return nil, huma.Error500InternalServerError("Your password was changed. Sign out, then sign in with your new password.")
		}

		// Build MFA requirement reasons for the pending token claims.
		var reasons []auth.MFARequiredReason
		for _, p := range pending {
			if p == "mfa_challenge" || p == "mfa_enrollment_required" {
				reasons = srv.buildMFARequiredReasons(ctx, tok.UserID)
				break
			}
		}

		// The version is that of this reset, so the token is stale if another
		// password change has followed it.
		pendingToken, ptErr := auth.IssuePendingToken(
			srv.jwtSecret(), tok.UserID, int(tokenVersion),
			pending, methods, reasons, srv.cfg.MFAPendingTokenTTL,
		)
		if ptErr != nil {
			slog.ErrorContext(ctx, "reset-password: issue pending token", "error", ptErr)
			return nil, huma.Error500InternalServerError("internal error")
		}
		out.SetCookie = append(
			pendingTokenCookies(pendingToken, srv.cfg.CookieSecure, srv.cfg.MFAPendingTokenTTL),
			clearAuthCookies(srv.cfg.CookieSecure)...,
		)
	}

	return out, nil
}
