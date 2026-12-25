// ABOUTME: HTTP handlers for email verification: verify-email and resend-verification.
// ABOUTME: verify-email is public; resend-verification requires authentication.
package api

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log/slog"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/notify"
	"github.com/scarson/cvert-ops/internal/store"
)

// ── Verify Email ──────────────────────────────────────────────────────────────

// verifyEmailInput is the request body for POST /auth/verify-email.
type verifyEmailInput struct {
	Body struct {
		Token string `json:"token" minLength:"1" maxLength:"128" doc:"Email verification token (hex-encoded)"`
	}
}

// verifyEmailOutput returns a success message.
type verifyEmailOutput struct {
	Body struct {
		Message string `json:"message"`
	}
}

// verifyEmailHandler handles POST /api/v1/auth/verify-email.
func (srv *Server) verifyEmailHandler(ctx context.Context, input *verifyEmailInput) (*verifyEmailOutput, error) {
	if err := srv.checkAuthRateLimit(ctx); err != nil {
		return nil, err
	}

	// Decode and hash the token.
	tokenBytes, decodeErr := hex.DecodeString(input.Body.Token)
	if decodeErr != nil || len(tokenBytes) != 32 {
		return nil, huma.Error400BadRequest("invalid or expired verification token")
	}
	tokenHash := sha256.Sum256(tokenBytes)

	verified, err := srv.store.VerifyEmail(ctx, tokenHash[:])
	if err != nil {
		slog.ErrorContext(ctx, "verify-email: use token", "error", err)
		return nil, huma.Error500InternalServerError("internal error")
	}
	if !verified {
		return nil, huma.Error400BadRequest("invalid or expired verification token")
	}

	return &verifyEmailOutput{Body: struct {
		Message string `json:"message"`
	}{Message: "Email verified successfully."}}, nil
}

// ── Resend Verification ───────────────────────────────────────────────────────

// resendVerificationInput requires authentication via access_token cookie.
type resendVerificationInput struct {
	AccessToken string `cookie:"access_token" doc:"Access token cookie"`
}

// resendVerificationOutput returns a generic message.
type resendVerificationOutput struct {
	Body struct {
		Message string `json:"message"`
	}
}

// resendVerificationHandler handles POST /api/v1/auth/resend-verification.
// Requires authentication. Sends a verification email to the current user, or answers 503
// when no mail server is configured.
func (srv *Server) resendVerificationHandler(ctx context.Context, input *resendVerificationInput) (*resendVerificationOutput, error) {
	if err := srv.checkAuthRateLimit(ctx); err != nil {
		return nil, err
	}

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
		slog.ErrorContext(ctx, "resend-verification: lookup user", "error", err)
		return nil, huma.Error500InternalServerError("internal error")
	}

	// If already verified, return success without sending.
	if user.EmailVerified {
		return &resendVerificationOutput{Body: struct {
			Message string `json:"message"`
		}{Message: "Email already verified."}}, nil
	}

	if err := srv.requireMailServer(); err != nil {
		return nil, err
	}

	// Generate and send a verification email. Excess requests get 429.
	// Return the error to the caller — this endpoint is authenticated, so neither distinct
	// status codes nor timing reveal which addresses have an account.
	err = srv.sendVerificationEmail(ctx, user.ID, srv.cfg.EmailVerificationMaxPerHour)
	var limit *store.MailLimitError
	if errors.As(err, &limit) {
		return nil, tooManyRequestsError("too many verification requests, please try again later", limit.RetryAfter)
	}
	if err != nil {
		slog.ErrorContext(ctx, "resend-verification: send email", "error", err)
		return nil, huma.Error500InternalServerError("failed to send verification email")
	}

	return &resendVerificationOutput{Body: struct {
		Message string `json:"message"`
	}{Message: "Verification email sent."}}, nil
}

// addressToMail returns the user's address. A link or code is stored before the address it is
// mailed to is read: a change of the address ends the ones stored before it, so one that still
// works is mailed to the address the account has.
func (srv *Server) addressToMail(ctx context.Context, userID uuid.UUID) (string, error) {
	user, err := srv.store.GetUserByID(ctx, userID)
	if err != nil {
		return "", err
	}
	if user == nil {
		return "", errors.New("user not found")
	}
	return user.Email, nil
}

// sendVerificationEmail generates a token, stores it, and sends a verification email.
// Used by both registration and the resend endpoint.
// If SMTP is not configured (SMTPHost is empty), the token is still created but no email is sent.
// If the user was sent maxPerHour or more in the last hour, it returns a store.MailLimitError.
func (srv *Server) sendVerificationEmail(ctx context.Context, userID uuid.UUID, maxPerHour int) error {
	tokenBytes := make([]byte, 32)
	if _, err := rand.Read(tokenBytes); err != nil {
		return err
	}
	tokenHex := hex.EncodeToString(tokenBytes)
	tokenHash := sha256.Sum256(tokenBytes)
	expiresAt := time.Now().Add(srv.cfg.EmailVerificationTokenTTL)

	if err := srv.store.CreateEmailVerificationToken(ctx, userID, tokenHash[:], expiresAt, maxPerHour); err != nil {
		return err
	}
	email, err := srv.addressToMail(ctx, userID)
	if err != nil {
		return err
	}

	smtpCfg := srv.smtpConfig()
	if smtpCfg.Host == "" {
		slog.WarnContext(ctx, "send-verification: SMTP not configured, skipping email", "email", email)
		return nil
	}

	// Build and send verification email.
	verifyURL := srv.cfg.ExternalURL + "/verify-email?token=" + tokenHex
	subject, htmlBody, textBody, renderErr := notify.RenderEmailVerification(notify.EmailVerificationData{
		Email:     email,
		VerifyURL: verifyURL,
		ExpiresIn: formatTTL(srv.cfg.EmailVerificationTokenTTL),
	})
	if renderErr != nil {
		slog.ErrorContext(ctx, "send-verification: render email", "error", renderErr)
		return renderErr
	}

	if emailErr := notify.EmailSend(ctx, smtpCfg, []string{email}, subject, htmlBody, textBody); emailErr != nil {
		slog.WarnContext(ctx, "send-verification: send email failed", "email", email, "error", emailErr)
		return emailErr
	}

	return nil
}
