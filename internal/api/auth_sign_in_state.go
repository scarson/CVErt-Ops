// ABOUTME: GET /api/v1/auth/sign-in-state reports the steps left in a pending sign-in.
// ABOUTME: The SPA calls it after a provider redirect, because it cannot read the HttpOnly pending cookie.
package api

import (
	"context"
	"net/http"
)

type signInStateInput struct {
	MFAPendingToken string `cookie:"mfa_pending_token" doc:"Pending sign-in token set by sign-in when steps remain"`
}

type signInStateOutput struct {
	Body struct {
		Pending []string `json:"pending"           doc:"Remaining sign-in steps, in the order they must be completed"`
		Methods []string `json:"methods,omitempty" doc:"Available MFA methods (only when pending contains mfa_challenge)"`
		Email   string   `json:"email"             doc:"The signing-in user's current email address"`
	}
}

// signInStateHandler handles GET /api/v1/auth/sign-in-state. It validates the
// pending token as the MFA endpoints do, accepts any first step, and returns
// the steps and MFA methods from the token with the user's current email. It
// neither issues nor clears a cookie.
func (srv *Server) signInStateHandler(ctx context.Context, input *signInStateInput) (*signInStateOutput, error) {
	if err := srv.checkAuthRateLimit(ctx); err != nil {
		return nil, err
	}

	claims, err := srv.parsePendingToken(input.MFAPendingToken)
	if err != nil {
		return nil, typedProblem(http.StatusUnauthorized, problemTypePendingSessionInvalid, "invalid or expired pending token")
	}
	user, err := srv.pendingSessionUser(ctx, claims)
	if err != nil {
		return nil, err
	}
	// Disabling an account does not change its token_version, so the version
	// check above does not refuse a disabled user.
	if user.DisabledAt.Valid {
		return nil, typedProblem(http.StatusUnauthorized, problemTypePendingSessionInvalid, "invalid session")
	}

	out := &signInStateOutput{}
	out.Body.Pending = claims.Pending
	out.Body.Methods = claims.Methods
	out.Body.Email = user.Email
	return out, nil
}
