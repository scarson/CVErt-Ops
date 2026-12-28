// ABOUTME: Tests for the token that carries a started SSO identity link.
// ABOUTME: Covers its contents, expiry, secret rotation, and that it is no other token and no other token is it.
package auth_test

import (
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/auth"
)

func TestSSOLinkToken(t *testing.T) {
	t.Parallel()
	secret, other := []byte("sso-link-secret"), []byte("another-secret")
	want := auth.SSOLinkClaims{ //nolint:exhaustruct // the issuer sets the rest
		LinkUserID: uuid.New(), SessionID: uuid.New(), ConnectionID: uuid.New(),
		IssuerURL: "https://idp.example.com", State: "state", Nonce: "nonce",
	}
	issue := func(ttl time.Duration) string {
		t.Helper()
		token, err := auth.IssueSSOLinkToken(secret, want, ttl)
		if err != nil {
			t.Fatalf("IssueSSOLinkToken: %v", err)
		}
		return token
	}
	token := issue(time.Minute)

	for name, keys := range map[string][2][]byte{"active secret": {secret, nil}, "previous secret": {other, secret}} {
		got, err := auth.ParseSSOLinkToken(token, keys[0], keys[1])
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if got.LinkUserID != want.LinkUserID || got.SessionID != want.SessionID || got.ConnectionID != want.ConnectionID ||
			got.IssuerURL != want.IssuerURL || got.State != want.State || got.Nonce != want.Nonce {
			t.Errorf("%s: claims = %+v, want %+v", name, got, want)
		}
	}
	if _, err := auth.ParseSSOLinkToken(token, other, nil); err == nil {
		t.Error("a token signed with another secret was accepted")
	}
	if _, err := auth.ParseSSOLinkToken(issue(-time.Second), secret, nil); err == nil {
		t.Error("an expired token was accepted")
	}

	access, err := auth.IssueAccessToken(secret, want.LinkUserID, 1, want.SessionID, time.Minute)
	if err != nil {
		t.Fatalf("IssueAccessToken: %v", err)
	}
	if _, err := auth.ParseSSOLinkToken(access, secret, nil); err == nil {
		t.Error("an access token was accepted as a link")
	}
	if _, err := auth.ParseAccessToken(token, secret, nil); err == nil {
		t.Error("a link was accepted as an access token")
	}
	// The parsers that check no type read no user from a link.
	if claims, err := auth.ParseRefreshToken(token, secret, nil); err == nil && claims.UserID != uuid.Nil {
		t.Errorf("a link read as a refresh token names user %s", claims.UserID)
	}
	if claims, err := auth.ParsePendingToken(token, secret, nil); err == nil && claims.UserID != uuid.Nil {
		t.Errorf("a link read as a pending token names user %s", claims.UserID)
	}
}
