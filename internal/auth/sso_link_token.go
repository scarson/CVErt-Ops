// ABOUTME: The signed token that carries a started SSO identity link from its start to the provider's callback.
// ABOUTME: Names who started the link and what they agreed to; it authenticates nobody.
package auth

import (
	"fmt"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

// TokenTypeSSOLink is the token_type of a started SSO identity link.
const TokenTypeSSOLink = "sso_link"

// SSOLinkClaims is an SSO identity link that a signed-in member has started and confirmed.
// The member's ID is not in "sub", so no parser of another token type reads a user from it.
type SSOLinkClaims struct {
	jwt.RegisteredClaims
	// LinkUserID and SessionID are the member and the browser session that started the link.
	LinkUserID uuid.UUID `json:"link_user"`
	SessionID  uuid.UUID `json:"link_sid"`
	// ConnectionID and IssuerURL are the SSO connection and the issuer the member agreed to.
	ConnectionID uuid.UUID `json:"link_connection"`
	IssuerURL    string    `json:"link_issuer"`
	// State and Nonce are what the provider was sent; its answer must carry both.
	State     string `json:"link_state"`
	Nonce     string `json:"link_nonce"`
	TokenType string `json:"token_type"`
}

// IssueSSOLinkToken signs claims as an HS256 JWT that expires ttl from now. It sets the
// token type and the times itself.
func IssueSSOLinkToken(secret []byte, claims SSOLinkClaims, ttl time.Duration) (string, error) {
	now := time.Now()
	claims.RegisteredClaims = jwt.RegisteredClaims{
		IssuedAt:  jwt.NewNumericDate(now),
		ExpiresAt: jwt.NewNumericDate(now.Add(ttl)),
	}
	claims.TokenType = TokenTypeSSOLink
	signed, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(secret)
	if err != nil {
		return "", fmt.Errorf("sign sso link token: %w", err)
	}
	return signed, nil
}

// ParseSSOLinkToken validates and parses an HS256 SSO link token, with activeSecret and
// then previousSecret as ParseAccessToken does. It refuses a token of any other type.
func ParseSSOLinkToken(tokenStr string, activeSecret, previousSecret []byte) (*SSOLinkClaims, error) {
	claims, err := parseTokenWithRotation(tokenStr, func() *SSOLinkClaims { return &SSOLinkClaims{} }, activeSecret, previousSecret, "sso link")
	if err != nil {
		return nil, err
	}
	if claims.TokenType != TokenTypeSSOLink {
		return nil, fmt.Errorf("parse sso link token: wrong token type %q", claims.TokenType)
	}
	return claims, nil
}
