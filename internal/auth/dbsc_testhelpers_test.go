// ABOUTME: Test helpers that build DBSC proofs the way Chrome signs them (results Q2: typ dbsc+jwt, jwk on registration).
// ABOUTME: Provides JWKs for EC P-256 and RSA keys and a signer for ES256 and RS256 proofs.
package auth_test

import (
	"crypto/ecdsa"
	"crypto/rsa"
	"encoding/base64"
	"math/big"
	"testing"

	"github.com/golang-jwt/jwt/v5"
)

func b64url(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// ecJWK returns the public JWK of a P-256 key as Chrome sends it.
func ecJWK(t *testing.T, k *ecdsa.PrivateKey) map[string]any {
	t.Helper()
	raw, err := k.PublicKey.Bytes()
	if err != nil {
		t.Fatalf("ecdsa public key bytes: %v", err)
	}
	return map[string]any{"kty": "EC", "crv": "P-256", "x": b64url(raw[1:33]), "y": b64url(raw[33:65])}
}

// rsaJWK returns the public JWK of an RSA key as Chrome sends it.
func rsaJWK(k *rsa.PrivateKey) map[string]any {
	return map[string]any{"kty": "RSA", "n": b64url(k.N.Bytes()), "e": b64url(big.NewInt(int64(k.E)).Bytes())}
}

// signDBSCProof signs claims with header typ dbsc+jwt, and jwk when jwk is not nil.
func signDBSCProof(t *testing.T, method jwt.SigningMethod, key any, jwk map[string]any, claims jwt.MapClaims) string {
	t.Helper()
	tok := jwt.NewWithClaims(method, claims)
	tok.Header["typ"] = "dbsc+jwt"
	if jwk != nil {
		tok.Header["jwk"] = jwk
	}
	s, err := tok.SignedString(key)
	if err != nil {
		t.Fatalf("sign DBSC proof: %v", err)
	}
	return s
}
