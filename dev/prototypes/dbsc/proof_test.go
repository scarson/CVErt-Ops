// ABOUTME: Tests for DBSC proof verification: JWK parsing and dbsc+jwt checks with ES256 and RS256 keys.
// ABOUTME: Builds tokens the way Chromium's session_binding_utils.cc does, so the verifier is trusted before Chrome runs.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"math/big"
	"strings"
	"testing"

	"github.com/golang-jwt/jwt/v5"
)

const testAud = "http://localhost:8743/dbsc/register"

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func ecJWK(t *testing.T, k *ecdsa.PrivateKey) map[string]any {
	t.Helper()
	raw, err := k.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	return map[string]any{"kty": "EC", "crv": "P-256", "x": b64(raw[1:33]), "y": b64(raw[33:65])}
}

func rsaJWK(k *rsa.PrivateKey) map[string]any {
	return map[string]any{"kty": "RSA", "n": b64(k.N.Bytes()), "e": b64(big.NewInt(int64(k.E)).Bytes())}
}

func sign(t *testing.T, method jwt.SigningMethod, key any, jwk map[string]any, claims jwt.MapClaims) string {
	t.Helper()
	tok := jwt.NewWithClaims(method, claims)
	tok.Header["typ"] = "dbsc+jwt"
	if jwk != nil {
		tok.Header["jwk"] = jwk
	}
	s, err := tok.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestVerifyRegistrationES256(t *testing.T) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tok := sign(t, jwt.SigningMethodES256, k, ecJWK(t, k), jwt.MapClaims{"jti": "c1", "aud": testAud, "authorization": "a1"})
	res, err := verifyRegistration(tok, "c1", testAud)
	if err != nil {
		t.Fatalf("verifyRegistration: %v", err)
	}
	if res.Alg != "ES256" || !res.AudPresent || res.Authorization != "a1" {
		t.Fatalf("unexpected result %+v", res)
	}
	// The stored key must verify a later refresh proof.
	refresh := sign(t, jwt.SigningMethodES256, k, nil, jwt.MapClaims{"jti": "c2", "aud": "http://localhost:8743/dbsc/refresh"})
	if _, err := verifyProof(refresh, res.Key, "c2", "http://localhost:8743/dbsc/refresh"); err != nil {
		t.Fatalf("verifyProof: %v", err)
	}
}

func TestVerifyRegistrationRS256(t *testing.T) {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tok := sign(t, jwt.SigningMethodRS256, k, rsaJWK(k), jwt.MapClaims{"jti": "c1", "aud": testAud})
	res, err := verifyRegistration(tok, "c1", testAud)
	if err != nil {
		t.Fatalf("verifyRegistration: %v", err)
	}
	if res.Alg != "RS256" {
		t.Fatalf("alg = %q", res.Alg)
	}
}

func TestVerifyRegistrationMissingAudIsRecordedNotRefused(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tok := sign(t, jwt.SigningMethodES256, k, ecJWK(t, k), jwt.MapClaims{"jti": "c1"})
	res, err := verifyRegistration(tok, "c1", testAud)
	if err != nil {
		t.Fatalf("verifyRegistration: %v", err)
	}
	if res.AudPresent {
		t.Fatal("AudPresent should be false")
	}
}

func TestVerifyRegistrationRefusals(t *testing.T) {
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	good := jwt.MapClaims{"jti": "c1", "aud": testAud}

	cases := map[string]string{
		"wrong jti":           sign(t, jwt.SigningMethodES256, ec, ecJWK(t, ec), jwt.MapClaims{"jti": "other", "aud": testAud}),
		"wrong aud":           sign(t, jwt.SigningMethodES256, ec, ecJWK(t, ec), jwt.MapClaims{"jti": "c1", "aud": "http://localhost:8743/elsewhere"}),
		"signed by other key": sign(t, jwt.SigningMethodES256, other, ecJWK(t, ec), good),
		"no jwk":              sign(t, jwt.SigningMethodES256, ec, nil, good),
		"RSA key, ES256 alg":  sign(t, jwt.SigningMethodES256, ec, rsaJWK(rk), good),
		"EC key, RS256 alg":   sign(t, jwt.SigningMethodRS256, rk, ecJWK(t, ec), good),
		"alg none":            noneToken(t, ecJWK(t, ec), good),
		"tampered payload":    tamper(sign(t, jwt.SigningMethodES256, ec, ecJWK(t, ec), good)),
		"wrong typ":           wrongTyp(t, ec, good),
	}
	for name, tok := range cases {
		if _, err := verifyRegistration(tok, "c1", testAud); err == nil {
			t.Errorf("%s: accepted, want refusal", name)
		}
	}
}

func noneToken(t *testing.T, jwk map[string]any, claims jwt.MapClaims) string {
	t.Helper()
	tok := jwt.NewWithClaims(jwt.SigningMethodNone, claims)
	tok.Header["typ"] = "dbsc+jwt"
	tok.Header["jwk"] = jwk
	s, err := tok.SignedString(jwt.UnsafeAllowNoneSignatureType)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func tamper(tok string) string {
	parts := strings.Split(tok, ".")
	parts[1] = b64([]byte(`{"jti":"c1","aud":"` + testAud + `","authorization":"x"}`))
	return strings.Join(parts, ".")
}

func wrongTyp(t *testing.T, k *ecdsa.PrivateKey, claims jwt.MapClaims) string {
	t.Helper()
	tok := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
	tok.Header["typ"] = "JWT"
	tok.Header["jwk"] = ecJWK(t, k)
	s, err := tok.SignedString(k)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestPublicKeyFromJWKRefusesSmallRSAAndOtherCurves(t *testing.T) {
	small, _ := rsa.GenerateKey(rand.Reader, 1024)
	if _, err := publicKeyFromJWK(rsaJWK(small)); err == nil {
		t.Error("1024-bit RSA accepted")
	}
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	raw, _ := p384.PublicKey.Bytes()
	jwk := map[string]any{"kty": "EC", "crv": "P-384", "x": b64(raw[1:49]), "y": b64(raw[49:])}
	if _, err := publicKeyFromJWK(jwk); err == nil {
		t.Error("P-384 accepted")
	}
}
