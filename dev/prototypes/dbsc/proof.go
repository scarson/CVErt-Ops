// ABOUTME: Verifies the dbsc+jwt proofs Chrome signs for DBSC registration and refresh.
// ABOUTME: Parses the JWK with the standard library and checks signature, typ, jti and aud with golang-jwt v5.
package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"

	"github.com/golang-jwt/jwt/v5"
)

// proofResult is what a verified proof tells the server.
type proofResult struct {
	Alg           string
	Key           crypto.PublicKey
	JWK           map[string]any
	AudPresent    bool
	Authorization string
	Header        map[string]any
	Payload       map[string]any
}

// decodeJWT returns a token's header and payload without verifying it, for logging.
func decodeJWT(token string) (header, payload map[string]any, err error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, nil, fmt.Errorf("token has %d parts, want 3", len(parts))
	}
	header, err = decodeSegment(parts[0])
	if err != nil {
		return nil, nil, fmt.Errorf("header: %w", err)
	}
	payload, err = decodeSegment(parts[1])
	if err != nil {
		return nil, nil, fmt.Errorf("payload: %w", err)
	}
	return header, payload, nil
}

func decodeSegment(seg string) (map[string]any, error) {
	raw, err := base64.RawURLEncoding.DecodeString(seg)
	if err != nil {
		return nil, err
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	return m, nil
}

// publicKeyFromJWK accepts an EC P-256 key or an RSA key of at least 2048 bits.
func publicKeyFromJWK(jwk map[string]any) (crypto.PublicKey, error) {
	str := func(name string) ([]byte, error) {
		s, ok := jwk[name].(string)
		if !ok || s == "" {
			return nil, fmt.Errorf("jwk %q missing", name)
		}
		return base64.RawURLEncoding.DecodeString(s)
	}
	switch jwk["kty"] {
	case "EC":
		if jwk["crv"] != "P-256" {
			return nil, fmt.Errorf("jwk curve %v not supported", jwk["crv"])
		}
		x, err := str("x")
		if err != nil {
			return nil, err
		}
		y, err := str("y")
		if err != nil {
			return nil, err
		}
		if len(x) != 32 || len(y) != 32 {
			return nil, errors.New("jwk P-256 coordinates must be 32 bytes")
		}
		point := append(append([]byte{4}, x...), y...)
		return ecdsa.ParseUncompressedPublicKey(elliptic.P256(), point)
	case "RSA":
		n, err := str("n")
		if err != nil {
			return nil, err
		}
		e, err := str("e")
		if err != nil {
			return nil, err
		}
		key := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
		if key.N.BitLen() < 2048 {
			return nil, fmt.Errorf("RSA key is %d bits, want at least 2048", key.N.BitLen())
		}
		return key, nil
	default:
		return nil, fmt.Errorf("jwk kty %v not supported", jwk["kty"])
	}
}

// verifyRegistration checks a registration proof against the key in its own header.
func verifyRegistration(token, wantJTI, wantAud string) (proofResult, error) {
	header, _, err := decodeJWT(token)
	if err != nil {
		return proofResult{}, err
	}
	jwk, ok := header["jwk"].(map[string]any)
	if !ok {
		return proofResult{}, errors.New("registration proof has no jwk header")
	}
	key, err := publicKeyFromJWK(jwk)
	if err != nil {
		return proofResult{}, err
	}
	res, err := verifyProof(token, key, wantJTI, wantAud)
	if err != nil {
		return proofResult{}, err
	}
	res.JWK = jwk
	return res, nil
}

// verifyProof checks a proof's signature with key and its typ, jti and aud.
// A missing aud is recorded rather than refused: Chrome adds it only when the
// DeviceBoundSessionsIncludeAudienceClaim feature is on.
func verifyProof(token string, key crypto.PublicKey, wantJTI, wantAud string) (proofResult, error) {
	parsed, err := jwt.Parse(token, func(*jwt.Token) (any, error) { return key, nil },
		jwt.WithValidMethods([]string{"ES256", "RS256"}))
	if err != nil {
		return proofResult{}, err
	}
	if parsed.Header["typ"] != "dbsc+jwt" {
		return proofResult{}, fmt.Errorf("typ %v, want dbsc+jwt", parsed.Header["typ"])
	}
	claims, ok := parsed.Claims.(jwt.MapClaims)
	if !ok {
		return proofResult{}, errors.New("unexpected claims type")
	}
	if jti, _ := claims["jti"].(string); wantJTI != "" && jti != wantJTI {
		return proofResult{}, fmt.Errorf("jti %q, want %q", jti, wantJTI)
	}
	res := proofResult{Alg: parsed.Method.Alg(), Key: key, Header: parsed.Header, Payload: claims}
	if aud, present := claims["aud"]; present {
		res.AudPresent = true
		if aud != wantAud {
			return proofResult{}, fmt.Errorf("aud %v, want %q", aud, wantAud)
		}
	}
	res.Authorization, _ = claims["authorization"].(string)
	return res, nil
}
