// ABOUTME: Verifies the dbsc+jwt proofs a browser signs for DBSC registration and refresh.
// ABOUTME: Parses ES256 and RS256 public JWKs with the standard library and checks signature, typ, jti and aud with golang-jwt.
package auth

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/big"
	"strings"

	"github.com/golang-jwt/jwt/v5"
)

// maxDBSCProofLen bounds the proof a browser sends before any parsing. Chrome's
// largest proof, an RS256 registration with a 2048-bit jwk, is under 1 KiB.
const maxDBSCProofLen = 8192

// dbscProofMethods are the signing methods DBSC browsers offer (results Q4).
var dbscProofMethods = []string{"ES256", "RS256"}

// jwkPrivateMembers are the JWK members that carry private key material
// (RFC 7518 sections 6.2.2 and 6.3.2). A public key never has them.
var jwkPrivateMembers = []string{"d", "p", "q", "dp", "dq", "qi", "oth"}

// DBSCProof is a verified DBSC proof.
type DBSCProof struct {
	JTI string          // the challenge the browser signed
	Alg string          // "ES256" or "RS256"
	JWK json.RawMessage // registration only: the public key, as sent
}

// VerifyDBSCRegistration verifies a registration proof with the key in its own
// jwk header. audience is the registration endpoint's absolute URL.
func VerifyDBSCRegistration(token, audience string) (*DBSCProof, error) {
	var rawJWK json.RawMessage
	keyFunc := func(t *jwt.Token) (any, error) {
		if err := checkDBSCType(t); err != nil {
			return nil, err
		}
		var err error
		if rawJWK, err = jwkHeader(token); err != nil {
			return nil, err
		}
		return publicKeyFromJWK(rawJWK)
	}
	proof, err := verifyDBSCProof(token, audience, keyFunc)
	if err != nil {
		return nil, err
	}
	proof.JWK = rawJWK
	return proof, nil
}

// VerifyDBSCRefresh verifies a refresh proof against the session's stored key.
// The proof's alg must equal storedAlg, the algorithm the session registered
// with; a jwk header in a refresh proof is ignored.
func VerifyDBSCRefresh(token string, storedJWK []byte, storedAlg, audience string) (*DBSCProof, error) {
	keyFunc := func(t *jwt.Token) (any, error) {
		if err := checkDBSCType(t); err != nil {
			return nil, err
		}
		if alg := t.Method.Alg(); alg != storedAlg {
			return nil, fmt.Errorf("proof alg %s, stored alg %s", alg, storedAlg)
		}
		key, err := publicKeyFromJWK(storedJWK)
		if err != nil {
			return nil, fmt.Errorf("stored jwk: %w", err)
		}
		return key, nil
	}
	return verifyDBSCProof(token, audience, keyFunc)
}

// verifyDBSCProof checks a proof's size, signature, jti and aud. keyFunc checks
// the header and returns the verification key. A missing aud is accepted:
// Chrome adds one only when DeviceBoundSessionsIncludeAudienceClaim is on.
func verifyDBSCProof(token, audience string, keyFunc jwt.Keyfunc) (*DBSCProof, error) {
	if len(token) > maxDBSCProofLen {
		return nil, fmt.Errorf("dbsc proof is %d bytes, limit %d", len(token), maxDBSCProofLen)
	}
	parsed, err := jwt.Parse(token, keyFunc, jwt.WithValidMethods(dbscProofMethods))
	if err != nil {
		return nil, fmt.Errorf("dbsc proof: %w", err)
	}
	claims, ok := parsed.Claims.(jwt.MapClaims)
	if !ok {
		return nil, errors.New("dbsc proof: unexpected claims type")
	}
	jti, ok := claims["jti"].(string)
	if !ok || jti == "" {
		return nil, errors.New("dbsc proof: jti missing or not a non-empty string")
	}
	if aud, present := claims["aud"]; present {
		if s, ok := aud.(string); !ok || s != audience {
			return nil, fmt.Errorf("dbsc proof: aud %v, want %q", aud, audience)
		}
	}
	return &DBSCProof{JTI: jti, Alg: parsed.Method.Alg()}, nil
}

func checkDBSCType(t *jwt.Token) error {
	if typ, _ := t.Header["typ"].(string); typ != "dbsc+jwt" {
		return fmt.Errorf("typ %v, want dbsc+jwt", t.Header["typ"])
	}
	return nil
}

// jwkHeader returns the jwk member of a token's header as the browser sent it.
func jwkHeader(token string) (json.RawMessage, error) {
	headerSeg, _, _ := strings.Cut(token, ".")
	header, err := base64.RawURLEncoding.DecodeString(headerSeg)
	if err != nil {
		return nil, fmt.Errorf("decode header: %w", err)
	}
	// A map matches the member name exactly; struct tags would also match "JWK".
	var members map[string]json.RawMessage
	if err := json.Unmarshal(header, &members); err != nil {
		return nil, fmt.Errorf("decode header: %w", err)
	}
	jwk := members["jwk"]
	if len(jwk) == 0 || bytes.Equal(jwk, []byte("null")) {
		return nil, errors.New("registration proof has no jwk header")
	}
	return jwk, nil
}

// publicKeyFromJWK accepts a public EC P-256 key or a public RSA key of at
// least 2048 bits with an exponent between 3 and 2^31-1. Member names are
// matched exactly.
func publicKeyFromJWK(raw []byte) (crypto.PublicKey, error) {
	var members map[string]json.RawMessage
	if err := json.Unmarshal(raw, &members); err != nil || members == nil {
		return nil, errors.New("jwk is not a JSON object")
	}
	for _, name := range jwkPrivateMembers {
		if _, ok := members[name]; ok {
			return nil, fmt.Errorf("jwk carries private member %q", name)
		}
	}
	str := func(name string) (string, error) {
		var s string
		if err := json.Unmarshal(members[name], &s); err != nil || s == "" {
			return "", fmt.Errorf("jwk %q missing or not a string", name)
		}
		return s, nil
	}
	bin := func(name string) ([]byte, error) {
		s, err := str(name)
		if err != nil {
			return nil, err
		}
		b, err := base64.RawURLEncoding.DecodeString(s)
		if err != nil {
			return nil, fmt.Errorf("jwk %q: %w", name, err)
		}
		return b, nil
	}
	kty, err := str("kty")
	if err != nil {
		return nil, err
	}
	switch kty {
	case "EC":
		crv, err := str("crv")
		if err != nil {
			return nil, err
		}
		if crv != "P-256" {
			return nil, fmt.Errorf("jwk crv %q not supported", crv)
		}
		x, err := bin("x")
		if err != nil {
			return nil, err
		}
		y, err := bin("y")
		if err != nil {
			return nil, err
		}
		if len(x) != 32 || len(y) != 32 {
			return nil, errors.New("jwk P-256 coordinates must be 32 bytes")
		}
		point := append(append([]byte{4}, x...), y...)
		key, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), point)
		if err != nil {
			return nil, fmt.Errorf("jwk P-256 point: %w", err)
		}
		return key, nil
	case "RSA":
		n, err := bin("n")
		if err != nil {
			return nil, err
		}
		e, err := bin("e")
		if err != nil {
			return nil, err
		}
		modulus := new(big.Int).SetBytes(n)
		if modulus.BitLen() < 2048 {
			return nil, fmt.Errorf("RSA key is %d bits, want at least 2048", modulus.BitLen())
		}
		exponent := new(big.Int).SetBytes(e)
		if !exponent.IsInt64() || exponent.Int64() < 3 || exponent.Int64() > math.MaxInt32 {
			return nil, fmt.Errorf("RSA exponent %s out of range 3 to 2^31-1", exponent)
		}
		return &rsa.PublicKey{N: modulus, E: int(exponent.Int64())}, nil
	default:
		return nil, fmt.Errorf("jwk kty %q not supported", kty)
	}
}
