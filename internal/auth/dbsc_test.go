// ABOUTME: Tests for DBSC proof verification: registration proofs with their own jwk and refresh proofs with the stored key.
// ABOUTME: Covers ES256 and RS256 acceptance and every refusal: typ, alg, key type, signature, JWK rules, jti, aud and size.
package auth_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"math/big"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/golang-jwt/jwt/v5"

	"github.com/scarson/cvert-ops/internal/auth"
)

const (
	dbscRegisterURL = "https://cvert.example/api/v1/auth/dbsc/register"
	dbscRefreshURL  = "https://cvert.example/api/v1/auth/dbsc/refresh"
)

type dbscKeySet struct {
	ec      *ecdsa.PrivateKey
	otherEC *ecdsa.PrivateKey
	rsa     *rsa.PrivateKey
	p384    *ecdsa.PrivateKey
}

// dbscKeys generates the test keys once per test binary: RSA generation is slow.
var dbscKeys = sync.OnceValues(func() (dbscKeySet, error) {
	var ks dbscKeySet
	var err error
	if ks.ec, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
		return ks, err
	}
	if ks.otherEC, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
		return ks, err
	}
	if ks.rsa, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
		return ks, err
	}
	ks.p384, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	return ks, err
})

func testDBSCKeys(t *testing.T) dbscKeySet {
	t.Helper()
	ks, err := dbscKeys()
	if err != nil {
		t.Fatalf("generate DBSC test keys: %v", err)
	}
	return ks
}

func jwkJSON(t *testing.T, jwk map[string]any) []byte {
	t.Helper()
	b, err := json.Marshal(jwk)
	if err != nil {
		t.Fatalf("marshal jwk: %v", err)
	}
	return b
}

func assertJWKEqual(t *testing.T, got json.RawMessage, want map[string]any) {
	t.Helper()
	var gotMap map[string]any
	if err := json.Unmarshal(got, &gotMap); err != nil {
		t.Fatalf("returned JWK %q is not JSON: %v", got, err)
	}
	if !reflect.DeepEqual(gotMap, want) {
		t.Fatalf("returned JWK = %v, want %v", gotMap, want)
	}
}

func TestVerifyDBSCRegistration_ES256Accepted(t *testing.T) {
	t.Parallel()
	ks := testDBSCKeys(t)
	jwk := ecJWK(t, ks.ec)
	tok := signDBSCProof(t, jwt.SigningMethodES256, ks.ec, jwk, jwt.MapClaims{"jti": "c1", "authorization": "a1"})

	proof, err := auth.VerifyDBSCRegistration(tok, dbscRegisterURL)
	if err != nil {
		t.Fatalf("VerifyDBSCRegistration: %v", err)
	}
	if proof.JTI != "c1" || proof.Alg != "ES256" {
		t.Fatalf("proof = %+v, want JTI c1 and Alg ES256", proof)
	}
	assertJWKEqual(t, proof.JWK, jwk)

	// The registered key verifies the session's later refresh proofs.
	refresh := signDBSCProof(t, jwt.SigningMethodES256, ks.ec, nil, jwt.MapClaims{"jti": "c2"})
	rp, err := auth.VerifyDBSCRefresh(refresh, proof.JWK, proof.Alg, dbscRefreshURL)
	if err != nil {
		t.Fatalf("VerifyDBSCRefresh: %v", err)
	}
	if rp.JTI != "c2" || rp.Alg != "ES256" || rp.JWK != nil {
		t.Fatalf("refresh proof = %+v, want JTI c2, Alg ES256, no JWK", rp)
	}
}

func TestVerifyDBSCRegistration_RS256Accepted(t *testing.T) {
	t.Parallel()
	ks := testDBSCKeys(t)
	jwk := rsaJWK(ks.rsa)
	tok := signDBSCProof(t, jwt.SigningMethodRS256, ks.rsa, jwk, jwt.MapClaims{"jti": "c1", "authorization": "a1"})

	proof, err := auth.VerifyDBSCRegistration(tok, dbscRegisterURL)
	if err != nil {
		t.Fatalf("VerifyDBSCRegistration: %v", err)
	}
	if proof.JTI != "c1" || proof.Alg != "RS256" {
		t.Fatalf("proof = %+v, want JTI c1 and Alg RS256", proof)
	}
	assertJWKEqual(t, proof.JWK, jwk)

	refresh := signDBSCProof(t, jwt.SigningMethodRS256, ks.rsa, nil, jwt.MapClaims{"jti": "c2"})
	rp, err := auth.VerifyDBSCRefresh(refresh, proof.JWK, proof.Alg, dbscRefreshURL)
	if err != nil {
		t.Fatalf("VerifyDBSCRefresh: %v", err)
	}
	if rp.JTI != "c2" || rp.Alg != "RS256" {
		t.Fatalf("refresh proof = %+v, want JTI c2 and Alg RS256", rp)
	}
}

// TestVerifyDBSCRegistration_JWKReturnedCanonical pins that the JWK comes back
// re-encoded from the parsed key with only the members that define it: kty,
// crv, x and y for EC, kty, n and e for RSA. Other members the browser sent, and
// a leading zero byte in e, are dropped, so the stored key carries nothing the
// browser chose beyond the key itself.
func TestVerifyDBSCRegistration_JWKReturnedCanonical(t *testing.T) {
	t.Parallel()
	ks := testDBSCKeys(t)

	t.Run("EC", func(t *testing.T) {
		t.Parallel()
		m := ecJWK(t, ks.ec)
		jwk := `{"y":"` + m["y"].(string) + `", "x":"` + m["x"].(string) +
			`","kty":"EC","crv":"P-256","kid":"browser-key","use":"sig","alg":"ES256","key_ops":["verify"],"ext":true}`
		header := `{"alg":"ES256","jwk":` + jwk + `,"typ":"dbsc+jwt"}`
		signingString := b64url([]byte(header)) + "." + b64url([]byte(`{"jti":"c1"}`))
		sig, err := jwt.SigningMethodES256.Sign(signingString, ks.ec)
		if err != nil {
			t.Fatalf("sign: %v", err)
		}

		proof, err := auth.VerifyDBSCRegistration(signingString+"."+b64url(sig), dbscRegisterURL)
		if err != nil {
			t.Fatalf("VerifyDBSCRegistration: %v", err)
		}
		want := `{"crv":"P-256","kty":"EC","x":"` + m["x"].(string) + `","y":"` + m["y"].(string) + `"}`
		if string(proof.JWK) != want {
			t.Fatalf("JWK = %s, want %s", proof.JWK, want)
		}
	})

	t.Run("RSA", func(t *testing.T) {
		t.Parallel()
		sent := rsaJWK(ks.rsa)
		want := map[string]any{"kty": "RSA", "n": sent["n"], "e": "AQAB"}
		sent["e"] = b64url([]byte{0, 1, 0, 1}) // 65537 with a leading zero byte
		sent["kid"] = "browser-key"
		sent["alg"] = "RS256"
		tok := signDBSCProof(t, jwt.SigningMethodRS256, ks.rsa, sent, jwt.MapClaims{"jti": "c1"})

		proof, err := auth.VerifyDBSCRegistration(tok, dbscRegisterURL)
		if err != nil {
			t.Fatalf("VerifyDBSCRegistration: %v", err)
		}
		assertJWKEqual(t, proof.JWK, want)
	})
}

// TestVerifyDBSC_AudienceMismatchIsDistinguishable verifies that a validly
// signed proof whose aud is a string other than the endpoint's URL is refused
// with an error matching auth.ErrDBSCAudience, which the endpoints treat as a
// configuration error (EXTERNAL_URL is not the URL the browser used). An aud
// that is not a string is a malformed proof, refused without that error.
func TestVerifyDBSC_AudienceMismatchIsDistinguishable(t *testing.T) {
	t.Parallel()
	ks := testDBSCKeys(t)
	jwk := ecJWK(t, ks.ec)

	reg := signDBSCProof(t, jwt.SigningMethodES256, ks.ec, jwk, jwt.MapClaims{"jti": "c1", "aud": "https://other.example/api/v1/auth/dbsc/register"})
	if _, err := auth.VerifyDBSCRegistration(reg, dbscRegisterURL); !errors.Is(err, auth.ErrDBSCAudience) {
		t.Errorf("registration with another aud: error %v, want one matching auth.ErrDBSCAudience", err)
	}
	refresh := signDBSCProof(t, jwt.SigningMethodES256, ks.ec, nil, jwt.MapClaims{"jti": "c2", "aud": "https://other.example/api/v1/auth/dbsc/refresh"})
	if _, err := auth.VerifyDBSCRefresh(refresh, jwkJSON(t, jwk), "ES256", dbscRefreshURL); !errors.Is(err, auth.ErrDBSCAudience) {
		t.Errorf("refresh with another aud: error %v, want one matching auth.ErrDBSCAudience", err)
	}

	notString := signDBSCProof(t, jwt.SigningMethodES256, ks.ec, jwk, jwt.MapClaims{"jti": "c1", "aud": []string{dbscRegisterURL}})
	if _, err := auth.VerifyDBSCRegistration(notString, dbscRegisterURL); err == nil || errors.Is(err, auth.ErrDBSCAudience) {
		t.Errorf("registration with a non-string aud: error %v, want a refusal not matching auth.ErrDBSCAudience", err)
	}
	forged := signDBSCProof(t, jwt.SigningMethodES256, ks.otherEC, jwk, jwt.MapClaims{"jti": "c1", "aud": "https://other.example/"})
	if _, err := auth.VerifyDBSCRegistration(forged, dbscRegisterURL); err == nil || errors.Is(err, auth.ErrDBSCAudience) {
		t.Errorf("badly signed registration with another aud: error %v, want a signature refusal not matching auth.ErrDBSCAudience", err)
	}
}

// TestVerifyDBSCRegistration_RSAModulusBoundary verifies that a 4096-bit modulus
// passes the key checks and a 4097-bit one does not. Neither modulus is a real
// key: the 4096-bit one is refused only for its signature, which shows the size
// check let it through, and no slow 4096-bit key generation is needed.
func TestVerifyDBSCRegistration_RSAModulusBoundary(t *testing.T) {
	t.Parallel()
	ks := testDBSCKeys(t)
	modulus := func(bits int) string {
		n := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), uint(bits)), big.NewInt(1)) // 2^bits - 1, odd
		return b64url(n.Bytes())
	}
	jwk := func(bits int) map[string]any {
		return map[string]any{"kty": "RSA", "n": modulus(bits), "e": "AQAB"}
	}

	_, err := auth.VerifyDBSCRegistration(signDBSCProof(t, jwt.SigningMethodRS256, ks.rsa, jwk(4096), jwt.MapClaims{"jti": "c1"}), dbscRegisterURL)
	if err == nil || strings.Contains(err.Error(), "bits") || !strings.Contains(err.Error(), "verification error") {
		t.Errorf("4096-bit modulus: error %v, want only the signature refused", err)
	}
	_, err = auth.VerifyDBSCRegistration(signDBSCProof(t, jwt.SigningMethodRS256, ks.rsa, jwk(4097), jwt.MapClaims{"jti": "c1"}), dbscRegisterURL)
	if err == nil || !strings.Contains(err.Error(), "at most 4096") {
		t.Errorf("4097-bit modulus: error %v, want a refusal containing %q", err, "at most 4096")
	}
}

func TestVerifyDBSC_AudienceEqualToEndpointAccepted(t *testing.T) {
	t.Parallel()
	ks := testDBSCKeys(t)
	jwk := ecJWK(t, ks.ec)
	reg := signDBSCProof(t, jwt.SigningMethodES256, ks.ec, jwk, jwt.MapClaims{"jti": "c1", "aud": dbscRegisterURL})
	if _, err := auth.VerifyDBSCRegistration(reg, dbscRegisterURL); err != nil {
		t.Fatalf("VerifyDBSCRegistration with matching aud: %v", err)
	}
	refresh := signDBSCProof(t, jwt.SigningMethodES256, ks.ec, nil, jwt.MapClaims{"jti": "c2", "aud": dbscRefreshURL})
	if _, err := auth.VerifyDBSCRefresh(refresh, jwkJSON(t, jwk), "ES256", dbscRefreshURL); err != nil {
		t.Fatalf("VerifyDBSCRefresh with matching aud: %v", err)
	}
}

// proofOfLength returns a proof exactly n bytes long, built by sign from a kid
// header member and a pad claim. Base64url cannot encode every length, so it
// tries kid values of up to three characters, each with the pad lengths around
// the one that reaches n.
func proofOfLength(t *testing.T, n int, sign func(kid, pad string) string) string {
	t.Helper()
	for kid := ""; len(kid) < 4; kid += "k" {
		short := len(sign(kid, ""))
		for padLen := max(0, (n-short)*3/4-8); ; padLen++ {
			tok := sign(kid, strings.Repeat("a", padLen))
			if len(tok) == n {
				return tok
			}
			if len(tok) > n {
				break
			}
		}
	}
	t.Fatalf("no proof of exactly %d bytes", n)
	return ""
}

// TestVerifyDBSC_SizeLimitBoundary verifies the size limit at its boundary on
// both endpoints: a proof of exactly 8192 bytes is verified like any other, and
// one of 8193 bytes is refused for its size.
func TestVerifyDBSC_SizeLimitBoundary(t *testing.T) {
	t.Parallel()
	ks := testDBSCKeys(t)
	ec := ecJWK(t, ks.ec)
	header := func(kid string, members map[string]any) map[string]any {
		h := map[string]any{"typ": "dbsc+jwt"}
		for k, v := range members {
			h[k] = v
		}
		if kid != "" {
			h["kid"] = kid
		}
		return h
	}
	registration := func(kid, pad string) string {
		return signWithHeader(t, ks.ec, header(kid, map[string]any{"jwk": ec}), jwt.MapClaims{"jti": "c1", "pad": pad})
	}
	refresh := func(kid, pad string) string {
		return signWithHeader(t, ks.ec, header(kid, nil), jwt.MapClaims{"jti": "c2", "pad": pad})
	}

	reg, err := auth.VerifyDBSCRegistration(proofOfLength(t, 8192, registration), dbscRegisterURL)
	if err != nil || reg.JTI != "c1" {
		t.Errorf("8192-byte registration proof: proof %+v, error %v; want it accepted with jti c1", reg, err)
	}
	ref, err := auth.VerifyDBSCRefresh(proofOfLength(t, 8192, refresh), jwkJSON(t, ec), "ES256", dbscRefreshURL)
	if err != nil || ref.JTI != "c2" {
		t.Errorf("8192-byte refresh proof: proof %+v, error %v; want it accepted with jti c2", ref, err)
	}

	const tooLong = "8193 bytes, limit 8192"
	if _, err := auth.VerifyDBSCRegistration(proofOfLength(t, 8193, registration), dbscRegisterURL); err == nil || !strings.Contains(err.Error(), tooLong) {
		t.Errorf("8193-byte registration proof: error %v, want one containing %q", err, tooLong)
	}
	if _, err := auth.VerifyDBSCRefresh(proofOfLength(t, 8193, refresh), jwkJSON(t, ec), "ES256", dbscRefreshURL); err == nil || !strings.Contains(err.Error(), tooLong) {
		t.Errorf("8193-byte refresh proof: error %v, want one containing %q", err, tooLong)
	}
}

func noneDBSCProof(t *testing.T, jwk map[string]any, claims jwt.MapClaims) string {
	t.Helper()
	tok := jwt.NewWithClaims(jwt.SigningMethodNone, claims)
	tok.Header["typ"] = "dbsc+jwt"
	if jwk != nil {
		tok.Header["jwk"] = jwk
	}
	s, err := tok.SignedString(jwt.UnsafeAllowNoneSignatureType)
	if err != nil {
		t.Fatalf("sign none: %v", err)
	}
	return s
}

// signWithHeader signs claims with ES256 and exactly the given header members (besides alg).
func signWithHeader(t *testing.T, key *ecdsa.PrivateKey, header map[string]any, claims jwt.MapClaims) string {
	t.Helper()
	tok := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
	delete(tok.Header, "typ")
	for k, v := range header {
		tok.Header[k] = v
	}
	s, err := tok.SignedString(key)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	return s
}

func tamperPayload(tok, payload string) string {
	parts := strings.Split(tok, ".")
	parts[1] = b64url([]byte(payload))
	return strings.Join(parts, ".")
}

type dbscRefusal struct {
	name    string
	token   string
	wantErr string
}

func TestVerifyDBSCRegistration_Refusals(t *testing.T) {
	t.Parallel()
	ks := testDBSCKeys(t)
	ec := ecJWK(t, ks.ec)
	good := jwt.MapClaims{"jti": "c1"}
	es := func(jwk map[string]any, claims jwt.MapClaims) string {
		return signDBSCProof(t, jwt.SigningMethodES256, ks.ec, jwk, claims)
	}
	with := func(base map[string]any, k string, v any) map[string]any {
		out := map[string]any{}
		for bk, bv := range base {
			out[bk] = bv
		}
		out[k] = v
		return out
	}
	p384Raw, err := ks.p384.PublicKey.Bytes()
	if err != nil {
		t.Fatalf("p384 bytes: %v", err)
	}
	p384JWK := map[string]any{"kty": "EC", "crv": "P-384", "x": b64url(p384Raw[1:49]), "y": b64url(p384Raw[49:])}
	rsaPub := rsaJWK(ks.rsa)
	twoTo31 := new(big.Int).Lsh(big.NewInt(1), 31).Bytes()
	// The top half of a 2048-bit modulus is a 1024-bit modulus. The JWK check
	// refuses it before the signature is checked, so the signing key is irrelevant.
	modulus1024 := ks.rsa.N.Bytes()[:128]
	ecPriv, err := ks.ec.Bytes()
	if err != nil {
		t.Fatalf("ec private key bytes: %v", err)
	}

	cases := []dbscRefusal{
		{"wrong typ", signWithHeader(t, ks.ec, map[string]any{"typ": "JWT", "jwk": ec}, good), "want dbsc+jwt"},
		{"no typ", signWithHeader(t, ks.ec, map[string]any{"jwk": ec}, good), "want dbsc+jwt"},
		{"alg none", noneDBSCProof(t, ec, good), "signing method none is invalid"},
		{"HS256", signDBSCProof(t, jwt.SigningMethodHS256, []byte("shared-secret-of-thirty-two-bytes"), ec, good), "signing method HS256 is invalid"},
		{"ES256 header with RSA key", es(rsaPub, good), "key is of invalid type"},
		{"RS256 header with EC key", signDBSCProof(t, jwt.SigningMethodRS256, ks.rsa, ec, good), "key is of invalid type"},
		{"tampered payload", tamperPayload(es(ec, good), `{"jti":"c9"}`), "token signature is invalid"},
		{"signed by another key", signDBSCProof(t, jwt.SigningMethodES256, ks.otherEC, ec, good), "token signature is invalid"},
		{"no jwk", es(nil, good), "no jwk"},
		{"key under JWK, not jwk", signWithHeader(t, ks.ec, map[string]any{"typ": "dbsc+jwt", "JWK": ec}, good), "no jwk"},
		{"jwk not an object", signWithHeader(t, ks.ec, map[string]any{"typ": "dbsc+jwt", "jwk": "key"}, good), "not a JSON object"},
		{"unsupported kty", es(map[string]any{"kty": "OKP", "crv": "Ed25519", "x": ec["x"]}, good), `kty "OKP" not supported`},
		{"P-384 key", es(p384JWK, good), `crv "P-384" not supported`},
		{"short P-256 coordinate", es(with(ec, "x", b64url(make([]byte, 31))), good), "32 bytes"},
		{"P-256 point not on the curve", es(with(ec, "y", b64url(make([]byte, 32))), good), "P-256 point"},
		{"coordinate not base64url", es(with(ec, "x", "not base64!"), good), `jwk "x"`},
		{"no kty", es(map[string]any{"crv": "P-256", "x": ec["x"], "y": ec["y"]}, good), `jwk "kty"`},
		{"kty not a string", es(with(ec, "kty", 2), good), `jwk "kty"`},
		{"RSA 1024-bit key", signDBSCProof(t, jwt.SigningMethodRS256, ks.rsa, with(rsaPub, "n", b64url(modulus1024)), good), "at least 2048"},
		{"RSA 8192-bit modulus", signDBSCProof(t, jwt.SigningMethodRS256, ks.rsa, with(rsaPub, "n", b64url(bytes.Repeat([]byte{0xff}, 1024))), good), "at most 4096"},
		{"RSA e = 1", signDBSCProof(t, jwt.SigningMethodRS256, ks.rsa, with(rsaPub, "e", b64url([]byte{1})), good), "exponent"},
		{"RSA e = 3", signDBSCProof(t, jwt.SigningMethodRS256, ks.rsa, with(rsaPub, "e", b64url([]byte{3})), good), "exponent"},
		{"RSA e = 65539", signDBSCProof(t, jwt.SigningMethodRS256, ks.rsa, with(rsaPub, "e", b64url([]byte{1, 0, 3})), good), "exponent"},
		{"RSA e = 2^31", signDBSCProof(t, jwt.SigningMethodRS256, ks.rsa, with(rsaPub, "e", b64url(twoTo31)), good), "exponent"},
		{"EC JWK with d", es(with(ec, "d", b64url(ecPriv)), good), `private member "d"`},
		{"missing jti", es(ec, jwt.MapClaims{"authorization": "a1"}), "jti"},
		{"empty jti", es(ec, jwt.MapClaims{"jti": ""}), "jti"},
		{"non-string jti", es(ec, jwt.MapClaims{"jti": 42}), "jti"},
		{"aud present and wrong", es(ec, jwt.MapClaims{"jti": "c1", "aud": "https://cvert.example/elsewhere"}), "aud"},
		{"aud refresh URL on registration", es(ec, jwt.MapClaims{"jti": "c1", "aud": dbscRefreshURL}), "aud"},
		{"aud not a string", es(ec, jwt.MapClaims{"jti": "c1", "aud": []string{dbscRegisterURL}}), "aud"},
		{"9 KiB token", es(ec, jwt.MapClaims{"jti": "c1", "pad": strings.Repeat("a", 9*1024)}), "limit 8192"},
	}
	// Every private member of RFC 7518 sections 6.2.2 and 6.3.2 is refused, on a
	// public RSA key that is otherwise accepted.
	prime := b64url(ks.rsa.Primes[0].Bytes())
	for _, member := range []struct {
		name  string
		value any
	}{
		{"d", b64url(ks.rsa.D.Bytes())},
		{"p", prime},
		{"q", b64url(ks.rsa.Primes[1].Bytes())},
		{"dp", prime},
		{"dq", prime},
		{"qi", prime},
		{"oth", []map[string]any{{"r": prime, "d": prime, "t": prime}}},
	} {
		cases = append(cases, dbscRefusal{
			"RSA JWK with " + member.name,
			signDBSCProof(t, jwt.SigningMethodRS256, ks.rsa, with(rsaPub, member.name, member.value), good),
			`private member "` + member.name + `"`,
		})
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			proof, err := auth.VerifyDBSCRegistration(tc.token, dbscRegisterURL)
			if err == nil {
				t.Fatalf("accepted (%+v), want refusal containing %q", proof, tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error %q, want it to contain %q", err, tc.wantErr)
			}
		})
	}
}

func TestVerifyDBSCRefresh_Refusals(t *testing.T) {
	t.Parallel()
	ks := testDBSCKeys(t)
	ec := ecJWK(t, ks.ec)
	storedEC := jwkJSON(t, ec)
	storedRSA := jwkJSON(t, rsaJWK(ks.rsa))
	good := jwt.MapClaims{"jti": "c2"}
	es := func(claims jwt.MapClaims) string {
		return signDBSCProof(t, jwt.SigningMethodES256, ks.ec, nil, claims)
	}

	cases := []struct {
		dbscRefusal
		storedJWK []byte
		storedAlg string
	}{
		{dbscRefusal{"RS256 proof, stored alg ES256", signDBSCProof(t, jwt.SigningMethodRS256, ks.rsa, nil, good), "stored alg"}, storedEC, "ES256"},
		{dbscRefusal{"ES256 proof, stored alg RS256", es(good), "stored alg"}, storedRSA, "RS256"},
		{dbscRefusal{"signed by another key", signDBSCProof(t, jwt.SigningMethodES256, ks.otherEC, nil, good), "token signature is invalid"}, storedEC, "ES256"},
		{dbscRefusal{"jwk header of another key", signDBSCProof(t, jwt.SigningMethodES256, ks.otherEC, ecJWK(t, ks.otherEC), good), "token signature is invalid"}, storedEC, "ES256"},
		{dbscRefusal{"tampered payload", tamperPayload(es(good), `{"jti":"c9"}`), "token signature is invalid"}, storedEC, "ES256"},
		{dbscRefusal{"wrong typ", signWithHeader(t, ks.ec, map[string]any{"typ": "JWT"}, good), "want dbsc+jwt"}, storedEC, "ES256"},
		{dbscRefusal{"alg none", noneDBSCProof(t, nil, good), "signing method none is invalid"}, storedEC, "ES256"},
		{dbscRefusal{"HS256", signDBSCProof(t, jwt.SigningMethodHS256, []byte("shared-secret-of-thirty-two-bytes"), nil, good), "signing method HS256 is invalid"}, storedEC, "ES256"},
		{dbscRefusal{"missing jti", es(jwt.MapClaims{}), "jti"}, storedEC, "ES256"},
		{dbscRefusal{"aud present and wrong", es(jwt.MapClaims{"jti": "c2", "aud": dbscRegisterURL}), "aud"}, storedEC, "ES256"},
		{dbscRefusal{"9 KiB token", es(jwt.MapClaims{"jti": "c2", "pad": strings.Repeat("a", 9*1024)}), "limit 8192"}, storedEC, "ES256"},
		{dbscRefusal{"stored JWK not JSON", es(good), "stored jwk"}, []byte("not json"), "ES256"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			proof, err := auth.VerifyDBSCRefresh(tc.token, tc.storedJWK, tc.storedAlg, dbscRefreshURL)
			if err == nil {
				t.Fatalf("accepted (%+v), want refusal containing %q", proof, tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error %q, want it to contain %q", err, tc.wantErr)
			}
		})
	}
}
