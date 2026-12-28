# DBSC commit 5: proof verification

Plan: `dev/plans/2026-12-13-dbsc-implementation-plan.md`, Task 6 (the execution table's commit 5).

## What was built

`internal/auth/dbsc.go` verifies DBSC proofs (`dbsc+jwt`). The logic comes from the prototype (`dev/prototypes/dbsc/proof.go`).

- `VerifyDBSCRegistration(token, audience)` verifies a registration proof with the key in the token's own `jwk` header. It returns the challenge (`jti`), the algorithm, and the JWK exactly as sent.
- `VerifyDBSCRefresh(token, storedJWK, storedAlg, audience)` verifies a refresh proof against the session's stored key. A token whose `alg` differs from the stored algorithm is refused. A `jwk` header on a refresh proof is ignored.
- Rules shared by both:
  - A token over 8 KiB is refused before parsing.
  - Parsing is pinned to ES256 and RS256 (`jwt.WithValidMethods`).
  - `typ` must be `dbsc+jwt`.
  - `jti` must be a non-empty string.
  - `aud` may be absent. If present, it must be a string equal to the endpoint's absolute URL.
- JWK rules:
  - EC keys must be P-256 with 32-byte coordinates, parsed with `ecdsa.ParseUncompressedPublicKey`, so a point not on the curve is refused.
  - RSA keys must have at least 2048 bits and an `e` between 3 and 2^31−1.
  - A JWK with any private member is refused: `d`, `p`, `q`, `dp`, `dq`, `qi`, `oth`.

## Decisions not in the plan

- **`oth` refused.** The RSA multi-prime private member is refused along with the six the plan lists.
- **Non-string `aud` refused.** Chrome 158 sends no `aud`. A browser that sends one sends a string.
- **Exact `jwk` lookup.** The header's `jwk` member is read by its exact name, through a `map[string]json.RawMessage`. Go's JSON struct decoding matches field names case-insensitively, so `JWK` or `Jwk` would otherwise have been accepted as the key. This is not exploitable, since the header is signed, but it is now consistent with the exact-name matching of the JWK members.

## Tests

`internal/auth/dbsc_test.go` has 6 top-level tests with 42 subtests: 30 registration refusals and 12 refresh refusals. Each refusal asserts a substring of the error message, so a case cannot pass because some other check refused it. The signing helper is `dbsc_testhelpers_test.go` (37 lines).

## Reviews

Spec review: compliant. Its one observation, the case-insensitive `jwk` lookup, was fixed test-first.

## Verification

V5 (`go test ./internal/auth -count=1`) passes, and golangci-lint reports 0 issues.
