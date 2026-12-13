# Encryption key error hints and CRLF-safe .env loading

## What was built

- `validateConfig` (`cmd/cvert-ops/main.go`) ended every encryption key error with "(generate a key with: openssl rand -hex 32)", including errors about `SSO_ENCRYPTION_KEY_PREVIOUS`. A bad previous key must be corrected to the key in use before the change; a newly generated one would decrypt nothing. The hint is now neutral: "(keys are made with: openssl rand -hex 32)".
- `config.DecodeEncryptionKey`'s all-zero message no longer adds "generate a random key", which made the startup error say "generate" twice.
- README's bash loader strips carriage returns (`. <(tr -d '\r' < .env)`): on a Windows checkout with `core.autocrlf=true`, `.env.example` and so `.env` have CRLF line ends, and sourcing them left a `\r` at the end of every value.

## Tests

`TestValidateConfig_EncryptionKeys` now fails when a previous-key error says "generate" or any error says it twice; it failed on the old wording for four cases and passes now. Runs: `go test ./cmd/cvert-ops/ -run 'TestValidateConfig|TestStartupSigningKeys|TestRunRotateEncryptionKey_RefusesInvalidKeys'`, `go test ./internal/config/`, `go test ./internal/api/ -run TestSSOEncryptionKey`: all pass.
