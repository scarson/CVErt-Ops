#!/usr/bin/env bash
# ABOUTME: Generates a self-signed TLS certificate for localhost in .dev-tls/ (Vite over HTTPS for DBSC testing)
# ABOUTME: and prints its SPKI pin for Chrome's --ignore-certificate-errors-spki-list. Reuses an unexpired certificate.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"

# Paths are relative to the repository root: MSYS_NO_PATHCONV below stops Git
# Bash converting /c/... paths for a native openssl.exe.
cd "$REPO_ROOT"
OUT_DIR=".dev-tls"
CERT_FILE="$OUT_DIR/cert.pem"
KEY_FILE="$OUT_DIR/key.pem"

# Messages go to stderr, so that stdout carries only the pin:
#   PIN=$(bash scripts/dev-tls-cert.sh)
if ! command -v openssl >/dev/null 2>&1; then
    echo "openssl not found on PATH. Install it (Git for Windows includes it) and rerun." >&2
    exit 1
fi

if [ -f "$CERT_FILE" ] && [ -f "$KEY_FILE" ] && openssl x509 -in "$CERT_FILE" -noout -checkend 86400 >/dev/null 2>&1; then
    echo "TLS certificate already exists at $REPO_ROOT/$CERT_FILE and is valid for more than a day; reusing it." >&2
    echo "Delete $OUT_DIR/ to regenerate (the pin changes)." >&2
else
    echo "Generating a self-signed TLS certificate for localhost and 127.0.0.1 (30 days)..." >&2
    mkdir -p "$OUT_DIR"
    # MSYS_NO_PATHCONV prevents Git Bash on Windows from mangling /CN= as a file path.
    # openssl req marks a self-signed certificate CA:TRUE by default; this one is a
    # server certificate only, so it states CA:FALSE and the serverAuth usage.
    # openssl prints key-generation progress on stderr, so stderr is shown only on failure.
    if ! req_output="$(MSYS_NO_PATHCONV=1 openssl req -new -x509 -nodes \
        -newkey rsa:2048 \
        -days 30 \
        -subj "/CN=localhost" \
        -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
        -addext "basicConstraints=critical,CA:FALSE" \
        -addext "extendedKeyUsage=serverAuth" \
        -keyout "$KEY_FILE" \
        -out "$CERT_FILE" \
        2>&1)"; then
        echo "openssl req failed:" >&2
        echo "$req_output" >&2
        rm -f "$KEY_FILE" "$CERT_FILE"
        exit 1
    fi
    chmod 600 "$KEY_FILE"
    chmod 644 "$CERT_FILE"
    echo "Created $REPO_ROOT/$CERT_FILE and $REPO_ROOT/$KEY_FILE" >&2
fi

echo "SPKI pin (base64 SHA-256 of the SubjectPublicKeyInfo), for --ignore-certificate-errors-spki-list:" >&2
openssl x509 -in "$CERT_FILE" -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | base64
