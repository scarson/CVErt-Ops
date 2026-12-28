// ABOUTME: Webhook signing secrets at rest: generation, AES-256-GCM encryption bound to the channel, decryption.
// ABOUTME: Shared by the channel API, the delivery worker and key rotation so all use one associated data format.
package notify

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/crypto"
)

// EncryptionKeys returns the key that encrypts webhook signing secrets
// (SSO_ENCRYPTION_KEY) and the previous key (SSO_ENCRYPTION_KEY_PREVIOUS), which
// decryption falls back to; a zero previous key means there is none. It is called
// each time a secret is decrypted, so a source reading reloadable configuration
// gives the keys current at that moment.
type EncryptionKeys func() (current, previous [32]byte)

// ErrSigningSecretMissing is returned for a webhook channel with no stored signing
// secret. Its deliveries are refused until an admin rotates the secret.
var ErrSigningSecretMissing = errors.New("signing secret missing: rotate the channel secret")

// ErrSigningSecretUndecryptable is returned for a webhook channel whose stored
// signing secret decrypts with neither the current nor the previous key.
var ErrSigningSecretUndecryptable = errors.New("signing secret cannot be decrypted with the configured keys")

// IsSigningSecretError reports whether err is ErrSigningSecretMissing or
// ErrSigningSecretUndecryptable: the channel cannot sign, so nothing is sent.
func IsSigningSecretError(err error) bool {
	return errors.Is(err, ErrSigningSecretMissing) || errors.Is(err, ErrSigningSecretUndecryptable)
}

// signingSecretBytes is the length of a signing secret before hex encoding.
const signingSecretBytes = 32

// SigningSecretAAD returns the associated data a channel's signing secret is
// encrypted with. The prefix keeps the ciphertext from being accepted as another
// kind of secret; the channel ID keeps it from being moved to another channel.
func SigningSecretAAD(channelID uuid.UUID) []byte {
	return []byte("webhook_signing_secret:" + channelID.String())
}

// NewSigningSecret generates a signing secret for the channel channelID: 32
// crypto-random bytes, hex-encoded. It returns the secret and its ciphertext under
// key, bound to the channel.
func NewSigningSecret(key [32]byte, channelID uuid.UUID) (secret string, secretEnc []byte, err error) {
	raw := make([]byte, signingSecretBytes)
	if _, err := rand.Read(raw); err != nil {
		return "", nil, fmt.Errorf("generate signing secret: %w", err)
	}
	secret = hex.EncodeToString(raw)
	secretEnc, err = crypto.Encrypt(key, []byte(secret), SigningSecretAAD(channelID))
	if err != nil {
		return "", nil, fmt.Errorf("encrypt signing secret: %w", err)
	}
	return secret, secretEnc, nil
}

// decryptSigningSecret returns the plaintext of the channel's encrypted signing
// secret, or the decryption error when neither key decrypts it. The error names the
// cryptographic failure and holds no key or secret bytes.
func decryptSigningSecret(current, previous [32]byte, channelID uuid.UUID, secretEnc []byte) (string, error) {
	plain, err := crypto.DecryptWithFallback(current, previous, secretEnc, SigningSecretAAD(channelID))
	if err != nil {
		return "", err
	}
	return string(plain), nil
}
