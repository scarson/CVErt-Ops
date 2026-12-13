// ABOUTME: The encryption key sentinel: a fixed value encrypted under SSO_ENCRYPTION_KEY and stored in the database.
// ABOUTME: If it decrypts with neither configured key, the keys are not the ones the stored secrets were encrypted with.
package crypto

// sentinelPlaintext is what the sentinel encrypts. Only successful decryption
// matters; the content is never compared.
var sentinelPlaintext = []byte("cvert-ops encryption key sentinel")

// sentinelAAD binds the sentinel's ciphertext to its purpose, so no other
// encrypted value is accepted as the sentinel.
var sentinelAAD = []byte("encryption_sentinel")

// EncryptSentinel returns a new encryption of the sentinel under key.
func EncryptSentinel(key [32]byte) ([]byte, error) {
	return Encrypt(key, sentinelPlaintext, sentinelAAD)
}

// DecryptSentinel returns nil if value is a sentinel encrypted under currentKey
// or, when previousKey is not the zero key, under previousKey.
func DecryptSentinel(currentKey, previousKey [32]byte, value []byte) error {
	_, err := DecryptWithFallback(currentKey, previousKey, value, sentinelAAD)
	return err
}
