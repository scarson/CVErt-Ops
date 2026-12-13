// ABOUTME: Decodes the hex encryption keys SSO_ENCRYPTION_KEY and SSO_ENCRYPTION_KEY_PREVIOUS.
// ABOUTME: Errors name the variable and give a length or a position, never a character of the key.
package config

import (
	"encoding/hex"
	"fmt"
)

// encryptionKeyHexLength is the length of a 32-byte key in hex, as
// `openssl rand -hex 32` prints it.
const encryptionKeyHexLength = 64

// DecodeEncryptionKey decodes value, the hex form of a 32-byte AES key held in
// the environment variable name. It refuses an empty value, a value that is not
// 64 hex digits, and the all-zero key, which the code reads as "no key": a zero
// previous key disables decryption fallback, and a zero current key would
// encrypt under a key anyone knows. An error names the variable and gives the
// value's length or the position of the first character that is not a hex
// digit, never a character of the value.
func DecodeEncryptionKey(value, name string) ([32]byte, error) {
	var key [32]byte
	if value == "" {
		return key, fmt.Errorf("%s is not set", name)
	}
	// Checked before the length: up to the first non-hex byte every byte is
	// ASCII, so its byte index is also its character index, and after this loop
	// the byte length is the character count.
	for i := range len(value) {
		if !isHexDigit(value[i]) {
			return key, fmt.Errorf("%s: the character at index %d (counting from 0) is not a hex digit", name, i)
		}
	}
	if len(value) != encryptionKeyHexLength {
		return key, fmt.Errorf("%s has %d characters; it must be %d hex characters (32 bytes)", name, len(value), encryptionKeyHexLength)
	}
	// The value is 64 hex digits, so decoding cannot fail; the decoder's error
	// would quote a character of the key, so it is not wrapped.
	if _, err := hex.Decode(key[:], []byte(value)); err != nil {
		return [32]byte{}, fmt.Errorf("%s is not valid hex", name)
	}
	if key == ([32]byte{}) {
		return key, fmt.Errorf("%s is all zeros, which means no key; generate a random key", name)
	}
	return key, nil
}

// EncryptionKeys decodes SSO_ENCRYPTION_KEY, which is required, and
// SSO_ENCRYPTION_KEY_PREVIOUS, which is optional: unset, it gives the zero key,
// which means there is no previous key. On error both keys are zero.
func (c *Config) EncryptionKeys() (current, previous [32]byte, err error) {
	current, err = DecodeEncryptionKey(c.SSOEncryptionKey, "SSO_ENCRYPTION_KEY")
	if err != nil {
		return [32]byte{}, [32]byte{}, err
	}
	if c.SSOEncryptionKeyPrevious != "" {
		previous, err = DecodeEncryptionKey(c.SSOEncryptionKeyPrevious, "SSO_ENCRYPTION_KEY_PREVIOUS")
		if err != nil {
			return [32]byte{}, [32]byte{}, err
		}
	}
	return current, previous, nil
}

func isHexDigit(b byte) bool {
	return ('0' <= b && b <= '9') || ('a' <= b && b <= 'f') || ('A' <= b && b <= 'F')
}
