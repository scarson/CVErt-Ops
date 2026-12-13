// ABOUTME: Tests for DecodeEncryptionKey and Config.EncryptionKeys: accepted keys, refusals,
// ABOUTME: error detail, and that no error holds a character of the key.
package config

import (
	"encoding/hex"
	"fmt"
	"strings"
	"testing"
)

// validKeyHex is a 32-byte key that is not all zeros.
var validKeyHex = strings.Repeat("0123456789abcdef", 4)

func TestDecodeEncryptionKey_Valid(t *testing.T) {
	t.Parallel()
	for _, value := range []string{validKeyHex, strings.ToUpper(validKeyHex)} {
		key, err := DecodeEncryptionKey(value, "TEST_KEY")
		if err != nil {
			t.Fatalf("DecodeEncryptionKey(%q): %v", value, err)
		}
		if got := hex.EncodeToString(key[:]); got != validKeyHex {
			t.Errorf("DecodeEncryptionKey(%q) = %s, want %s", value, got, validKeyHex)
		}
	}
}

func TestDecodeEncryptionKey_Refused(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, value, want string
	}{
		{"empty", "", "TEST_KEY is not set"},
		{"too short", strings.Repeat("ab", 16), "TEST_KEY has 32 characters; it must be 64 hex characters (32 bytes)"},
		{"odd length", strings.Repeat("a", 63), "TEST_KEY has 63 characters; it must be 64 hex characters (32 bytes)"},
		{"too long", strings.Repeat("ab", 33), "TEST_KEY has 66 characters; it must be 64 hex characters (32 bytes)"},
		{"not hex", "abcde~" + strings.Repeat("a", 58), "TEST_KEY: the character at index 5 (counting from 0) is not a hex digit"},
		{"not hex and wrong length", "~~", "TEST_KEY: the character at index 0 (counting from 0) is not a hex digit"},
		{"all zeros", strings.Repeat("0", 64), "TEST_KEY is all zeros, which means no key; generate a random key"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			key, err := DecodeEncryptionKey(tc.value, "TEST_KEY")
			if err == nil {
				t.Fatalf("DecodeEncryptionKey accepted %q", tc.value)
			}
			if err.Error() != tc.want {
				t.Errorf("error = %q, want %q", err, tc.want)
			}
			if key != ([32]byte{}) {
				t.Errorf("key = %x with an error, want zero", key)
			}
		})
	}
}

// TestDecodeEncryptionKey_ErrorOmitsKey keeps the key out of the error, which
// serve and worker print at startup and the API logs. The hex decoder's own
// error quotes the offending character, as 'c' and as U+XXXX; '~' and U+00E9
// (e with acute accent, two bytes in UTF-8) cannot occur in this function's messages.
func TestDecodeEncryptionKey_ErrorOmitsKey(t *testing.T) {
	t.Parallel()
	for _, probe := range []rune{'~', rune(0xe9)} {
		for _, value := range []string{
			strings.Repeat("ab", 31) + "a" + string(probe), // right length in characters
			string(probe) + strings.Repeat("ab", 10),
		} {
			_, err := DecodeEncryptionKey(value, "TEST_KEY")
			if err == nil {
				t.Fatalf("DecodeEncryptionKey accepted %q", value)
			}
			for _, leak := range []string{string(probe), fmt.Sprintf("%q", probe), fmt.Sprintf("%U", probe)} {
				if strings.Contains(err.Error(), leak) {
					t.Errorf("error %q contains %s, from the key", err, leak)
				}
			}
		}
	}
}

func TestConfigEncryptionKeys(t *testing.T) {
	t.Parallel()
	previousHex := strings.Repeat("fedcba9876543210", 4)

	t.Run("current and previous", func(t *testing.T) {
		t.Parallel()
		cfg := &Config{SSOEncryptionKey: validKeyHex, SSOEncryptionKeyPrevious: previousHex} //nolint:exhaustruct // test: only the keys
		current, previous, err := cfg.EncryptionKeys()
		if err != nil {
			t.Fatalf("EncryptionKeys: %v", err)
		}
		if hex.EncodeToString(current[:]) != validKeyHex || hex.EncodeToString(previous[:]) != previousHex {
			t.Errorf("keys = (%x, %x), want (%s, %s)", current, previous, validKeyHex, previousHex)
		}
	})

	t.Run("no previous key", func(t *testing.T) {
		t.Parallel()
		cfg := &Config{SSOEncryptionKey: validKeyHex} //nolint:exhaustruct // test: only the keys
		_, previous, err := cfg.EncryptionKeys()
		if err != nil {
			t.Fatalf("EncryptionKeys: %v", err)
		}
		if previous != ([32]byte{}) {
			t.Errorf("previous = %x, want zero", previous)
		}
	})

	for name, tc := range map[string]struct{ current, previous, wantVariable string }{
		"missing current":  {"", "", "SSO_ENCRYPTION_KEY is not set"},
		"zero current":     {strings.Repeat("0", 64), "", "SSO_ENCRYPTION_KEY is all zeros"},
		"invalid previous": {validKeyHex, "abcd", "SSO_ENCRYPTION_KEY_PREVIOUS has 4 characters"},
		"zero previous":    {validKeyHex, strings.Repeat("0", 64), "SSO_ENCRYPTION_KEY_PREVIOUS is all zeros"},
		"previous not hex": {validKeyHex, "~" + strings.Repeat("a", 63), "SSO_ENCRYPTION_KEY_PREVIOUS: the character at index 0"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			cfg := &Config{SSOEncryptionKey: tc.current, SSOEncryptionKeyPrevious: tc.previous} //nolint:exhaustruct // test: only the keys
			current, previous, err := cfg.EncryptionKeys()
			if err == nil || !strings.Contains(err.Error(), tc.wantVariable) {
				t.Errorf("EncryptionKeys error = %v, want one containing %q", err, tc.wantVariable)
			}
			if current != ([32]byte{}) || previous != ([32]byte{}) {
				t.Errorf("keys = (%x, %x) with an error, want zero", current, previous)
			}
		})
	}
}
