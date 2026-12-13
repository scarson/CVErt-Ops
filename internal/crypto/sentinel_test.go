// ABOUTME: Tests for the encryption key sentinel: a value that shows whether the configured keys are the ones in use.
// ABOUTME: Covers decryption with the current or previous key, a wrong key, and a value bound to other associated data.
package crypto

import (
	"testing"
)

func TestSentinel_DecryptsWithTheKeyItWasEncryptedWith(t *testing.T) {
	t.Parallel()
	key := testKey(t)
	value, err := EncryptSentinel(key)
	if err != nil {
		t.Fatalf("EncryptSentinel: %v", err)
	}
	if err := DecryptSentinel(key, [32]byte{}, value); err != nil {
		t.Errorf("DecryptSentinel with the current key: %v", err)
	}
}

func TestSentinel_DecryptsWithThePreviousKey(t *testing.T) {
	t.Parallel()
	oldKey, newKey := testKey(t), testKey(t)
	value, err := EncryptSentinel(oldKey)
	if err != nil {
		t.Fatalf("EncryptSentinel: %v", err)
	}
	if err := DecryptSentinel(newKey, oldKey, value); err != nil {
		t.Errorf("DecryptSentinel with the old key as previous: %v", err)
	}
}

func TestSentinel_FailsWithNeitherKey(t *testing.T) {
	t.Parallel()
	value, err := EncryptSentinel(testKey(t))
	if err != nil {
		t.Fatalf("EncryptSentinel: %v", err)
	}
	if err := DecryptSentinel(testKey(t), [32]byte{}, value); err == nil {
		t.Error("DecryptSentinel succeeded with an unrelated current key and no previous key")
	}
	if err := DecryptSentinel(testKey(t), testKey(t), value); err == nil {
		t.Error("DecryptSentinel succeeded with two unrelated keys")
	}
}

// TestSentinel_RejectsValueWithOtherAssociatedData checks that a value encrypted
// under the right key for another purpose is not accepted as the sentinel.
func TestSentinel_RejectsValueWithOtherAssociatedData(t *testing.T) {
	t.Parallel()
	key := testKey(t)
	value, err := Encrypt(key, []byte("some other secret"), []byte("webhook_signing_secret:x"))
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if err := DecryptSentinel(key, [32]byte{}, value); err == nil {
		t.Error("DecryptSentinel accepted a value encrypted with other associated data")
	}
}

func TestSentinel_EncryptionsDiffer(t *testing.T) {
	t.Parallel()
	key := testKey(t)
	a, err := EncryptSentinel(key)
	if err != nil {
		t.Fatalf("EncryptSentinel: %v", err)
	}
	b, err := EncryptSentinel(key)
	if err != nil {
		t.Fatalf("EncryptSentinel: %v", err)
	}
	if string(a) == string(b) {
		t.Error("two sentinel encryptions are identical; the nonce must be random")
	}
}
