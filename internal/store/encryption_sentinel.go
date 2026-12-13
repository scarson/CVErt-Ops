// ABOUTME: Store method that writes the encryption key sentinel if absent and checks it against the configured keys.
// ABOUTME: serve and worker call it at startup; cvert-ops doctor and rotate-encryption-key read the same row.
package store

import (
	"context"
	"errors"
	"fmt"

	"github.com/scarson/cvert-ops/internal/crypto"
	generated "github.com/scarson/cvert-ops/internal/store/generated"
)

// EncryptionSentinelSetting is the system_settings key of the encryption key
// sentinel (crypto.EncryptSentinel).
const EncryptionSentinelSetting = "encryption_sentinel"

// ErrEncryptionSentinelUndecryptable means the stored sentinel decrypts with
// neither configured key: a key is not the one in use, or the stored value is
// damaged. A sentinel that decrypts shows only that a configured key matches the
// one it was first written under; it does not check the other encrypted values.
var ErrEncryptionSentinelUndecryptable = errors.New("encryption sentinel decrypts with neither SSO_ENCRYPTION_KEY nor SSO_ENCRYPTION_KEY_PREVIOUS")

// EnsureEncryptionSentinel writes the sentinel encrypted under currentKey if
// none is stored, then checks that the stored sentinel decrypts with currentKey
// or previousKey (the zero key means none). An existing sentinel is never
// changed: rotate-encryption-key re-encrypts it. Returns an error wrapping
// ErrEncryptionSentinelUndecryptable when neither key decrypts it.
func (s *Store) EnsureEncryptionSentinel(ctx context.Context, currentKey, previousKey [32]byte) error {
	if currentKey == [32]byte{} {
		return errors.New("encryption sentinel: current encryption key is required")
	}
	sentinel, err := crypto.EncryptSentinel(currentKey)
	if err != nil {
		return fmt.Errorf("encrypt encryption sentinel: %w", err)
	}

	var stored []byte
	err = s.withBypassTx(ctx, func(q *generated.Queries) error {
		if err := q.InsertSystemSettingIfAbsent(ctx, generated.InsertSystemSettingIfAbsentParams{
			Key:   EncryptionSentinelSetting,
			Value: sentinel,
		}); err != nil {
			return fmt.Errorf("insert encryption sentinel: %w", err)
		}
		// A new statement sees a sentinel that a concurrent process committed
		// after this transaction began, which the insert above waited for.
		stored, err = q.GetSystemSetting(ctx, EncryptionSentinelSetting)
		if err != nil {
			return fmt.Errorf("read encryption sentinel: %w", err)
		}
		return nil
	})
	if err != nil {
		return err
	}

	if err := crypto.DecryptSentinel(currentKey, previousKey, stored); err != nil {
		return fmt.Errorf("%w: %v", ErrEncryptionSentinelUndecryptable, err)
	}
	return nil
}
