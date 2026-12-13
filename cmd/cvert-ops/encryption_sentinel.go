// ABOUTME: Startup step of serve and worker that writes the encryption key sentinel if absent and checks it.
// ABOUTME: cvert-ops doctor reads the sentinel to tell whether the configured keys are the ones in use.
package main

import (
	"context"
	"errors"
	"fmt"

	"github.com/scarson/cvert-ops/internal/config"
	"github.com/scarson/cvert-ops/internal/store"
)

// ensureStartupEncryptionSentinel writes the encryption sentinel under
// SSO_ENCRYPTION_KEY if none is stored, and checks that the stored one decrypts
// with SSO_ENCRYPTION_KEY or SSO_ENCRYPTION_KEY_PREVIOUS. The caller refuses to
// start on any error: with a key that is not the one in use, the process would
// fail every TOTP sign-in, SSO login and signed webhook delivery whose secret is
// under the key in use.
func ensureStartupEncryptionSentinel(ctx context.Context, st *store.Store, cfg *config.Config) error {
	current, previous, err := cfg.EncryptionKeys()
	if err != nil {
		return err
	}
	err = st.EnsureEncryptionSentinel(ctx, current, previous)
	if errors.Is(err, store.ErrEncryptionSentinelUndecryptable) {
		return fmt.Errorf("refusing to start: %w. Either a configured key is not the key in use "+
			"(set SSO_ENCRYPTION_KEY to the key in use or, during a key change, the old key as "+
			"SSO_ENCRYPTION_KEY_PREVIOUS), or the stored sentinel is damaged; "+
			"see docs/deployment/runbooks/secret-rotation.md, which covers both and a lost key", err)
	}
	if err != nil {
		return fmt.Errorf("refusing to start: %w", err)
	}
	return nil
}
