// ABOUTME: Key source the delivery worker decrypts webhook signing secrets with.
// ABOUTME: It follows the reloadable configuration, in serve and in the standalone worker.
package main

import (
	"github.com/scarson/cvert-ops/internal/config"
	"github.com/scarson/cvert-ops/internal/notify"
)

// reloadableSigningKeys returns a key source that reads SSO_ENCRYPTION_KEY and
// SSO_ENCRYPTION_KEY_PREVIOUS from holder on every call, so a SIGHUP or admin
// reload takes effect at the next delivery.
func reloadableSigningKeys(holder *config.Holder) notify.EncryptionKeys {
	return func() (current, previous [32]byte) {
		rc := holder.Load()
		if rc == nil {
			return [32]byte{}, [32]byte{}
		}
		return rc.SSOEncryptionKey, rc.SSOEncryptionKeyPrev
	}
}
