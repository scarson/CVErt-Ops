// ABOUTME: Key sources the delivery worker decrypts webhook signing secrets with.
// ABOUTME: serve follows its reloadable configuration; the standalone worker keeps the keys it started with.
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

// startupSigningKeys returns a key source giving the keys in cfg, decoded once. A
// key change takes effect when the process restarts. SSO_ENCRYPTION_KEY is
// required; an unset SSO_ENCRYPTION_KEY_PREVIOUS gives the zero key, which means
// none.
func startupSigningKeys(cfg *config.Config) (notify.EncryptionKeys, error) {
	current, err := parseHexKey(cfg.SSOEncryptionKey, "SSO_ENCRYPTION_KEY")
	if err != nil {
		return nil, err
	}
	var previous [32]byte
	if cfg.SSOEncryptionKeyPrevious != "" {
		previous, err = parseHexKey(cfg.SSOEncryptionKeyPrevious, "SSO_ENCRYPTION_KEY_PREVIOUS")
		if err != nil {
			return nil, err
		}
	}
	return func() (c, p [32]byte) { return current, previous }, nil
}
