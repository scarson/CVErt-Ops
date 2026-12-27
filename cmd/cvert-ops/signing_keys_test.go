// ABOUTME: Tests for the key source the delivery worker decrypts webhook signing secrets with.
// ABOUTME: It starts with the keys of the environment and reads the reloadable holder on every call.
package main

import (
	"encoding/hex"
	"strings"
	"testing"

	"github.com/scarson/cvert-ops/internal/config"
	"github.com/scarson/cvert-ops/internal/notify"
)

func TestReloadableSigningKeys_FollowHolder(t *testing.T) {
	t.Parallel()
	first, previous, second := [32]byte{0x01}, [32]byte{0x02}, [32]byte{0x03}
	holder := config.NewHolder(&config.ReloadableConfig{SSOEncryptionKey: first, SSOEncryptionKeyPrev: previous})
	keys := reloadableSigningKeys(holder)

	if cur, prev := keys(); cur != first || prev != previous {
		t.Errorf("keys = (%x, %x), want the holder's (%x, %x)", cur, prev, first, previous)
	}

	holder.Store(&config.ReloadableConfig{SSOEncryptionKey: second})
	if cur, prev := keys(); cur != second || prev != ([32]byte{}) {
		t.Errorf("keys after reload = (%x, %x), want (%x, zero)", cur, prev, second)
	}
}

// TestSigningKeysAtStartup covers the way from the environment's configuration, which
// validateConfig checks before serve and worker use it, to the keys.
func TestSigningKeysAtStartup(t *testing.T) {
	t.Parallel()
	current, previous := [32]byte{0x0a, 0x0b}, [32]byte{0x0c, 0x0d}

	t.Run("both keys", func(t *testing.T) {
		t.Parallel()
		keys := startupKeys(t, &config.Config{ //nolint:exhaustruct // test: only relevant fields set
			SSOEncryptionKey:         hex.EncodeToString(current[:]),
			SSOEncryptionKeyPrevious: hex.EncodeToString(previous[:]),
		})
		if cur, prev := keys(); cur != current || prev != previous {
			t.Errorf("keys = (%x, %x), want the config's (%x, %x)", cur, prev, current, previous)
		}
	})

	t.Run("no previous key", func(t *testing.T) {
		t.Parallel()
		keys := startupKeys(t, &config.Config{ //nolint:exhaustruct // test: only relevant fields set
			SSOEncryptionKey: hex.EncodeToString(current[:]),
		})
		if cur, prev := keys(); cur != current || prev != ([32]byte{}) {
			t.Errorf("keys = (%x, %x), want (%x, zero)", cur, prev, current)
		}
	})

	for name, cfg := range map[string]*config.Config{
		"missing key":          {},
		"key not hex":          {SSOEncryptionKey: "not-hex"},
		"key too short":        {SSOEncryptionKey: "abcd"},
		"previous key invalid": {SSOEncryptionKey: hex.EncodeToString(current[:]), SSOEncryptionKeyPrevious: "abcd"},
		"key all zeros":        {SSOEncryptionKey: strings.Repeat("0", 64)},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			setOtherRequiredConfig(cfg)
			if err := validateConfig(cfg); err == nil || !strings.Contains(err.Error(), "SSO_ENCRYPTION_KEY") {
				t.Errorf("validateConfig = %v, want an error that names the key", err)
			}
		})
	}
}

// startupKeys returns the key source of a process that starts with cfg.
func startupKeys(t *testing.T, cfg *config.Config) notify.EncryptionKeys {
	t.Helper()
	setOtherRequiredConfig(cfg)
	if err := validateConfig(cfg); err != nil {
		t.Fatalf("validateConfig: %v", err)
	}
	return reloadableSigningKeys(config.NewHolder(config.LoadFromConfig(cfg)))
}

// setOtherRequiredConfig sets what validateConfig needs besides the encryption keys.
func setOtherRequiredConfig(cfg *config.Config) {
	cfg.JWTSecret, cfg.AppEnv = strings.Repeat("a", 32), "development"
}
