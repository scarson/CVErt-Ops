// ABOUTME: Tests for the ReloadConfig function used by SIGHUP and admin API.
// ABOUTME: Cross-platform — not build-tagged since ReloadConfig compiles everywhere.
package config

import (
	"bytes"
	"strings"
	"sync"
	"testing"
)

func TestReloadConfig_UpdatesHolder(t *testing.T) {
	initial := &ReloadableConfig{LogLevel: "info", SMTPHost: "old.example.com"}
	holder := NewHolder(initial)

	content := strings.Join([]string{
		"JWT_SECRET=this-is-a-secret-that-is-at-least-32-bytes-long",
		"LOG_LEVEL=debug",
		"SMTP_HOST=new.example.com",
	}, "\n")
	path := writeTemp(t, content)

	ReloadConfig(holder, path, nil)

	got := holder.Load()
	if got.LogLevel != "debug" {
		t.Errorf("LogLevel = %q, want %q", got.LogLevel, "debug")
	}
	if got.SMTPHost != "new.example.com" {
		t.Errorf("SMTPHost = %q, want %q", got.SMTPHost, "new.example.com")
	}
	if string(got.JWTSecret) != "this-is-a-secret-that-is-at-least-32-bytes-long" {
		t.Errorf("JWTSecret = %q", got.JWTSecret)
	}
}

// TestReloadConfig_KeepsLoadedPreviousEncryptionKey pins the behaviour that the
// key rotation procedure relies on: a reload sets a key only from a non-empty value,
// so removing SSO_ENCRYPTION_KEY_PREVIOUS from the secrets file, or emptying it,
// does not remove the loaded previous key. Only a restart does.
func TestReloadConfig_KeepsLoadedPreviousEncryptionKey(t *testing.T) {
	current := [32]byte{1}
	previous := [32]byte{2}
	reloaded := strings.Repeat("03", 32)

	for name, content := range map[string]string{
		"omitted": "SSO_ENCRYPTION_KEY=" + reloaded,
		"empty":   "SSO_ENCRYPTION_KEY=" + reloaded + "\nSSO_ENCRYPTION_KEY_PREVIOUS=",
	} {
		t.Run(name, func(t *testing.T) {
			holder := NewHolder(&ReloadableConfig{SSOEncryptionKey: current, SSOEncryptionKeyPrev: previous})

			ReloadConfig(holder, writeTemp(t, content), nil)

			got := holder.Load()
			if got.SSOEncryptionKey != [32]byte(bytes.Repeat([]byte{3}, 32)) {
				t.Errorf("SSOEncryptionKey = %x, want the reloaded key", got.SSOEncryptionKey)
			}
			if got.SSOEncryptionKeyPrev != previous {
				t.Errorf("SSOEncryptionKeyPrev = %x, want the loaded previous key %x", got.SSOEncryptionKeyPrev, previous)
			}
		})
	}
}

// TestReloadConfig_PreviousJWTSecret covers the end of a JWT secret rotation: once the
// secrets file no longer names a previous secret, a reload stops accepting it.
func TestReloadConfig_PreviousJWTSecret(t *testing.T) {
	const (
		current  = "JWT_SECRET=current-secret-that-is-at-least-32-bytes"
		previous = "JWT_SECRET_PREVIOUS=previous-secret-that-is-at-least-32-bytes"
	)
	previousSecret := strings.TrimPrefix(previous, "JWT_SECRET_PREVIOUS=")

	for _, tc := range []struct {
		name string
		// environment is the previous secret the process started with.
		environment string
		// files are the successive contents of the secrets file, one reload each.
		files []string
		want  string
	}{
		{"removed from the file", "", []string{current + "\n" + previous, current}, ""},
		{"emptied in the file", "", []string{current + "\n" + previous, current + "\nJWT_SECRET_PREVIOUS="}, ""},
		{"only JWT line removed from the file", "", []string{previous, "LOG_LEVEL=info"}, ""},
		{"kept in the file", "", []string{current + "\n" + previous, current + "\n" + previous}, previousSecret},
		{"from the environment, file sets the current secret", previousSecret, []string{current}, ""},
		{"from the environment, emptied in the file", previousSecret, []string{"JWT_SECRET_PREVIOUS="}, ""},
		{"from the environment, file names no JWT secret", previousSecret, []string{"SMTP_HOST=mail.example.com"}, previousSecret},
	} {
		t.Run(tc.name, func(t *testing.T) {
			holder := NewHolder(LoadFromConfig(&Config{ //nolint:exhaustruct // test: only the JWT secrets
				JWTSecret:         "startup-secret-that-is-at-least-32-bytes",
				JWTSecretPrevious: tc.environment,
			}))
			for _, content := range tc.files {
				ReloadConfig(holder, writeTemp(t, content), nil)
			}
			if got := string(holder.Load().JWTSecretPrevious); got != tc.want {
				t.Errorf("JWTSecretPrevious = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestReloadConfig_InvalidConfig_KeepsOld(t *testing.T) {
	initial := &ReloadableConfig{LogLevel: "info", SMTPHost: "keep.example.com"}
	holder := NewHolder(initial)

	// JWT_SECRET too short — LoadFromSecretsFile should fail.
	content := "JWT_SECRET=short"
	path := writeTemp(t, content)

	ReloadConfig(holder, path, nil)

	got := holder.Load()
	if got.LogLevel != "info" {
		t.Errorf("LogLevel = %q, want %q (should keep old config)", got.LogLevel, "info")
	}
	if got.SMTPHost != "keep.example.com" {
		t.Errorf("SMTPHost = %q, want %q (should keep old config)", got.SMTPHost, "keep.example.com")
	}
}

func TestReloadConfig_PanicRecovery(t *testing.T) {
	// Pass a nil holder — dereferencing it inside ReloadConfig would panic.
	// ReloadConfig should recover and not propagate the panic.
	content := strings.Join([]string{
		"JWT_SECRET=this-is-a-secret-that-is-at-least-32-bytes-long",
		"LOG_LEVEL=debug",
	}, "\n")
	path := writeTemp(t, content)

	// Should not panic — recovered internally.
	ReloadConfig(nil, path, nil)
}

func TestReloadConfig_NoSecretsFile_NoOp(t *testing.T) {
	initial := &ReloadableConfig{LogLevel: "info"}
	holder := NewHolder(initial)

	ReloadConfig(holder, "", nil)

	got := holder.Load()
	if got.LogLevel != "info" {
		t.Errorf("LogLevel = %q, want %q (should be unchanged)", got.LogLevel, "info")
	}
}

func TestReloadConfig_CallsApply(t *testing.T) {
	initial := &ReloadableConfig{LogLevel: "info"}
	holder := NewHolder(initial)

	content := strings.Join([]string{
		"JWT_SECRET=this-is-a-secret-that-is-at-least-32-bytes-long",
		"LOG_LEVEL=debug",
	}, "\n")
	path := writeTemp(t, content)

	called := false
	apply := func() { called = true }

	ReloadConfig(holder, path, apply)

	if !called {
		t.Error("apply function was not called after successful reload")
	}
}

func TestReloadConfig_ApplyNotCalledOnFailure(t *testing.T) {
	initial := &ReloadableConfig{LogLevel: "info"}
	holder := NewHolder(initial)

	// Invalid secrets file — reload should fail.
	content := "JWT_SECRET=short"
	path := writeTemp(t, content)

	called := false
	apply := func() { called = true }

	ReloadConfig(holder, path, apply)

	if called {
		t.Error("apply function should not be called when reload fails")
	}
}

func TestReloadConfig_MissingFile_KeepsOld(t *testing.T) {
	initial := &ReloadableConfig{LogLevel: "info"}
	holder := NewHolder(initial)

	ReloadConfig(holder, "/nonexistent/secrets.env", nil)

	got := holder.Load()
	if got.LogLevel != "info" {
		t.Errorf("LogLevel = %q, want %q (should keep old config)", got.LogLevel, "info")
	}
}

func TestReloadConfig_ConcurrentReloadsApplyInOrder(t *testing.T) {
	t.Parallel()
	path := writeTempSecretsFile(t, "SMTP_HOST=mail.example.com\n")
	holder := NewHolder(&ReloadableConfig{}) //nolint:exhaustruct // every setting comes from the file

	// applied has no lock of its own: the race detector reports overlapping calls.
	var applied *ReloadableConfig
	var wg sync.WaitGroup
	for range 50 {
		wg.Go(func() {
			ReloadConfig(holder, path, func() { applied = holder.Load() })
		})
	}
	wg.Wait()
	if applied != holder.Load() {
		t.Error("the config applied last is not the one stored last")
	}
}
