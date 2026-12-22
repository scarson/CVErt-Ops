// ABOUTME: Unit tests for validateConfig — JWT secret length, encryption keys and HTTPS enforcement.
// ABOUTME: Pure unit tests with no network or Postgres dependency.
package main

import (
	"strings"
	"testing"

	"github.com/scarson/cvert-ops/internal/config"
)

// testEncryptionKey is a valid SSO_ENCRYPTION_KEY: 64 hex characters, 32 bytes.
var testEncryptionKey = strings.Repeat("ab", 32)

func TestValidateConfig_JWTSecretTooShort(t *testing.T) {
	t.Parallel()
	cfg := &config.Config{ //nolint:exhaustruct // test: only relevant fields
		JWTSecret:        "short",
		SSOEncryptionKey: testEncryptionKey,
		AppEnv:           "development",
		ExternalURL:      "http://localhost:8080",
	}
	err := validateConfig(cfg)
	if err == nil {
		t.Fatal("expected error for short JWT secret")
	}
	if !strings.Contains(err.Error(), "JWT_SECRET") {
		t.Errorf("error = %q, want mention of JWT_SECRET", err)
	}
}

func TestValidateConfig_JWTSecretMinLength(t *testing.T) {
	t.Parallel()
	secret32 := strings.Repeat("a", 32)
	cfg := &config.Config{ //nolint:exhaustruct // test: only relevant fields
		JWTSecret:        secret32,
		SSOEncryptionKey: testEncryptionKey,
		AppEnv:           "development",
		ExternalURL:      "http://localhost:8080",
	}
	if err := validateConfig(cfg); err != nil {
		t.Fatalf("validateConfig with 32-byte secret: %v", err)
	}
}

func TestValidateConfig_HTTPSRequiredInProduction(t *testing.T) {
	t.Parallel()
	cfg := &config.Config{ //nolint:exhaustruct // test: only relevant fields
		JWTSecret:        strings.Repeat("a", 32),
		SSOEncryptionKey: testEncryptionKey,
		AppEnv:           "production",
		ExternalURL:      "http://app.example.com",
	}
	err := validateConfig(cfg)
	if err == nil {
		t.Fatal("expected error for HTTP in production")
	}
	if !strings.Contains(err.Error(), "https://") {
		t.Errorf("error = %q, want mention of https://", err)
	}
}

func TestValidateConfig_HTTPSAcceptedInProduction(t *testing.T) {
	t.Parallel()
	cfg := &config.Config{ //nolint:exhaustruct // test: only relevant fields
		JWTSecret:        strings.Repeat("a", 32),
		SSOEncryptionKey: testEncryptionKey,
		AppEnv:           "production",
		ExternalURL:      "https://app.example.com",
		CookieSecure:     true,
	}
	if err := validateConfig(cfg); err != nil {
		t.Fatalf("validateConfig with HTTPS in production: %v", err)
	}
}

func TestValidateConfig_CookieSecureRequired(t *testing.T) {
	t.Parallel()
	cfg := &config.Config{ //nolint:exhaustruct // test: only relevant fields
		JWTSecret:        strings.Repeat("a", 32),
		SSOEncryptionKey: testEncryptionKey,
		CookieSecure:     false,
		AppEnv:           "production",
		ExternalURL:      "https://example.com",
	}
	err := validateConfig(cfg)
	if err == nil {
		t.Fatal("expected error when CookieSecure=false in production with HTTPS")
	}
	if !strings.Contains(err.Error(), "COOKIE_SECURE") {
		t.Errorf("error should mention COOKIE_SECURE, got: %v", err)
	}
}

func TestValidateConfig_CookieSecureNotRequiredInDev(t *testing.T) {
	t.Parallel()
	cfg := &config.Config{ //nolint:exhaustruct // test: only relevant fields
		JWTSecret:        strings.Repeat("a", 32),
		SSOEncryptionKey: testEncryptionKey,
		CookieSecure:     false,
		AppEnv:           "development",
		ExternalURL:      "http://localhost:8080",
	}
	if err := validateConfig(cfg); err != nil {
		t.Errorf("should not require CookieSecure in development: %v", err)
	}
}

func TestValidateConfig_DevModeHTTPBypass(t *testing.T) {
	t.Parallel()
	cfg := &config.Config{ //nolint:exhaustruct // test: only relevant fields
		JWTSecret:        strings.Repeat("a", 32),
		SSOEncryptionKey: testEncryptionKey,
		AppEnv:           "development",
		ExternalURL:      "http://localhost:8080",
	}
	if err := validateConfig(cfg); err != nil {
		t.Fatalf("validateConfig dev mode with HTTP: %v", err)
	}
}

// TestValidateConfig_EncryptionKeys covers SSO_ENCRYPTION_KEY, which serve and
// worker require because it encrypts SSO client secrets, TOTP secrets and webhook
// signing secrets, and the optional SSO_ENCRYPTION_KEY_PREVIOUS, which must be a
// valid key when it is set.
func TestValidateConfig_EncryptionKeys(t *testing.T) {
	t.Parallel()
	refused := []struct {
		name, key, previous, wantVariable string
	}{
		{"missing key", "", "", "SSO_ENCRYPTION_KEY"},
		{"key not hex", strings.Repeat("zz", 32), "", "SSO_ENCRYPTION_KEY"},
		{"key too short", strings.Repeat("ab", 16), "", "SSO_ENCRYPTION_KEY"},
		{"key too long", strings.Repeat("ab", 33), "", "SSO_ENCRYPTION_KEY"},
		{"previous key not hex", testEncryptionKey, strings.Repeat("zz", 32), "SSO_ENCRYPTION_KEY_PREVIOUS"},
		{"previous key wrong length", testEncryptionKey, strings.Repeat("cd", 16), "SSO_ENCRYPTION_KEY_PREVIOUS"},
		{"key all zeros", strings.Repeat("0", 64), "", "SSO_ENCRYPTION_KEY is all zeros"},
		{"previous key all zeros", testEncryptionKey, strings.Repeat("0", 64), "SSO_ENCRYPTION_KEY_PREVIOUS is all zeros"},
	}
	for _, tc := range refused {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg := &config.Config{ //nolint:exhaustruct // test: only relevant fields
				JWTSecret:                strings.Repeat("a", 32),
				SSOEncryptionKey:         tc.key,
				SSOEncryptionKeyPrevious: tc.previous,
				AppEnv:                   "development",
				ExternalURL:              "http://localhost:8080",
			}
			err := validateConfig(cfg)
			if err == nil {
				t.Fatal("validateConfig accepted the config, want an error")
			}
			if !strings.Contains(err.Error(), tc.wantVariable) {
				t.Errorf("error = %q, want it to name %s", err, tc.wantVariable)
			}
			if !strings.Contains(err.Error(), "openssl rand -hex 32") {
				t.Errorf("error = %q, want it to say how to generate a key", err)
			}
			if n := strings.Count(err.Error(), "64 hex characters"); n > 1 {
				t.Errorf("error = %q states the length requirement %d times", err, n)
			}
			// The previous key must be the key in use before the change: a newly
			// generated one would decrypt nothing.
			if strings.HasPrefix(tc.wantVariable, "SSO_ENCRYPTION_KEY_PREVIOUS") && strings.Contains(err.Error(), "generate") {
				t.Errorf("error = %q tells the operator to generate a previous key", err)
			}
			if n := strings.Count(err.Error(), "generate"); n > 1 {
				t.Errorf("error = %q says generate %d times", err, n)
			}
		})
	}

	t.Run("valid key and previous key", func(t *testing.T) {
		t.Parallel()
		cfg := &config.Config{ //nolint:exhaustruct // test: only relevant fields
			JWTSecret:                strings.Repeat("a", 32),
			SSOEncryptionKey:         testEncryptionKey,
			SSOEncryptionKeyPrevious: strings.Repeat("cd", 32),
			AppEnv:                   "development",
			ExternalURL:              "http://localhost:8080",
		}
		if err := validateConfig(cfg); err != nil {
			t.Fatalf("validateConfig with valid keys: %v", err)
		}
	})
}

func TestValidateConfig_LogLevel(t *testing.T) {
	t.Parallel()
	for level, valid := range map[string]bool{"debug": true, "WARN": true, "": true, "verbose": false, "warning": false} {
		cfg := &config.Config{ //nolint:exhaustruct // test: only relevant fields
			JWTSecret:        strings.Repeat("a", 32),
			SSOEncryptionKey: testEncryptionKey,
			AppEnv:           "development",
			LogLevel:         level,
		}
		err := validateConfig(cfg)
		if valid && err != nil {
			t.Errorf("LOG_LEVEL=%q: %v", level, err)
		}
		if !valid && (err == nil || !strings.Contains(err.Error(), "LOG_LEVEL")) {
			t.Errorf("LOG_LEVEL=%q: error = %v, want one naming LOG_LEVEL", level, err)
		}
	}
}
