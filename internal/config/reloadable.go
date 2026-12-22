// ABOUTME: Hot-reloadable configuration fields updated by SIGHUP or admin API.
// ABOUTME: Stored behind atomic.Pointer — readers never block, writers swap atomically.
package config

import (
	"bufio"
	"fmt"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
)

// ReloadableConfig holds only the fields that can be updated at runtime
// without restarting the process.
type ReloadableConfig struct {
	JWTSecret            []byte
	JWTSecretPrevious    []byte
	SSOEncryptionKey     [32]byte
	SSOEncryptionKeyPrev [32]byte
	LogLevel             string
	SMTPHost             string
	SMTPPort             int
	SMTPFrom             string
	SMTPUsername         string
	SMTPPassword         string
	SMTPTLS              bool
	SIEMSyslogAddr       string // e.g., "udp://splunk:514"; empty = disabled
	SIEMSyslogFormat     string // "json" (default) or "cef"

	// jwtPreviousFromFile records that JWTSecretPrevious came from the secrets file, so
	// that removing its line there removes the secret.
	jwtPreviousFromFile bool
}

// Holder provides atomic access to hot-reloadable configuration.
type Holder struct {
	ptr atomic.Pointer[ReloadableConfig]
	// reloading admits one ReloadConfig at a time, so that the settings applied last are
	// those of the config stored last.
	reloading sync.Mutex
}

// NewHolder creates a Holder seeded with the given initial config.
func NewHolder(initial *ReloadableConfig) *Holder {
	h := &Holder{}
	h.ptr.Store(initial)
	return h
}

// Load returns the current ReloadableConfig snapshot. Safe for concurrent use.
func (h *Holder) Load() *ReloadableConfig {
	return h.ptr.Load()
}

// Store atomically replaces the current config with cfg. Safe for concurrent use.
func (h *Holder) Store(cfg *ReloadableConfig) {
	h.ptr.Store(cfg)
}

// LoadFromSecretsFile parses a secrets file (one KEY=VALUE per line) and returns
// a ReloadableConfig. Comments (#) and blank lines are skipped. Returns an error
// on any other line that is not KEY=VALUE, and on invalid values, so the caller can keep
// the previous config.
func LoadFromSecretsFile(path string, baseline *ReloadableConfig) (*ReloadableConfig, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open secrets file: %w", err)
	}
	defer func() { _ = f.Close() }()

	kv := make(map[string]string)
	scanner := bufio.NewScanner(f)
	for lineNumber := 1; scanner.Scan(); lineNumber++ {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		key = strings.TrimSpace(key)
		if !ok || key == "" {
			// The line itself may hold a secret, so the error gives only its number.
			return nil, fmt.Errorf("secrets file line %d is not KEY=VALUE", lineNumber)
		}
		kv[key] = strings.TrimSpace(value)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read secrets file: %w", err)
	}

	// Start from a copy of the baseline so absent fields keep their current values.
	// Deep-copy []byte slices so old and new configs don't share backing arrays.
	var rc *ReloadableConfig
	if baseline != nil {
		base := *baseline
		base.JWTSecret = append([]byte(nil), baseline.JWTSecret...)
		base.JWTSecretPrevious = append([]byte(nil), baseline.JWTSecretPrevious...)
		rc = &base
	} else {
		rc = &ReloadableConfig{}
	}

	// JWT secrets.
	if v, ok := kv["JWT_SECRET"]; ok && v != "" {
		if len(v) < 32 {
			return nil, fmt.Errorf("JWT_SECRET must be at least 32 bytes, got %d", len(v))
		}
		rc.JWTSecret = []byte(v)
	}
	// Tokens signed with a previous secret are accepted for as long as it is loaded, so the
	// file must be able to end one: an empty value does, and so does a missing line when the
	// loaded secret came from the file or the file sets JWT_SECRET. A file that names neither
	// secret leaves the environment's previous secret in place.
	if v, ok := kv["JWT_SECRET_PREVIOUS"]; v != "" {
		if len(v) < 32 {
			return nil, fmt.Errorf("JWT_SECRET_PREVIOUS must be at least 32 bytes, got %d", len(v))
		}
		rc.JWTSecretPrevious = []byte(v)
		rc.jwtPreviousFromFile = true
	} else if ok || rc.jwtPreviousFromFile || kv["JWT_SECRET"] != "" {
		rc.JWTSecretPrevious = nil
		rc.jwtPreviousFromFile = false
	}

	// SSO encryption keys (hex-encoded, must decode to exactly 32 bytes).
	if v, ok := kv["SSO_ENCRYPTION_KEY"]; ok && v != "" {
		key, err := DecodeEncryptionKey(v, "SSO_ENCRYPTION_KEY")
		if err != nil {
			return nil, err
		}
		rc.SSOEncryptionKey = key
	}
	if v, ok := kv["SSO_ENCRYPTION_KEY_PREVIOUS"]; ok && v != "" {
		key, err := DecodeEncryptionKey(v, "SSO_ENCRYPTION_KEY_PREVIOUS")
		if err != nil {
			return nil, err
		}
		rc.SSOEncryptionKeyPrev = key
	}

	if v := kv["LOG_LEVEL"]; v != "" {
		if _, err := ParseLogLevel(v); err != nil {
			return nil, err
		}
		rc.LogLevel = v
	}

	// String fields — only overwrite when present in the file.
	if v, ok := kv["SMTP_HOST"]; ok {
		rc.SMTPHost = v
	}
	if v, ok := kv["SMTP_FROM"]; ok {
		rc.SMTPFrom = v
	}
	if v, ok := kv["SMTP_USERNAME"]; ok {
		rc.SMTPUsername = v
	}
	if v, ok := kv["SMTP_PASSWORD"]; ok {
		rc.SMTPPassword = v
	}
	if v, ok := kv["SIEM_SYSLOG_ADDR"]; ok {
		if v != "" {
			if _, _, err := ParseSyslogAddr(v); err != nil {
				return nil, err
			}
		}
		rc.SIEMSyslogAddr = v
	}

	// SMTP port.
	if v, ok := kv["SMTP_PORT"]; ok && v != "" {
		port, err := strconv.Atoi(v)
		if err != nil {
			return nil, fmt.Errorf("SMTP_PORT must be a valid integer: %w", err)
		}
		if port < 1 || port > 65535 {
			return nil, fmt.Errorf("SMTP_PORT must be between 1 and 65535, got %d", port)
		}
		rc.SMTPPort = port
	}

	// SMTP TLS.
	if v, ok := kv["SMTP_TLS"]; ok && v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return nil, fmt.Errorf("SMTP_TLS must be true or false: %w", err)
		}
		rc.SMTPTLS = b
	}

	// SIEM syslog format.
	if v, ok := kv["SIEM_SYSLOG_FORMAT"]; ok && v != "" {
		if v != "json" && v != "cef" {
			return nil, fmt.Errorf("SIEM_SYSLOG_FORMAT must be \"json\" or \"cef\", got %q", v)
		}
		rc.SIEMSyslogFormat = v
	}

	return rc, nil
}

// LoadFromConfig creates an initial ReloadableConfig from the startup Config.
// Called once at startup to seed the ConfigHolder.
func LoadFromConfig(cfg *Config) *ReloadableConfig {
	rc := &ReloadableConfig{
		JWTSecret:         []byte(cfg.JWTSecret),
		JWTSecretPrevious: []byte(cfg.JWTSecretPrevious),
		LogLevel:          cfg.LogLevel,
		SMTPHost:          cfg.SMTPHost,
		SMTPPort:          cfg.SMTPPort,
		SMTPFrom:          cfg.SMTPFrom,
		SMTPUsername:      cfg.SMTPUsername,
		SMTPPassword:      cfg.SMTPPassword,
		SMTPTLS:           cfg.SMTPTLS,
		SIEMSyslogAddr:    cfg.SIEMSyslogAddr,
		SIEMSyslogFormat:  cfg.SIEMSyslogFormat,
	}

	// Decode hex SSO keys from Config. Warn on invalid non-empty values so
	// operators notice misconfiguration at startup.
	if cfg.SSOEncryptionKey != "" {
		if key, err := DecodeEncryptionKey(cfg.SSOEncryptionKey, "SSO_ENCRYPTION_KEY"); err == nil {
			rc.SSOEncryptionKey = key
		} else {
			slog.Warn("invalid SSO_ENCRYPTION_KEY — SSO encryption will not work", "error", err)
		}
	}
	if cfg.SSOEncryptionKeyPrevious != "" {
		if key, err := DecodeEncryptionKey(cfg.SSOEncryptionKeyPrevious, "SSO_ENCRYPTION_KEY_PREVIOUS"); err == nil {
			rc.SSOEncryptionKeyPrev = key
		} else {
			slog.Warn("invalid SSO_ENCRYPTION_KEY_PREVIOUS — dual-key rotation will not work", "error", err)
		}
	}

	return rc
}
