// ABOUTME: Tests for hot-reloadable configuration loading and atomic access.
// ABOUTME: Covers secrets file parsing, validation, concurrent access safety.
package config

import (
	"bytes"
	"encoding/hex"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/scarson/cvert-ops/internal/testutil/defaultlog"
)

func TestLoadFromSecretsFile_ValidFile(t *testing.T) {
	// Build a valid 32-byte hex key (64 hex chars).
	ssoKey := strings.Repeat("ab", 32)
	ssoPrevKey := strings.Repeat("cd", 32)

	content := strings.Join([]string{
		"JWT_SECRET=this-is-a-secret-that-is-at-least-32-bytes-long",
		"JWT_SECRET_PREVIOUS=another-secret-that-is-at-least-32-bytes",
		"SSO_ENCRYPTION_KEY=" + ssoKey,
		"SSO_ENCRYPTION_KEY_PREVIOUS=" + ssoPrevKey,
		"LOG_LEVEL=debug",
		"SMTP_HOST=mail.example.com",
		"SMTP_PORT=587",
		"SMTP_FROM=alerts@example.com",
		"SMTP_USERNAME=user",
		"SMTP_PASSWORD=pass",
		"SMTP_TLS=true",
		"SIEM_SYSLOG_ADDR=udp://splunk:514",
		"SIEM_SYSLOG_FORMAT=cef",
	}, "\n")

	path := writeTemp(t, content)
	rc, err := LoadFromSecretsFile(path, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if string(rc.JWTSecret) != "this-is-a-secret-that-is-at-least-32-bytes-long" {
		t.Errorf("JWTSecret = %q", rc.JWTSecret)
	}
	if string(rc.JWTSecretPrevious) != "another-secret-that-is-at-least-32-bytes" {
		t.Errorf("JWTSecretPrevious = %q", rc.JWTSecretPrevious)
	}

	wantSSO, _ := hex.DecodeString(ssoKey)
	if rc.SSOEncryptionKey != [32]byte(wantSSO) {
		t.Errorf("SSOEncryptionKey mismatch")
	}
	wantSSOPrev, _ := hex.DecodeString(ssoPrevKey)
	if rc.SSOEncryptionKeyPrev != [32]byte(wantSSOPrev) {
		t.Errorf("SSOEncryptionKeyPrev mismatch")
	}

	if rc.LogLevel != "debug" {
		t.Errorf("LogLevel = %q, want %q", rc.LogLevel, "debug")
	}
	if rc.SMTPHost != "mail.example.com" {
		t.Errorf("SMTPHost = %q", rc.SMTPHost)
	}
	if rc.SMTPPort != 587 {
		t.Errorf("SMTPPort = %d, want 587", rc.SMTPPort)
	}
	if rc.SMTPFrom != "alerts@example.com" {
		t.Errorf("SMTPFrom = %q", rc.SMTPFrom)
	}
	if rc.SMTPUsername != "user" {
		t.Errorf("SMTPUsername = %q", rc.SMTPUsername)
	}
	if rc.SMTPPassword != "pass" {
		t.Errorf("SMTPPassword = %q", rc.SMTPPassword)
	}
	if !rc.SMTPTLS {
		t.Error("SMTPTLS = false, want true")
	}
	if rc.SIEMSyslogAddr != "udp://splunk:514" {
		t.Errorf("SIEMSyslogAddr = %q", rc.SIEMSyslogAddr)
	}
	if rc.SIEMSyslogFormat != "cef" {
		t.Errorf("SIEMSyslogFormat = %q", rc.SIEMSyslogFormat)
	}
}

func TestLoadFromSecretsFile_InvalidJWTSecret(t *testing.T) {
	content := "JWT_SECRET=short"
	path := writeTemp(t, content)

	_, err := LoadFromSecretsFile(path, nil)
	if err == nil {
		t.Fatal("expected error for short JWT secret")
	}
	if !strings.Contains(err.Error(), "JWT_SECRET") {
		t.Errorf("error should mention JWT_SECRET: %v", err)
	}
}

func TestLoadFromSecretsFile_InvalidSSOKey(t *testing.T) {
	// Not valid hex — odd length.
	content := "SSO_ENCRYPTION_KEY=not-valid-hex-at-all"
	path := writeTemp(t, content)

	_, err := LoadFromSecretsFile(path, nil)
	if err == nil {
		t.Fatal("expected error for invalid SSO key")
	}
	if !strings.Contains(err.Error(), "SSO_ENCRYPTION_KEY") {
		t.Errorf("error should mention SSO_ENCRYPTION_KEY: %v", err)
	}
}

// TestLoadFromSecretsFile_RefusesZeroSSOKeys covers the all-zero key, which the
// code reads as "no key": a reload must not install it as either key.
func TestLoadFromSecretsFile_RefusesZeroSSOKeys(t *testing.T) {
	zero := strings.Repeat("0", 64)
	for _, name := range []string{"SSO_ENCRYPTION_KEY", "SSO_ENCRYPTION_KEY_PREVIOUS"} {
		path := writeTemp(t, name+"="+zero)
		_, err := LoadFromSecretsFile(path, nil)
		if err == nil || !strings.Contains(err.Error(), name+" is all zeros") {
			t.Errorf("%s all zeros: err = %v, want the all-zeros refusal", name, err)
		}
	}
}

// TestLoadFromConfig_IgnoresZeroSSOKeys covers the startup values: an
// all-zero key is logged and not installed, as an invalid key is.
func TestLoadFromConfig_IgnoresZeroSSOKeys(t *testing.T) {
	zero := strings.Repeat("0", 64)
	var logs bytes.Buffer
	defaultlog.Replace(t, slog.NewTextHandler(&logs, nil))

	rc := LoadFromConfig(&Config{SSOEncryptionKey: zero, SSOEncryptionKeyPrevious: zero}) //nolint:exhaustruct // test: only the keys
	if rc.SSOEncryptionKey != ([32]byte{}) || rc.SSOEncryptionKeyPrev != ([32]byte{}) {
		t.Errorf("keys = (%x, %x), want zero", rc.SSOEncryptionKey, rc.SSOEncryptionKeyPrev)
	}
	for _, name := range []string{"SSO_ENCRYPTION_KEY is all zeros", "SSO_ENCRYPTION_KEY_PREVIOUS is all zeros"} {
		if !strings.Contains(logs.String(), name) {
			t.Errorf("logs do not report %q:\n%s", name, logs.String())
		}
	}
}

func TestLoadFromSecretsFile_SSOKeyWrongLength(t *testing.T) {
	// Valid hex but only 16 bytes (32 hex chars), not 32 bytes.
	content := "SSO_ENCRYPTION_KEY=" + strings.Repeat("ab", 16)
	path := writeTemp(t, content)

	_, err := LoadFromSecretsFile(path, nil)
	if err == nil {
		t.Fatal("expected error for wrong-length SSO key")
	}
}

func TestLoadFromSecretsFile_CommentsAndBlankLines(t *testing.T) {
	content := strings.Join([]string{
		"# This is a comment",
		"",
		"  ",
		"LOG_LEVEL=warn",
		"  # Another comment",
		"SMTP_HOST=mx.test",
	}, "\n")

	path := writeTemp(t, content)
	rc, err := LoadFromSecretsFile(path, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if rc.LogLevel != "warn" {
		t.Errorf("LogLevel = %q, want %q", rc.LogLevel, "warn")
	}
	if rc.SMTPHost != "mx.test" {
		t.Errorf("SMTPHost = %q, want %q", rc.SMTPHost, "mx.test")
	}
}

func TestLoadFromSecretsFile_InvalidSIEMFormat(t *testing.T) {
	content := "SIEM_SYSLOG_FORMAT=xml"
	path := writeTemp(t, content)

	_, err := LoadFromSecretsFile(path, nil)
	if err == nil {
		t.Fatal("expected error for invalid SIEM format")
	}
	if !strings.Contains(err.Error(), "SIEM_SYSLOG_FORMAT") {
		t.Errorf("error should mention SIEM_SYSLOG_FORMAT: %v", err)
	}
}

func TestLoadFromSecretsFile_InvalidSyslogAddr(t *testing.T) {
	for _, addr := range []string{"splunk:514", "http://splunk:514", "tcp://splunk"} {
		_, err := LoadFromSecretsFile(writeTemp(t, "SIEM_SYSLOG_ADDR="+addr), nil)
		if err == nil || !strings.Contains(err.Error(), "SIEM_SYSLOG_ADDR") {
			t.Errorf("SIEM_SYSLOG_ADDR=%s: err = %v, want one naming SIEM_SYSLOG_ADDR", addr, err)
		}
	}
	// An empty value turns forwarding off.
	rc, err := LoadFromSecretsFile(writeTemp(t, "SIEM_SYSLOG_ADDR="), &ReloadableConfig{SIEMSyslogAddr: "udp://splunk:514"})
	if err != nil {
		t.Fatalf("empty SIEM_SYSLOG_ADDR: %v", err)
	}
	if rc.SIEMSyslogAddr != "" {
		t.Errorf("SIEMSyslogAddr = %q, want empty", rc.SIEMSyslogAddr)
	}
}

func TestLoadFromSecretsFile_InvalidSMTPPort(t *testing.T) {
	content := "SMTP_PORT=notanumber"
	path := writeTemp(t, content)

	_, err := LoadFromSecretsFile(path, nil)
	if err == nil {
		t.Fatal("expected error for invalid SMTP port")
	}
}

func TestLoadFromSecretsFile_EmptyFile(t *testing.T) {
	path := writeTemp(t, "")
	rc, err := LoadFromSecretsFile(path, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// All fields should be zero values.
	if rc.LogLevel != "" {
		t.Errorf("LogLevel = %q, want empty", rc.LogLevel)
	}
}

func TestLoadFromSecretsFile_MissingFile(t *testing.T) {
	_, err := LoadFromSecretsFile("/nonexistent/file/path", nil)
	if err == nil {
		t.Fatal("expected error for missing file")
	}
}

func TestLoadFromConfig(t *testing.T) {
	cfg := &Config{ //nolint:gosec // G101: test fixture values, not real credentials
		JWTSecret:                "my-jwt-secret-that-is-long-enough",
		JWTSecretPrevious:        "old-jwt-secret-that-is-long-enough",
		SSOEncryptionKey:         strings.Repeat("ab", 32),
		SSOEncryptionKeyPrevious: strings.Repeat("cd", 32),
		LogLevel:                 "info",
		SMTPHost:                 "smtp.test",
		SMTPPort:                 25,
		SMTPFrom:                 "noreply@test",
		SMTPUsername:             "user",
		SMTPPassword:             "pass",
		SMTPTLS:                  true,
		SIEMSyslogAddr:           "udp://splunk:514",
		SIEMSyslogFormat:         "cef",
	}

	rc := LoadFromConfig(cfg)
	if string(rc.JWTSecret) != cfg.JWTSecret {
		t.Errorf("JWTSecret mismatch")
	}
	if string(rc.JWTSecretPrevious) != cfg.JWTSecretPrevious {
		t.Errorf("JWTSecretPrevious mismatch")
	}
	if rc.LogLevel != "info" {
		t.Errorf("LogLevel = %q", rc.LogLevel)
	}
	if rc.SMTPHost != "smtp.test" {
		t.Errorf("SMTPHost = %q", rc.SMTPHost)
	}
	if rc.SMTPPort != 25 {
		t.Errorf("SMTPPort = %d", rc.SMTPPort)
	}
	if rc.SMTPFrom != "noreply@test" {
		t.Errorf("SMTPFrom = %q", rc.SMTPFrom)
	}
	if !rc.SMTPTLS {
		t.Error("SMTPTLS should be true")
	}
	if rc.SIEMSyslogAddr != "udp://splunk:514" {
		t.Errorf("SIEMSyslogAddr = %q, want %q", rc.SIEMSyslogAddr, "udp://splunk:514")
	}
	if rc.SIEMSyslogFormat != "cef" {
		t.Errorf("SIEMSyslogFormat = %q, want %q", rc.SIEMSyslogFormat, "cef")
	}
}

func TestLoadFromConfig_SSOKeyDecoding(t *testing.T) {
	hexKey := strings.Repeat("ab", 32)
	cfg := &Config{
		JWTSecret:        "placeholder-secret-32-bytes-long!",
		SSOEncryptionKey: hexKey,
	}
	rc := LoadFromConfig(cfg)

	wantBytes, _ := hex.DecodeString(hexKey)
	if rc.SSOEncryptionKey != [32]byte(wantBytes) {
		t.Error("SSOEncryptionKey not decoded correctly from Config")
	}
}

func TestConfigHolder_LoadStoreAtomic(t *testing.T) {
	initial := &ReloadableConfig{LogLevel: "info"}
	h := NewHolder(initial)

	got := h.Load()
	if got.LogLevel != "info" {
		t.Errorf("Load() = %q, want %q", got.LogLevel, "info")
	}

	updated := &ReloadableConfig{LogLevel: "debug"}
	h.Store(updated)

	got = h.Load()
	if got.LogLevel != "debug" {
		t.Errorf("after Store, Load() = %q, want %q", got.LogLevel, "debug")
	}
}

func TestConfigHolder_ConcurrentLoadStore(t *testing.T) {
	initial := &ReloadableConfig{LogLevel: "info", SMTPPort: 25}
	h := NewHolder(initial)

	const goroutines = 100
	var wg sync.WaitGroup
	wg.Add(goroutines)

	for i := range goroutines {
		go func(n int) {
			defer wg.Done()
			if n%2 == 0 {
				// Writer.
				h.Store(&ReloadableConfig{
					LogLevel: "debug",
					SMTPPort: 587,
				})
			} else {
				// Reader — must see a consistent snapshot (never partial).
				cfg := h.Load()
				// LogLevel and SMTPPort must be from the same config.
				if cfg.LogLevel == "info" && cfg.SMTPPort != 25 {
					t.Errorf("inconsistent snapshot: LogLevel=%q SMTPPort=%d", cfg.LogLevel, cfg.SMTPPort)
				}
				if cfg.LogLevel == "debug" && cfg.SMTPPort != 587 {
					t.Errorf("inconsistent snapshot: LogLevel=%q SMTPPort=%d", cfg.LogLevel, cfg.SMTPPort)
				}
			}
		}(i)
	}
	wg.Wait()
}

// writeTempSecretsFile writes content to a temp file and returns its path.
// The file is automatically cleaned up when t finishes.
func writeTempSecretsFile(t *testing.T, content string) string {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "secrets-*.env")
	require.NoError(t, err)
	_, err = f.WriteString(content)
	require.NoError(t, err)
	require.NoError(t, f.Close())
	return f.Name()
}

func TestLoadFromSecretsFile_MergesOntoBaseline(t *testing.T) {
	// Create a baseline with SMTP and SSO populated.
	baseline := &ReloadableConfig{
		JWTSecret:        []byte("original-jwt-secret-at-least-32-bytes!!"),
		SMTPHost:         "smtp.example.com",
		SMTPPort:         587,
		SMTPFrom:         "noreply@example.com",
		SMTPUsername:     "user",
		SMTPPassword:     "pass",
		SSOEncryptionKey: [32]byte{1, 2, 3}, // non-zero
		SIEMSyslogAddr:   "udp://siem:514",
		LogLevel:         "info",
	}
	// Secrets file only contains JWT_SECRET.
	tmpFile := writeTempSecretsFile(t, "JWT_SECRET=new-jwt-secret-at-least-32-bytes!!")

	got, err := LoadFromSecretsFile(tmpFile, baseline)
	require.NoError(t, err)
	// JWT_SECRET was overwritten:
	assert.Equal(t, []byte("new-jwt-secret-at-least-32-bytes!!"), got.JWTSecret)
	// ALL other fields preserved from baseline:
	assert.Equal(t, "smtp.example.com", got.SMTPHost)
	assert.Equal(t, 587, got.SMTPPort)
	assert.Equal(t, "noreply@example.com", got.SMTPFrom)
	assert.Equal(t, "user", got.SMTPUsername)
	assert.Equal(t, "pass", got.SMTPPassword)
	assert.Equal(t, [32]byte{1, 2, 3}, got.SSOEncryptionKey)
	assert.Equal(t, "udp://siem:514", got.SIEMSyslogAddr)
	assert.Equal(t, "info", got.LogLevel)
}

func TestLoadFromSecretsFile_NilBaselineCreatesFromScratch(t *testing.T) {
	// When baseline is nil (first startup before holder is seeded),
	// absent fields default to zero values.
	tmpFile := writeTempSecretsFile(t, "JWT_SECRET=new-jwt-secret-at-least-32-bytes!!")

	got, err := LoadFromSecretsFile(tmpFile, nil)
	require.NoError(t, err)
	assert.Equal(t, []byte("new-jwt-secret-at-least-32-bytes!!"), got.JWTSecret)
	assert.Equal(t, "", got.SMTPHost) // zero since no baseline
}

func writeTemp(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "secrets.env")
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestLoadFromSecretsFile_RefusesUnreadableLines covers a file cut off in the middle of a
// line and a line with the wrong separator. Skipping such a line would make a reload treat
// the setting as removed, which for JWT_SECRET_PREVIOUS signs users out. The error must not
// repeat the line, which may hold a secret.
func TestLoadFromSecretsFile_RefusesUnreadableLines(t *testing.T) {
	const current = "JWT_SECRET=current-secret-that-is-at-least-32-bytes\n"
	for _, line := range []string{"JWT_SECRET_PREV", "JWT_SECRET_PREVIOUS: previous-secret-that-is-at-least-32-bytes", "=value"} {
		_, err := LoadFromSecretsFile(writeTemp(t, "# secrets\n"+current+line), nil)
		if err == nil || !strings.Contains(err.Error(), "line 3") {
			t.Errorf("%q: err = %v, want one naming line 3", line, err)
			continue
		}
		if strings.Contains(err.Error(), "previous-secret") {
			t.Errorf("error %q repeats the line", err)
		}
	}
}

func TestLoadFromSecretsFile_PortsOutOfRange(t *testing.T) {
	for _, line := range []string{"SMTP_PORT=0", "SMTP_PORT=-25", "SMTP_PORT=65536", "SIEM_SYSLOG_ADDR=tcp://splunk:65536", "SIEM_SYSLOG_ADDR=udp://splunk:0"} {
		name, _, _ := strings.Cut(line, "=")
		if _, err := LoadFromSecretsFile(writeTemp(t, line), nil); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("%s: err = %v, want one naming %s", line, err, name)
		}
	}
}

func TestParseSyslogAddr_IPv6(t *testing.T) {
	network, hostPort, err := ParseSyslogAddr("tcp://[2001:db8::1]:6514")
	if err != nil || network != "tcp" || hostPort != "[2001:db8::1]:6514" {
		t.Errorf("got %q, %q, %v", network, hostPort, err)
	}
}
