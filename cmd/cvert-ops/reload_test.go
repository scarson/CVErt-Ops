// ABOUTME: Tests that a config reload reaches serve's log level, syslog forwarding and mail server settings.
// ABOUTME: The syslog test writes a real security event, so it needs Postgres (Docker).
package main

import (
	"bytes"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/scarson/cvert-ops/internal/config"
	"github.com/scarson/cvert-ops/internal/notify"
	"github.com/scarson/cvert-ops/internal/secure"
	"github.com/scarson/cvert-ops/internal/testutil"
	"github.com/scarson/cvert-ops/internal/testutil/defaultlog"
)

// TestReload_LogLevelAndSyslog changes the process's log level, so it is not parallel.
func TestReload_LogLevelAndSyslog(t *testing.T) {
	startLevel := logLevel.Level()
	t.Cleanup(func() { logLevel.Set(startLevel) })
	db := testutil.NewTestDB(t)
	collector, err := (&net.ListenConfig{}).ListenPacket(t.Context(), "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer collector.Close() //nolint:errcheck // test collector

	holder := config.NewHolder(&config.ReloadableConfig{LogLevel: "info", SIEMSyslogFormat: "json"}) //nolint:exhaustruct // test: only relevant fields set
	eventWriter := secure.NewEventWriter(db.Store)
	defer eventWriter.Stop()
	configureSyslog(eventWriter, holder.Load())

	path := filepath.Join(t.TempDir(), "secrets.env")
	content := fmt.Sprintf("LOG_LEVEL=error\nSIEM_SYSLOG_ADDR=udp://%s\nSIEM_SYSLOG_FORMAT=cef\n", collector.LocalAddr())
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write secrets file: %v", err)
	}
	config.ReloadConfig(holder, path, reloadApplier(holder, eventWriter))

	if got := logLevel.Level(); got != slog.LevelError {
		t.Errorf("log level = %v, want %v", got, slog.LevelError)
	}
	eventWriter.Write(t.Context(), secure.Event{Type: secure.EventAuthLoginFailed, Severity: secure.SeverityInfo, ActorIP: "203.0.113.9"}) //nolint:exhaustruct // test: only relevant fields set
	if err := collector.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatalf("set deadline: %v", err)
	}
	buf := make([]byte, 4096)
	n, _, err := collector.ReadFrom(buf)
	if err != nil {
		t.Fatalf("no event at the reloaded syslog address: %v", err)
	}
	if msg := string(buf[:n]); !strings.Contains(msg, "CEF:0|") || !strings.Contains(msg, "src=203.0.113.9") {
		t.Errorf("message = %q, want the event as CEF", msg)
	}
}

func TestReloadableSMTP_FollowsHolder(t *testing.T) {
	t.Parallel()
	holder := config.NewHolder(&config.ReloadableConfig{SMTPHost: "startup.example.com"}) //nolint:exhaustruct // test: only relevant fields set
	smtp := reloadableSMTP(holder)
	holder.Store(&config.ReloadableConfig{ //nolint:exhaustruct // test: only the mail server
		SMTPHost: "mail.example.com", SMTPPort: 587, SMTPFrom: "ops@example.com",
		SMTPUsername: "user", SMTPPassword: "pass", SMTPTLS: true,
	})
	want := notify.SmtpConfig{Host: "mail.example.com", Port: 587, From: "ops@example.com", Username: "user", Password: "pass", TLS: true}
	if got := smtp(); got != want {
		t.Errorf("settings after reload = %+v, want %+v", got, want)
	}
}

// TestReload_KeepsLogLevel reloads values that name no level: an empty one, and one that is
// not a level, which is refused with a log line. It changes the process's log level, so it
// is not parallel.
func TestReload_KeepsLogLevel(t *testing.T) {
	startLevel := logLevel.Level()
	t.Cleanup(func() { logLevel.Set(startLevel) })
	logLevel.Set(slog.LevelWarn)
	var logs bytes.Buffer
	defaultlog.Replace(t, slog.NewTextHandler(&logs, nil))
	holder := config.NewHolder(&config.ReloadableConfig{LogLevel: "warn", SIEMSyslogFormat: "json"}) //nolint:exhaustruct // test: only relevant fields set
	eventWriter := secure.NewEventWriter(nil)
	defer eventWriter.Stop()

	for _, value := range []string{"", "verbose"} {
		path := filepath.Join(t.TempDir(), "secrets.env")
		if err := os.WriteFile(path, []byte("LOG_LEVEL="+value+"\n"), 0o600); err != nil {
			t.Fatalf("write secrets file: %v", err)
		}
		config.ReloadConfig(holder, path, reloadApplier(holder, eventWriter))
		if got := logLevel.Level(); got != slog.LevelWarn {
			t.Errorf("log level after LOG_LEVEL=%q = %v, want %v", value, got, slog.LevelWarn)
		}
		if got := holder.Load().LogLevel; got != "warn" {
			t.Errorf("loaded level after LOG_LEVEL=%q = %q, want warn", value, got)
		}
	}
	if !strings.Contains(logs.String(), "LOG_LEVEL") || !strings.Contains(logs.String(), "verbose") {
		t.Errorf("log = %q, want it to name LOG_LEVEL and the refused value", logs.String())
	}
}
