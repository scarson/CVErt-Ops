// ABOUTME: Tests for the process logger that serve and worker install as the slog default.
// ABOUTME: Verifies that both output formats write a context's attributes and no terminal control character.
package main

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"unicode"

	"github.com/scarson/cvert-ops/internal/config"
	logpkg "github.com/scarson/cvert-ops/internal/log"
)

// TestNewLogger_WritesContextAttributes: handlers log with slog.XxxContext through
// this logger, so the request_id, user_id and org_id that middleware stores in the
// context must reach its output. Not parallel: newLogger sets the package's log level.
func TestNewLogger_WritesContextAttributes(t *testing.T) {
	ctx := logpkg.Enrich(context.Background(), "request_id", "req-1")
	for _, tc := range []struct {
		format string
		want   string
	}{
		{"json", `"request_id":"req-1"`},
		{"text", "request_id=req-1"},
	} {
		t.Run(tc.format, func(t *testing.T) {
			var out bytes.Buffer
			cfg := &config.Config{LogFormat: tc.format, LogLevel: "info", AppEnv: "production"} //nolint:exhaustruct // test: only the logging fields are read
			newLogger(cfg, &out).InfoContext(ctx, "message")
			if !strings.Contains(out.String(), tc.want) {
				t.Errorf("output %q does not contain %q", out.String(), tc.want)
			}
		})
	}
}

// TestNewLogger_NoControlCharacters: a log is read in terminals, and logged values can hold text
// from a request or a feed. Not parallel: newLogger sets the package's log level.
func TestNewLogger_NoControlCharacters(t *testing.T) {
	const value = "a\u009b31m\x1b[31m\x7f\u0085\u202e\r\nb"
	for _, format := range []string{"json", "text"} {
		t.Run(format, func(t *testing.T) {
			var out bytes.Buffer
			cfg := &config.Config{LogFormat: format, LogLevel: "info", AppEnv: "production"} //nolint:exhaustruct // test: only the logging fields are read
			newLogger(cfg, &out).Info("message", "value", value, "error", errors.New(value))
			line, ended := strings.CutSuffix(out.String(), "\n")
			if !ended || strings.ContainsFunc(line, func(r rune) bool { return unicode.In(r, unicode.Cc, unicode.Cf) }) {
				t.Errorf("output %q: want one line without control or formatting characters", out.String())
			}
		})
	}
}
