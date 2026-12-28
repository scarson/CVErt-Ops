// ABOUTME: Tests for the process logger that serve and worker install as the slog default.
// ABOUTME: Verifies that both output formats write the attributes a record's context carries.
package main

import (
	"bytes"
	"context"
	"strings"
	"testing"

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
