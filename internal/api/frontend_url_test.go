// ABOUTME: Tests for frontendURL, which builds SPA addresses from FRONTEND_URL.
// ABOUTME: Covers FRONTEND_URL "/", "", an origin with or without a trailing slash, and an unparsable value.
package api

import (
	"context"
	"encoding/json"
	"log"
	"log/slog"
	"net/url"
	"strings"
	"testing"

	"github.com/scarson/cvert-ops/internal/config"
)

func TestFrontendURL(t *testing.T) {
	t.Parallel()

	continueQuery := url.Values{"continue": {"1"}}
	disabledQuery := url.Values{"error": {"account_disabled"}}

	tests := []struct {
		name     string
		frontend string
		path     string
		query    url.Values
		want     string
	}{
		{"same origin, empty path", "/", "", nil, "/"},
		{"same origin, root", "/", "/", nil, "/"},
		{"same origin, continue", "/", "/login", continueQuery, "/login?continue=1"},
		{"same origin, disabled", "/", "/login", disabledQuery, "/login?error=account_disabled"},

		{"unset, root", "", "/", nil, "/"},
		{"unset, continue", "", "/login", continueQuery, "/login?continue=1"},
		{"unset, disabled", "", "/login", disabledQuery, "/login?error=account_disabled"},

		{"origin, empty path", "https://app.example.com", "", nil, "https://app.example.com/"},
		{"origin, root", "https://app.example.com", "/", nil, "https://app.example.com/"},
		{"origin, continue", "https://app.example.com", "/login", continueQuery, "https://app.example.com/login?continue=1"},
		{"origin, disabled", "https://app.example.com", "/login", disabledQuery, "https://app.example.com/login?error=account_disabled"},

		{"origin slash, empty path", "https://app.example.com/", "", nil, "https://app.example.com/"},
		{"origin slash, root", "https://app.example.com/", "/", nil, "https://app.example.com/"},
		{"origin slash, continue", "https://app.example.com/", "/login", continueQuery, "https://app.example.com/login?continue=1"},
		{"origin slash, disabled", "https://app.example.com/", "/login", disabledQuery, "https://app.example.com/login?error=account_disabled"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv := &Server{cfg: &config.Config{FrontendURL: tc.frontend}} //nolint:exhaustruct // test: only FrontendURL is read
			if got := srv.frontendURL(t.Context(), tc.path, tc.query); got != tc.want {
				t.Errorf("frontendURL(%q, %v) with FRONTEND_URL %q = %q, want %q", tc.path, tc.query, tc.frontend, got, tc.want)
			}
		})
	}
}

// An unparsable FRONTEND_URL gives an address on the API's own origin, which
// serves the SPA, and logs one error. It replaces the process's default
// logger, so it does not run in parallel.
func TestFrontendURL_UnparsableFallsBackToAPIOrigin(t *testing.T) {
	// slog.SetDefault with a non-default handler also redirects the log
	// package's output and flags, and restoring the slog default does not put
	// them back, so the cleanup restores them too.
	logs := &lockedLog{}
	origSlog := slog.Default()
	origLogWriter, origLogFlags := log.Writer(), log.Flags()
	slog.SetDefault(slog.New(slog.NewJSONHandler(logs, nil)))
	t.Cleanup(func() {
		slog.SetDefault(origSlog)
		log.SetOutput(origLogWriter)
		log.SetFlags(origLogFlags)
	})

	srv := &Server{cfg: &config.Config{FrontendURL: "https://[::1"}} //nolint:exhaustruct // test: only FrontendURL is read
	got := srv.frontendURL(context.Background(), "/login", url.Values{"continue": {"1"}})
	if got != "/login?continue=1" {
		t.Errorf("frontendURL = %q, want /login?continue=1", got)
	}

	const wantMsg = "frontend url: FRONTEND_URL does not parse, using the API origin"
	var matched []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(logs.String()), "\n") {
		if line == "" {
			continue
		}
		var record map[string]any
		if err := json.Unmarshal([]byte(line), &record); err != nil {
			t.Fatalf("log line is not JSON: %q: %v", line, err)
		}
		if record["msg"] == wantMsg {
			matched = append(matched, record)
		}
	}
	if len(matched) != 1 {
		t.Fatalf("got %d log records with msg %q, want 1; logs: %q", len(matched), wantMsg, logs.String())
	}
	if level := matched[0]["level"]; level != "ERROR" {
		t.Errorf("log level = %v, want ERROR", level)
	}
	if errText, _ := matched[0]["error"].(string); errText == "" {
		t.Errorf("log record has no error attribute: %v", matched[0])
	}
}
