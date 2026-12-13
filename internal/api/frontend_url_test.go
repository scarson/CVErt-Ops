// ABOUTME: Tests for frontendURL, which builds SPA addresses from FRONTEND_URL.
// ABOUTME: Covers FRONTEND_URL "/", an origin with or without a trailing slash, and an unparsable value.
package api

import (
	"bytes"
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
			if got := srv.frontendURL(tc.path, tc.query); got != tc.want {
				t.Errorf("frontendURL(%q, %v) with FRONTEND_URL %q = %q, want %q", tc.path, tc.query, tc.frontend, got, tc.want)
			}
		})
	}
}

// An unparsable FRONTEND_URL gives an address on the API's own origin, which
// serves the SPA, and logs the error.
func TestFrontendURL_UnparsableFallsBackToAPIOrigin(t *testing.T) {
	var logs bytes.Buffer
	orig := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(orig) })

	srv := &Server{cfg: &config.Config{FrontendURL: "https://[::1"}} //nolint:exhaustruct // test: only FrontendURL is read
	got := srv.frontendURL("/login", url.Values{"continue": {"1"}})
	if got != "/login?continue=1" {
		t.Errorf("frontendURL = %q, want /login?continue=1", got)
	}
	if !strings.Contains(logs.String(), "FRONTEND_URL does not parse") {
		t.Errorf("expected a log line for the unparsable FRONTEND_URL, got %q", logs.String())
	}
}
