// ABOUTME: Command-level tests that serve and worker validate their configuration before any database use.
// ABOUTME: Runs each command's RunE with a bad encryption key or JWT secret and an unreachable DATABASE_URL.
package main

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"
)

// TestServeAndWorkerRefuseInvalidConfigBeforeDatabase runs the serve and worker
// commands with a missing, malformed or all-zero SSO_ENCRYPTION_KEY, or a short
// JWT_SECRET, and a DATABASE_URL nothing listens on. Each must return the
// configuration error at once, before it tries the database. It uses t.Setenv, so
// it cannot run in parallel.
func TestServeAndWorkerRefuseInvalidConfigBeforeDatabase(t *testing.T) {
	commands := map[string]func() *cobra.Command{
		"serve":  serveCmd,
		"worker": workerCmd,
	}
	validKey := strings.Repeat("ab", 32)
	validJWT := strings.Repeat("j", 32)
	cases := map[string]struct {
		key      string
		unsetKey bool
		jwt      string
		want     string
	}{
		"missing key":   {unsetKey: true, jwt: validJWT, want: "SSO_ENCRYPTION_KEY is not set"},
		"malformed key": {key: strings.Repeat("zz", 32), jwt: validJWT, want: "SSO_ENCRYPTION_KEY: the character at index 0"},
		"all-zero key":  {key: strings.Repeat("00", 32), jwt: validJWT, want: "SSO_ENCRYPTION_KEY is all zeros"},
		// Only validateConfig checks the JWT secret length, so this case fails if a
		// command stops calling it.
		"short JWT secret": {key: validKey, jwt: "short", want: "JWT_SECRET must be at least 32 bytes"},
	}
	for cmdName, newCmd := range commands {
		for caseName, tc := range cases {
			t.Run(cmdName+"/"+caseName, func(t *testing.T) {
				// Port 1 on loopback refuses connections; the context timeout bounds a
				// run that reaches the database despite the bad configuration.
				t.Setenv("DATABASE_URL", "postgres://cvert:unused@127.0.0.1:1/cvert?connect_timeout=1")
				t.Setenv("JWT_SECRET", tc.jwt)
				t.Setenv("APP_ENV", "development")
				t.Setenv("EXTERNAL_URL", "http://localhost:8080")
				t.Setenv("SSO_ENCRYPTION_KEY_PREVIOUS", "")
				t.Setenv("SSO_ENCRYPTION_KEY", tc.key)
				if tc.unsetKey {
					if err := os.Unsetenv("SSO_ENCRYPTION_KEY"); err != nil {
						t.Fatalf("unset SSO_ENCRYPTION_KEY: %v", err)
					}
				}

				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				cmd := newCmd()
				cmd.SetContext(ctx)

				start := time.Now()
				err := cmd.RunE(cmd, nil)
				elapsed := time.Since(start)

				if err == nil {
					t.Fatal("command started with invalid configuration")
				}
				if !strings.Contains(err.Error(), tc.want) {
					t.Errorf("error = %q, want %q", err, tc.want)
				}
				if elapsed > 2*time.Second {
					t.Errorf("command took %v to refuse; it should refuse before using the database", elapsed)
				}
			})
		}
	}
}
