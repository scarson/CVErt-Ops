// ABOUTME: Tests for the migrate command and auto-migrate on startup — advisory lock, flag skip, errors.
// ABOUTME: Unit tests for flag parsing; integration tests require testcontainers (Docker).
package main

import (
	"context"
	"net"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/scarson/cvert-ops/internal/config"
	"github.com/scarson/cvert-ops/internal/testutil"
)

func TestAutoMigrate_InvalidURL_ReturnsError(t *testing.T) {
	t.Parallel()
	// A loopback port nothing listens on refuses the connection at once.
	l, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	port := strconv.Itoa(l.Addr().(*net.TCPAddr).Port)
	if err := l.Close(); err != nil {
		t.Fatalf("close listener: %v", err)
	}
	cfg := &config.Config{
		DatabaseURL: "postgres://cvert:cvert@127.0.0.1:" + port + "/nonexistent?connect_timeout=1",
	}
	err = autoMigrate(context.Background(), cfg)
	if err == nil {
		t.Fatal("expected error for unreachable database, got nil")
	}
	if !strings.Contains(err.Error(), "ping") {
		t.Errorf("autoMigrate error = %q, want the failed ping", err)
	}
}

// TestAutoMigrate_ReturnsAndReleasesItsLock covers the path every server start
// takes: serve cannot begin listening until autoMigrate returns.
func TestAutoMigrate_ReturnsAndReleasesItsLock(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	cfg := &config.Config{DatabaseURL: db.URL}

	done := make(chan error, 1)
	go func() { done <- autoMigrate(context.Background(), cfg) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("autoMigrate: %v", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("autoMigrate did not return within 30s")
	}

	ctx := t.Context()
	conn, err := pgx.Connect(ctx, db.URL)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer conn.Close(context.Background()) //nolint:errcheck
	var acquired bool
	if err := conn.QueryRow(ctx, "SELECT pg_try_advisory_lock(hashtext('cvertops-migrate'))").Scan(&acquired); err != nil {
		t.Fatalf("try lock: %v", err)
	}
	if !acquired {
		t.Error("autoMigrate returned while still holding the migration lock")
	}
}

// TestRunMigrate_RunsWithoutEncryptionKey keeps the migrate command independent
// of SSO_ENCRYPTION_KEY, which only serve and worker require.
func TestRunMigrate_RunsWithoutEncryptionKey(t *testing.T) {
	db := testutil.NewTestDB(t)
	t.Setenv("DATABASE_URL", db.URL)
	t.Setenv("DATABASE_URL_MIGRATE", "")
	for _, name := range []string{"SSO_ENCRYPTION_KEY", "SSO_ENCRYPTION_KEY_PREVIOUS"} {
		t.Setenv(name, "") // restores the caller's value after the test
		if err := os.Unsetenv(name); err != nil {
			t.Fatalf("unset %s: %v", name, err)
		}
	}

	if err := runMigrate(migrateCmd(), nil); err != nil {
		t.Fatalf("migrate without SSO_ENCRYPTION_KEY: %v", err)
	}
}

func TestServeCmd_HasSkipAutoMigrateFlag(t *testing.T) {
	t.Parallel()
	cmd := serveCmd()
	f := cmd.Flags().Lookup("skip-auto-migrate")
	if f == nil {
		t.Fatal("serveCmd should have --skip-auto-migrate flag")
	}
	if f.DefValue != "false" {
		t.Errorf("--skip-auto-migrate default = %q, want %q", f.DefValue, "false")
	}
}
