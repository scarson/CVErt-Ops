// ABOUTME: Tests that a signal during a migration lets the running migration finish, as separate processes.
// ABOUTME: The migration is held up by a table lock that the test takes, so the signal always hits it.
package main

import (
	"context"
	"errors"
	"runtime"
	"strings"
	"syscall"
	"testing"

	"github.com/scarson/cvert-ops/internal/testutil"
	"github.com/scarson/cvert-ops/migrations"
)

// blockedMigration is the version whose migration the tests hold up: it builds an index on
// users. At least one migration follows it.
const blockedMigration = 75

// startWithBlockedMigration takes a database back to before blockedMigration, starts command
// and returns once that migration waits for a lock on users. unblock lets it go on.
func startWithBlockedMigration(t *testing.T, command string) *workerProcess {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("a process cannot be sent SIGTERM on Windows")
	}
	ctx := context.Background()
	db := testutil.NewTestDB(t)
	conn, err := openMigrateDB(db.URL)
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	m, err := newMigrator(conn)
	if err != nil {
		t.Fatalf("migrator: %v", err)
	}
	if err := m.Migrate(blockedMigration - 1); err != nil {
		t.Fatalf("migrate down: %v", err)
	}
	if srcErr, dbErr := m.Close(); srcErr != nil || dbErr != nil {
		t.Fatalf("close migrator: %v", errors.Join(srcErr, dbErr))
	}

	lock, err := db.Pool().Begin(ctx)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	unblock := func() { _ = lock.Rollback(ctx) }
	t.Cleanup(unblock)
	if _, err := lock.Exec(ctx, "LOCK TABLE users IN SHARE MODE"); err != nil {
		t.Fatalf("lock table: %v", err)
	}
	p := startProcess(t, db, command, "DATABASE_URL_MIGRATE=")
	p.unblock = unblock
	db.WaitForLockWait(t, ctx, "INDEX CONCURRENTLY", p.exited)
	return p
}

func TestMigration_FinishesBeforeTheProcessStops(t *testing.T) {
	t.Parallel()
	for _, command := range []string{"serve", "migrate"} {
		for name, signal := range map[string]syscall.Signal{"SIGTERM": syscall.SIGTERM, "SIGINT": syscall.SIGINT} {
			t.Run(command+"/"+name, func(t *testing.T) {
				t.Parallel()
				p := startWithBlockedMigration(t, command)
				p.signal(t, signal)
				p.waitOutput(t, "stopping after the running migration")
				if _, dirty := schemaVersion(t, p.db); !dirty {
					t.Error("the migration was not running when the signal came")
				}
				p.unblock()
				p.waitExit(t)

				if version, dirty := schemaVersion(t, p.db); version != blockedMigration || dirty {
					t.Errorf("schema version %d, dirty %v, want %d and clean", version, dirty, blockedMigration)
				}
				if code := p.cmd.ProcessState.ExitCode(); code != 1 {
					t.Errorf("exit code %d, want 1: a migration is missing", code)
				}
				if !strings.Contains(p.output.String(), "run it again") {
					t.Error("the process did not say how to go on")
				}

				again := startProcess(t, p.db, "migrate", "DATABASE_URL_MIGRATE=")
				again.waitExit(t)
				if version, dirty := schemaVersion(t, p.db); version != latestVersion(t) || dirty {
					t.Errorf("after another run: schema version %d, dirty %v, want %d and clean", version, dirty, latestVersion(t))
				}
			})
		}
	}
}

// TestMigration_TwoProcessesAtOnce: a process that waits for the migrations of another one
// must not hold up the index that the other builds, which waits for every open snapshot.
func TestMigration_TwoProcessesAtOnce(t *testing.T) {
	t.Parallel()
	first := startWithBlockedMigration(t, "migrate")
	second := startProcess(t, first.db, "migrate", "DATABASE_URL_MIGRATE=")
	second.waitOutput(t, "waiting for another process to finish its migrations")
	first.unblock()
	for name, p := range map[string]*workerProcess{"first": first, "second": second} {
		p.waitExit(t)
		if code := p.cmd.ProcessState.ExitCode(); code != 0 {
			t.Errorf("the %s process ended with exit code %d, want 0", name, code)
		}
	}
	if version, dirty := schemaVersion(t, first.db); version != latestVersion(t) || dirty {
		t.Errorf("schema version %d, dirty %v, want %d and clean", version, dirty, latestVersion(t))
	}
}

// TestMigration_WaitingProcessStops: a signal ends the wait for another process's migrations.
func TestMigration_WaitingProcessStops(t *testing.T) {
	t.Parallel()
	first := startWithBlockedMigration(t, "migrate")
	second := startProcess(t, first.db, "serve", "DATABASE_URL_MIGRATE=")
	second.waitOutput(t, "waiting for another process to finish its migrations")
	second.terminate(t)
	second.waitExit(t)
	if output := second.output.String(); second.cmd.ProcessState.ExitCode() != 1 || !strings.Contains(output, "acquire migration lock") {
		t.Errorf("the waiting process ended with %v, want exit code 1 and the lock it waited for", second.cmd.ProcessState)
	}
	first.unblock()
	first.waitExit(t)
	if version, dirty := schemaVersion(t, first.db); version != latestVersion(t) || dirty {
		t.Errorf("schema version %d, dirty %v, want %d and clean", version, dirty, latestVersion(t))
	}
}

// TestMigration_ReloadSignal covers SIGHUP, which a closed terminal sends too: serve reloads
// its settings beside the migration, and the migrate command stops as for the other signals.
func TestMigration_ReloadSignal(t *testing.T) {
	t.Parallel()
	for command, want := range map[string]struct {
		output  string
		version int
	}{
		"serve":   {"CVERTOPS_SECRETS_FILE not configured", latestVersion(t)},
		"migrate": {"stopping after the running migration", blockedMigration},
	} {
		t.Run(command, func(t *testing.T) {
			t.Parallel()
			p := startWithBlockedMigration(t, command)
			p.signal(t, syscall.SIGHUP)
			p.waitOutput(t, want.output)
			p.unblock()
			if command == "serve" {
				p.waitOutput(t, "server started")
			} else {
				p.waitExit(t)
			}
			if version, dirty := schemaVersion(t, p.db); version != want.version || dirty {
				t.Errorf("schema version %d, dirty %v, want %d and clean", version, dirty, want.version)
			}
		})
	}
}

// TestMigration_SecondSignalStopsAtOnce: an operator who does not want to wait is not made to.
// The schema version is then dirty, and the recovery in docs/deployment/upgrading.md works.
func TestMigration_SecondSignalStopsAtOnce(t *testing.T) {
	t.Parallel()
	p := startWithBlockedMigration(t, "migrate")
	p.terminate(t)
	p.waitOutput(t, "stopping after the running migration")
	p.terminate(t)
	p.waitExit(t)
	if status, ok := p.cmd.ProcessState.Sys().(syscall.WaitStatus); !ok || !status.Signaled() {
		t.Errorf("migrate ended with %v, want termination by the second signal", p.cmd.ProcessState)
	}
	p.unblock()

	refused := startProcess(t, p.db, "migrate", "DATABASE_URL_MIGRATE=")
	refused.waitExit(t)
	if output := refused.output.String(); refused.cmd.ProcessState.ExitCode() != 1 || !strings.Contains(output, "Dirty database version") {
		t.Errorf("migrate of a dirty database = %v, output %q, want exit code 1 and the dirty version", refused.cmd.ProcessState, output)
	}
	// This migration's statements can run twice.
	if _, err := p.db.Pool().Exec(context.Background(),
		"UPDATE schema_migrations SET version = $1, dirty = false", blockedMigration-1); err != nil {
		t.Fatalf("clear the mark: %v", err)
	}
	again := startProcess(t, p.db, "migrate", "DATABASE_URL_MIGRATE=")
	again.waitExit(t)
	if version, dirty := schemaVersion(t, p.db); version != latestVersion(t) || dirty {
		t.Errorf("after the recovery: schema version %d, dirty %v, want %d and clean", version, dirty, latestVersion(t))
	}
}

func (p *workerProcess) signal(t *testing.T, signal syscall.Signal) {
	t.Helper()
	if err := p.cmd.Process.Signal(signal); err != nil {
		t.Fatalf("signal process: %v", err)
	}
}

func latestVersion(t *testing.T) int {
	t.Helper()
	latest, err := migrations.LatestVersion()
	if err != nil {
		t.Fatalf("LatestVersion: %v", err)
	}
	return latest
}

func schemaVersion(t *testing.T, db *testutil.TestDB) (version int, dirty bool) {
	t.Helper()
	if err := db.Pool().QueryRow(context.Background(), "SELECT version, dirty FROM schema_migrations").Scan(&version, &dirty); err != nil {
		t.Fatalf("read schema version: %v", err)
	}
	return version, dirty
}
