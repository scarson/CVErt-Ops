// ABOUTME: Tests for the startup step of serve and worker that writes and checks the encryption key sentinel.
// ABOUTME: Covers the first write, a restart with the old key as previous, and the refusal of keys that match neither.
package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/spf13/cobra"

	"github.com/scarson/cvert-ops/internal/config"
	"github.com/scarson/cvert-ops/internal/crypto"
	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
	"github.com/scarson/cvert-ops/internal/testutil/defaultlog"
)

// keyConfig returns a configuration holding current and, unless it is the zero
// key, previous as hex-encoded encryption keys.
func keyConfig(current, previous [32]byte) *config.Config {
	cfg := &config.Config{SSOEncryptionKey: hex.EncodeToString(current[:])}
	if previous != [32]byte{} {
		cfg.SSOEncryptionKeyPrevious = hex.EncodeToString(previous[:])
	}
	return cfg
}

func TestEnsureStartupEncryptionSentinel_WritesSentinelUnderCurrentKey(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	key := generateTestKey(t)

	if err := ensureStartupEncryptionSentinel(ctx, db.AppStore, keyConfig(key, [32]byte{})); err != nil {
		t.Fatalf("ensureStartupEncryptionSentinel: %v", err)
	}
	if err := crypto.DecryptSentinel(key, [32]byte{}, readSentinel(t, ctx, db)); err != nil {
		t.Errorf("stored sentinel does not decrypt with SSO_ENCRYPTION_KEY: %v", err)
	}
}

// TestEnsureStartupEncryptionSentinel_AcceptsOldKeyAsPrevious is step 1 of a key
// change: the process restarts with the new key as SSO_ENCRYPTION_KEY and the old
// one as SSO_ENCRYPTION_KEY_PREVIOUS, before rotate-encryption-key runs.
func TestEnsureStartupEncryptionSentinel_AcceptsOldKeyAsPrevious(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	oldKey, newKey := generateTestKey(t), generateTestKey(t)

	if err := ensureStartupEncryptionSentinel(ctx, db.AppStore, keyConfig(oldKey, [32]byte{})); err != nil {
		t.Fatalf("first start: %v", err)
	}
	if err := ensureStartupEncryptionSentinel(ctx, db.AppStore, keyConfig(newKey, oldKey)); err != nil {
		t.Fatalf("start with the new key and the old key as previous: %v", err)
	}
}

// TestKeyChangeProcedureNeverTripsSentinelCheck follows the key change in
// docs/deployment/runbooks/secret-rotation.md: the first start under the old key,
// a restart with the new key and the old key as previous, rotate-encryption-key,
// and a restart with the new key alone. Every start passes the sentinel check, and
// the sentinel ends under the new key alone.
func TestKeyChangeProcedureNeverTripsSentinelCheck(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	oldKey, newKey := generateTestKey(t), generateTestKey(t)

	if err := ensureStartupEncryptionSentinel(ctx, db.AppStore, keyConfig(oldKey, [32]byte{})); err != nil {
		t.Fatalf("start under the old key: %v", err)
	}
	if err := ensureStartupEncryptionSentinel(ctx, db.AppStore, keyConfig(newKey, oldKey)); err != nil {
		t.Fatalf("restart with the new key and the old key as previous, before rotation: %v", err)
	}
	counts, err := reEncryptAllEncryptedColumns(ctx, db.AppStore.Pool(), newKey, oldKey, nil)
	if err != nil {
		t.Fatalf("rotate-encryption-key: %v", err)
	}
	if counts.EncryptionSentinel != 1 {
		t.Errorf("rotation re-encrypted %d sentinel rows, want 1", counts.EncryptionSentinel)
	}
	if err := ensureStartupEncryptionSentinel(ctx, db.AppStore, keyConfig(newKey, oldKey)); err != nil {
		t.Fatalf("restart with both keys after rotation: %v", err)
	}
	if err := ensureStartupEncryptionSentinel(ctx, db.AppStore, keyConfig(newKey, [32]byte{})); err != nil {
		t.Fatalf("restart with the new key alone after rotation: %v", err)
	}
	if err := crypto.DecryptSentinel(oldKey, [32]byte{}, readSentinel(t, ctx, db)); err == nil {
		t.Error("the sentinel still decrypts with the old key after rotation")
	}
}

// TestKeyChangeRollbackNeverTripsSentinelCheck follows the runbook's rollback
// after rotate-encryption-key ran: the old key becomes SSO_ENCRYPTION_KEY again,
// the new key SSO_ENCRYPTION_KEY_PREVIOUS, and the command runs with them. Every
// start passes, and the sentinel ends under the old key alone.
func TestKeyChangeRollbackNeverTripsSentinelCheck(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	oldKey, newKey := generateTestKey(t), generateTestKey(t)
	f := seedRotationFixture(t, ctx, db, oldKey)

	if _, err := reEncryptAllEncryptedColumns(ctx, db.AppStore.Pool(), newKey, oldKey, nil); err != nil {
		t.Fatalf("rotate to the new key: %v", err)
	}
	if err := ensureStartupEncryptionSentinel(ctx, db.AppStore, keyConfig(oldKey, newKey)); err != nil {
		t.Fatalf("restart with the old key and the new key as previous: %v", err)
	}
	if _, err := reEncryptAllEncryptedColumns(ctx, db.AppStore.Pool(), oldKey, newKey, nil); err != nil {
		t.Fatalf("rotate back to the old key: %v", err)
	}
	if err := ensureStartupEncryptionSentinel(ctx, db.AppStore, keyConfig(oldKey, [32]byte{})); err != nil {
		t.Fatalf("restart with the old key alone: %v", err)
	}
	assertUnderKeyAlone(t, ctx, db, f, oldKey, newKey)
}

// TestStartDuringRotation starts a process with the new key and the old key as
// previous while rotate-encryption-key holds its row locks. The start does not
// wait for the rotation and passes; so does a start with the new key alone after
// the rotation commits.
func TestStartDuringRotation(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	oldKey, newKey := generateTestKey(t), generateTestKey(t)
	seedRotationFixture(t, ctx, db, oldKey)

	var startErr error
	ran := false
	afterReads := func() {
		ran = true
		// The rotation holds the sentinel row's lock: a NOWAIT lock attempt from
		// another connection fails with lock_not_available.
		var key string
		err := db.Pool().QueryRow(ctx,
			"SELECT key FROM system_settings WHERE key = $1 FOR NO KEY UPDATE NOWAIT",
			store.EncryptionSentinelSetting).Scan(&key)
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "55P03" {
			t.Errorf("sentinel row lock probe: err = %v, want lock_not_available (55P03)", err)
		}

		startCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		startErr = ensureStartupEncryptionSentinel(startCtx, db.AppStore, keyConfig(newKey, oldKey))
	}
	if _, err := reEncryptAllEncryptedColumns(ctx, db.AppStore.Pool(), newKey, oldKey, afterReads); err != nil {
		t.Fatalf("rotate-encryption-key: %v", err)
	}
	if !ran {
		t.Fatal("the rotation did not call afterReads")
	}
	if startErr != nil {
		t.Errorf("start while the rotation held its locks: %v", startErr)
	}
	if err := ensureStartupEncryptionSentinel(ctx, db.AppStore, keyConfig(newKey, [32]byte{})); err != nil {
		t.Errorf("start with the new key alone after the rotation: %v", err)
	}
}

// TestEnsureStartupEncryptionSentinel_RefusesOtherKeys covers a process started
// with keys that are not the ones in use: a wrong key, or a key change without
// the old key as SSO_ENCRYPTION_KEY_PREVIOUS.
func TestEnsureStartupEncryptionSentinel_RefusesOtherKeys(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	inUse := generateTestKey(t)
	if err := ensureStartupEncryptionSentinel(ctx, db.AppStore, keyConfig(inUse, [32]byte{})); err != nil {
		t.Fatalf("first start: %v", err)
	}
	before := readSentinel(t, ctx, db)

	for name, cfg := range map[string]*config.Config{
		"other key, no previous key":       keyConfig(generateTestKey(t), [32]byte{}),
		"other key and other previous key": keyConfig(generateTestKey(t), generateTestKey(t)),
	} {
		err := ensureStartupEncryptionSentinel(ctx, db.AppStore, cfg)
		if !errors.Is(err, store.ErrEncryptionSentinelUndecryptable) {
			t.Errorf("%s: err = %v, want ErrEncryptionSentinelUndecryptable", name, err)
			continue
		}
		assertSentinelRefusal(t, name, err)
	}
	if after := readSentinel(t, ctx, db); !bytes.Equal(after, before) {
		t.Error("a refused start changed the stored sentinel")
	}
}

// assertSentinelRefusal checks that a refusal names both key variables, both
// causes (a wrong key or a damaged sentinel) and the runbook that explains what
// to do.
func assertSentinelRefusal(t *testing.T, name string, err error) {
	t.Helper()
	for _, part := range []string{"SSO_ENCRYPTION_KEY ", "SSO_ENCRYPTION_KEY_PREVIOUS", "damaged", "docs/deployment/runbooks/secret-rotation.md"} {
		if !strings.Contains(err.Error(), part) {
			t.Errorf("%s: error %q does not contain %q", name, err, part)
		}
	}
}

// TestServeAndWorkerRefuseUndecryptableSentinel runs the serve and worker
// commands against a database whose sentinel is under another key. Each must
// return the refusal before it starts work. They connect as the application role,
// as in production; serve runs its auto-migrate first, as the migration role, so
// the check also runs after migrations. It uses t.Setenv, so it cannot run in
// parallel.
func TestServeAndWorkerRefuseUndecryptableSentinel(t *testing.T) {
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	if err := ensureStartupEncryptionSentinel(ctx, db.AppStore, keyConfig(generateTestKey(t), [32]byte{})); err != nil {
		t.Fatalf("write sentinel under another key: %v", err)
	}
	before := readSentinel(t, ctx, db)

	// The commands replace the default logger and set the package's log level;
	// keep their startup logs quiet and restore both afterwards. Preserve also
	// restores the standard log package, which the commands' logger redirects.
	defaultlog.Preserve(t)
	defaultLevel := logLevel.Level()
	t.Cleanup(func() { logLevel.Set(defaultLevel) })

	configuredKey := generateTestKey(t)
	t.Setenv("DATABASE_URL", db.AppURL)
	t.Setenv("DATABASE_URL_MIGRATE", db.URL)
	t.Setenv("JWT_SECRET", strings.Repeat("j", 32))
	t.Setenv("APP_ENV", "development")
	t.Setenv("EXTERNAL_URL", "http://localhost:8080")
	t.Setenv("LOG_LEVEL", "error")
	t.Setenv("SSO_ENCRYPTION_KEY", hex.EncodeToString(configuredKey[:]))
	t.Setenv("SSO_ENCRYPTION_KEY_PREVIOUS", "")

	for name, newCmd := range map[string]func() *cobra.Command{"serve": serveCmd, "worker": workerCmd} {
		t.Run(name, func(t *testing.T) {
			runCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
			defer cancel()
			cmd := newCmd()
			cmd.SetContext(runCtx)

			err := cmd.RunE(cmd, nil)
			if !errors.Is(err, store.ErrEncryptionSentinelUndecryptable) {
				t.Fatalf("err = %v, want ErrEncryptionSentinelUndecryptable", err)
			}
			if runCtx.Err() != nil {
				t.Fatal("the command ran until the test's deadline instead of refusing")
			}
			assertSentinelRefusal(t, name, err)
		})
	}
	if after := readSentinel(t, ctx, db); !bytes.Equal(after, before) {
		t.Error("a refused start changed the stored sentinel")
	}
}
