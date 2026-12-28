// ABOUTME: Integration tests for writing and checking the encryption key sentinel in system_settings.
// ABOUTME: Run as the restricted application role, which serve and worker use when they write it at startup.
package store_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/scarson/cvert-ops/internal/crypto"
	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
)

func randomKey(t *testing.T) [32]byte {
	t.Helper()
	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil {
		t.Fatalf("generate key: %v", err)
	}
	return key
}

// readSentinel returns the stored sentinel, failing the test if there is none.
func readSentinel(t *testing.T, ctx context.Context, db *testutil.TestDB) []byte {
	t.Helper()
	var value []byte
	if err := db.Pool().QueryRow(ctx,
		"SELECT value FROM system_settings WHERE key = $1", store.EncryptionSentinelSetting,
	).Scan(&value); err != nil {
		t.Fatalf("read sentinel: %v", err)
	}
	return value
}

func TestEnsureEncryptionSentinel_WritesSentinelUnderCurrentKey(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	key := randomKey(t)

	if err := db.AppStore.EnsureEncryptionSentinel(ctx, key, [32]byte{}); err != nil {
		t.Fatalf("EnsureEncryptionSentinel: %v", err)
	}

	if err := crypto.DecryptSentinel(key, [32]byte{}, readSentinel(t, ctx, db)); err != nil {
		t.Errorf("stored sentinel does not decrypt with the current key: %v", err)
	}
}

// TestEnsureEncryptionSentinel_KeepsExistingSentinel checks that a process
// started with the new key as current and the old key as previous accepts the
// sentinel and leaves it as it is: re-encrypting it is the rotation command's work.
func TestEnsureEncryptionSentinel_KeepsExistingSentinel(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	oldKey, newKey := randomKey(t), randomKey(t)

	if err := db.AppStore.EnsureEncryptionSentinel(ctx, oldKey, [32]byte{}); err != nil {
		t.Fatalf("EnsureEncryptionSentinel with the old key: %v", err)
	}
	before := readSentinel(t, ctx, db)

	if err := db.AppStore.EnsureEncryptionSentinel(ctx, newKey, oldKey); err != nil {
		t.Fatalf("EnsureEncryptionSentinel with the new key and the old key as previous: %v", err)
	}
	if err := db.AppStore.EnsureEncryptionSentinel(ctx, oldKey, [32]byte{}); err != nil {
		t.Fatalf("EnsureEncryptionSentinel again with the old key: %v", err)
	}

	if after := readSentinel(t, ctx, db); !bytes.Equal(before, after) {
		t.Error("EnsureEncryptionSentinel changed an existing sentinel")
	}
}

func TestEnsureEncryptionSentinel_RejectsSentinelUnderOtherKeys(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	writtenWith := randomKey(t)

	if err := db.AppStore.EnsureEncryptionSentinel(ctx, writtenWith, [32]byte{}); err != nil {
		t.Fatalf("EnsureEncryptionSentinel: %v", err)
	}
	before := readSentinel(t, ctx, db)

	cases := map[string][2][32]byte{
		"other current key, no previous key": {randomKey(t), {}},
		"other current and previous keys":    {randomKey(t), randomKey(t)},
	}
	for name, keys := range cases {
		err := db.AppStore.EnsureEncryptionSentinel(ctx, keys[0], keys[1])
		if !errors.Is(err, store.ErrEncryptionSentinelUndecryptable) {
			t.Errorf("%s: err = %v, want ErrEncryptionSentinelUndecryptable", name, err)
		}
	}

	if after := readSentinel(t, ctx, db); !bytes.Equal(before, after) {
		t.Error("a rejected EnsureEncryptionSentinel changed the stored sentinel")
	}
}

// TestEnsureEncryptionSentinel_RejectsDamagedSentinel stores a value too short to
// be ciphertext.
func TestEnsureEncryptionSentinel_RejectsDamagedSentinel(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	if _, err := db.Pool().Exec(ctx,
		"INSERT INTO system_settings (key, value) VALUES ($1, $2)", store.EncryptionSentinelSetting, []byte{1, 2, 3},
	); err != nil {
		t.Fatalf("store damaged sentinel: %v", err)
	}

	err := db.AppStore.EnsureEncryptionSentinel(ctx, randomKey(t), randomKey(t))
	if !errors.Is(err, store.ErrEncryptionSentinelUndecryptable) {
		t.Errorf("err = %v, want ErrEncryptionSentinelUndecryptable", err)
	}
}

// TestEnsureEncryptionSentinel_ConcurrentStarts runs several processes' startup
// at once on an empty table: each succeeds, and one sentinel is stored.
func TestEnsureEncryptionSentinel_ConcurrentStarts(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	key := randomKey(t)

	const starts = 8
	errs := make(chan error, starts)
	start := make(chan struct{})
	for range starts {
		go func() {
			<-start
			errs <- db.AppStore.EnsureEncryptionSentinel(ctx, key, [32]byte{})
		}()
	}
	close(start)
	for range starts {
		if err := <-errs; err != nil {
			t.Errorf("concurrent EnsureEncryptionSentinel: %v", err)
		}
	}

	var n int
	if err := db.Pool().QueryRow(ctx,
		"SELECT count(*) FROM system_settings WHERE key = $1", store.EncryptionSentinelSetting,
	).Scan(&n); err != nil {
		t.Fatalf("count sentinels: %v", err)
	}
	if n != 1 {
		t.Errorf("sentinel rows = %d, want 1", n)
	}
	if err := crypto.DecryptSentinel(key, [32]byte{}, readSentinel(t, ctx, db)); err != nil {
		t.Errorf("stored sentinel does not decrypt with the key: %v", err)
	}
}

// TestEnsureEncryptionSentinel_WaitsForUncommittedSentinel holds another
// process's uncommitted sentinel insert open. The start's insert waits on it, and
// after the commit the start checks the sentinel that process wrote: it passes
// when that process used the same key and refuses when it used another.
func TestEnsureEncryptionSentinel_WaitsForUncommittedSentinel(t *testing.T) {
	t.Parallel()
	for name, sameKey := range map[string]bool{"same key": true, "other key": false} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			db := testutil.NewTestDB(t)
			ctx := context.Background()
			key := randomKey(t)
			otherKey := key
			if !sameKey {
				otherKey = randomKey(t)
			}
			theirs, err := crypto.EncryptSentinel(otherKey)
			if err != nil {
				t.Fatalf("EncryptSentinel: %v", err)
			}

			tx, err := db.Pool().Begin(ctx)
			if err != nil {
				t.Fatalf("begin: %v", err)
			}
			defer tx.Rollback(ctx) //nolint:errcheck // a no-op after the commit
			if _, err := tx.Exec(ctx, "INSERT INTO system_settings (key, value) VALUES ($1, $2)",
				store.EncryptionSentinelSetting, theirs); err != nil {
				t.Fatalf("insert the other process's sentinel: %v", err)
			}

			result := make(chan error, 1)
			finished := make(chan struct{})
			go func() {
				defer close(finished)
				result <- db.AppStore.EnsureEncryptionSentinel(ctx, key, [32]byte{})
			}()
			db.WaitForLockWait(t, ctx, "InsertSystemSettingIfAbsent", finished)
			if err := tx.Commit(ctx); err != nil {
				t.Fatalf("commit the other process's sentinel: %v", err)
			}

			err = <-result
			if sameKey && err != nil {
				t.Errorf("start after a sentinel under the same key: %v", err)
			}
			if !sameKey && !errors.Is(err, store.ErrEncryptionSentinelUndecryptable) {
				t.Errorf("start after a sentinel under another key: err = %v, want ErrEncryptionSentinelUndecryptable", err)
			}
			if stored := readSentinel(t, ctx, db); !bytes.Equal(stored, theirs) {
				t.Error("the stored sentinel is not the one the other process committed")
			}
		})
	}
}

// TestEnsureEncryptionSentinel_DatabaseErrorIsNotAKeyMismatch drops
// system_settings: the start fails with the database error, not as a key mismatch.
func TestEnsureEncryptionSentinel_DatabaseErrorIsNotAKeyMismatch(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	if _, err := db.Pool().Exec(ctx, "DROP TABLE system_settings"); err != nil {
		t.Fatalf("drop system_settings: %v", err)
	}

	err := db.AppStore.EnsureEncryptionSentinel(ctx, randomKey(t), [32]byte{})
	if err == nil {
		t.Fatal("EnsureEncryptionSentinel succeeded without system_settings")
	}
	if errors.Is(err, store.ErrEncryptionSentinelUndecryptable) {
		t.Errorf("a database error was reported as a key mismatch: %v", err)
	}
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "42P01" {
		t.Errorf("error %q does not carry the database error undefined_table (42P01)", err)
	}
}

func TestEnsureEncryptionSentinel_RefusesZeroKey(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	if err := db.AppStore.EnsureEncryptionSentinel(ctx, [32]byte{}, [32]byte{}); err == nil {
		t.Fatal("EnsureEncryptionSentinel accepted the zero key")
	}
	var n int
	if err := db.Pool().QueryRow(ctx,
		"SELECT count(*) FROM system_settings WHERE key = $1", store.EncryptionSentinelSetting,
	).Scan(&n); err != nil {
		t.Fatalf("count sentinels: %v", err)
	}
	if n != 0 {
		t.Errorf("a sentinel was written under the zero key")
	}
}
