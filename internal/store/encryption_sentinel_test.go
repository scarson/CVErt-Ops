// ABOUTME: Integration tests for writing and checking the encryption key sentinel in system_settings.
// ABOUTME: Run as the restricted application role, which serve and worker use when they write it at startup.
package store_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"testing"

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
