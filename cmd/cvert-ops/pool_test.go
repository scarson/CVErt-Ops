// ABOUTME: Tests the settings newPool gives the server's database connections.
// ABOUTME: Runs against a real Postgres database.
package main

import (
	"testing"
	"time"

	"github.com/scarson/cvert-ops/internal/config"
	"github.com/scarson/cvert-ops/internal/testutil"
)

func TestNewPool_ReturnsTimestampsInUTC(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	pool, err := newPool(t.Context(), &config.Config{ //nolint:exhaustruct // test: only the pool's settings are read
		DatabaseURL:          db.URL,
		DBQueryExecMode:      "cache_describe",
		DBStatementTimeoutMS: 14000,
		DBMaxConns:           1,
		DBMaxConnIdleTime:    time.Minute,
	})
	if err != nil {
		t.Fatalf("newPool: %v", err)
	}
	t.Cleanup(pool.Close)

	var got time.Time
	if err := pool.QueryRow(t.Context(), "SELECT now()").Scan(&got); err != nil {
		t.Fatalf("read a timestamp: %v", err)
	}
	if got.Location() != time.UTC {
		t.Errorf("location = %s, want UTC", got.Location())
	}
}
