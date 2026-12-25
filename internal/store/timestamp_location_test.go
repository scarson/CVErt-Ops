// ABOUTME: Tests that a timestamptz read through the pool is in UTC, whatever the process's time zone.
// ABOUTME: Covers the pool's own queries and the database/sql handle the generated queries use.
package store_test

import (
	"database/sql"
	"testing"
	"time"

	"github.com/scarson/cvert-ops/internal/testutil"
)

// TestPoolReturnsTimestampsInUTC compares locations, not offsets: on a host whose zone is
// UTC, a time in the host's zone is still not in time.UTC.
func TestPoolReturnsTimestampsInUTC(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	db := testutil.NewTestDB(t)
	const query = "SELECT timestamptz '2026-12-25 23:30:00+09'"
	want := time.Date(2026, time.December, 25, 14, 30, 0, 0, time.UTC)

	for name, read := range map[string]func() (time.Time, error){
		"pgx": func() (got time.Time, err error) {
			err = db.Pool().QueryRow(ctx, query).Scan(&got)
			return got, err
		},
		"database/sql": func() (got time.Time, err error) {
			err = db.DB().QueryRowContext(ctx, query).Scan(&got)
			return got, err
		},
		"database/sql nullable": func() (time.Time, error) {
			var got sql.NullTime
			err := db.DB().QueryRowContext(ctx, query).Scan(&got)
			return got.Time, err
		},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := read()
			if err != nil {
				t.Fatalf("read: %v", err)
			}
			if got.Location() != time.UTC {
				t.Errorf("location = %s, want UTC", got.Location())
			}
			if !got.Equal(want) {
				t.Errorf("time = %s, want %s", got, want)
			}
		})
	}
}
