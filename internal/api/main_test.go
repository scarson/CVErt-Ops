// ABOUTME: TestMain for this package's tests; testutil.Run owns the shared Postgres container.
// ABOUTME: testutil.NewTestDB clones a per-test database from it; Run terminates it after the tests.
package api

import (
	"os"
	"testing"
	"time"

	"github.com/scarson/cvert-ops/internal/testutil"
)

func TestMain(m *testing.M) {
	// The API answers in UTC wherever the server runs, so the tests run in a zone that is
	// not UTC. It is set before anything can read the clock: time.Now reads time.Local.
	time.Local = time.FixedZone("UTC+9", 9*60*60)
	os.Exit(testutil.Run(m))
}
