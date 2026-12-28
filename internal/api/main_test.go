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
	// The API answers in UTC wherever the server runs. In a process whose zone is UTC, as on
	// CI, an answer in the server's zone looks right, so these tests run in another one. It
	// is ahead of UTC because its offset then has a plus sign, which a query string that is
	// not escaped turns into a space. It is set before testutil.Run starts the tests and
	// their background work, because time.Now reads time.Local.
	time.Local = time.FixedZone("UTC+9", 9*60*60)
	os.Exit(testutil.Run(m))
}
