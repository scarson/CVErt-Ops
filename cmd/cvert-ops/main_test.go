// ABOUTME: TestMain for this package's tests; testutil.Run owns the shared Postgres container.
// ABOUTME: Runs a command of cvert-ops instead when a test starts this binary as such a process.
package main

import (
	"os"
	"testing"

	"github.com/scarson/cvert-ops/internal/testutil"
)

// processCommandEnv, set in the environment to the name of a command, makes the test binary
// run that command as cvert-ops does.
const processCommandEnv = "CVERT_OPS_TEST_PROCESS_COMMAND"

func TestMain(m *testing.M) {
	if name := os.Getenv(processCommandEnv); name != "" {
		os.Args = []string{"cvert-ops", name}
		main()
		os.Exit(0)
	}
	os.Exit(testutil.Run(m))
}
