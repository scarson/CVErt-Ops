// ABOUTME: TestMain for this package's tests; testutil.Run owns the shared Postgres container.
// ABOUTME: Runs serve or worker instead when a test starts this binary as such a process.
package main

import (
	"fmt"
	"os"
	"testing"

	"github.com/scarson/cvert-ops/internal/testutil"
)

// processCommandEnv, set in the environment to "serve" or "worker", makes the test binary
// run that command.
const processCommandEnv = "CVERT_OPS_TEST_PROCESS_COMMAND"

func TestMain(m *testing.M) {
	if name := os.Getenv(processCommandEnv); name != "" {
		cmd := workerCmd()
		if name == "serve" {
			cmd = serveCmd()
		}
		cmd.SetArgs(nil)
		if err := cmd.Execute(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(testutil.Run(m))
}
