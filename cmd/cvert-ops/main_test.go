// ABOUTME: TestMain for this package's tests; testutil.Run owns the shared Postgres container.
// ABOUTME: Runs the worker command instead when a test starts this binary as a worker process.
package main

import (
	"fmt"
	"os"
	"testing"

	"github.com/scarson/cvert-ops/internal/testutil"
)

// workerProcessEnv, set in the environment, makes the test binary run `cvert-ops worker`.
const workerProcessEnv = "CVERT_OPS_TEST_WORKER_PROCESS"

func TestMain(m *testing.M) {
	if os.Getenv(workerProcessEnv) != "" {
		cmd := workerCmd()
		cmd.SetArgs(nil)
		if err := cmd.Execute(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(testutil.Run(m))
}
