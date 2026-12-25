// ABOUTME: Tests that the import-bulk command, which is not built, fails and says so.
// ABOUTME: Runs it as a separate process: a script reads the exit code.
package main

import (
	"strings"
	"testing"

	"github.com/scarson/cvert-ops/internal/testutil"
)

func TestImportBulk_FailsWithAPlainMessage(t *testing.T) {
	t.Parallel()
	p := startProcess(t, testutil.NewTestDB(t), "import-bulk")
	p.waitExit(t)
	if code := p.cmd.ProcessState.ExitCode(); code != 1 {
		t.Errorf("exit code %d, want 1", code)
	}
	if output := p.output.String(); !strings.Contains(output, "import-bulk is not built") {
		t.Errorf("output = %q, want it to say that import-bulk is not built", output)
	}
}
