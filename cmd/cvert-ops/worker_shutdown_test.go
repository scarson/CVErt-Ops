// ABOUTME: Tests how `cvert-ops worker` stops while a job is running, as a separate process.
// ABOUTME: The job is a retention cleanup held up by a table lock that the test takes.
package main

import (
	"context"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/scarson/cvert-ops/internal/testutil"
)

// workerProcess is a running `cvert-ops worker` whose retention cleanup waits for a lock.
type workerProcess struct {
	cmd    *exec.Cmd
	output *testutil.CapturedLog
	exited chan struct{} // closed when the process has ended
}

func startWorkerWithBlockedJob(t *testing.T, shutdownTimeoutSeconds string) *workerProcess {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("a process cannot be sent SIGTERM on Windows")
	}
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	lock, err := db.Pool().Begin(ctx)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	t.Cleanup(func() { _ = lock.Rollback(ctx) })
	if _, err := lock.Exec(ctx, "LOCK TABLE cve_raw_payloads IN ACCESS EXCLUSIVE MODE"); err != nil {
		t.Fatalf("lock table: %v", err)
	}

	p := &workerProcess{output: &testutil.CapturedLog{}, exited: make(chan struct{})}
	p.cmd = exec.Command(os.Args[0]) //nolint:gosec,noctx // G204: this test binary; stopped by signals and the cleanup below
	p.cmd.Env = append(os.Environ(),
		workerProcessEnv+"=1",
		"DATABASE_URL="+db.Pool().Config().ConnString(),
		"JWT_SECRET=worker-shutdown-test-secret-32-bytes!",
		"SSO_ENCRYPTION_KEY=5ec7e75ec7e75ec7e75ec7e75ec7e75ec7e75ec7e75ec7e75ec7e75ec7e75ec7",
		"APP_ENV=development",
		"FEED_SCHEDULER_ENABLED=false",
		"RETENTION_CLEANUP_ENABLED=true",
		"DB_STATEMENT_TIMEOUT_MS=0", // the blocked statement must outlast the test
		"METRICS_PORT=0",
		"SHUTDOWN_TIMEOUT_SECONDS="+shutdownTimeoutSeconds,
	)
	p.cmd.Stdout, p.cmd.Stderr = p.output, p.output
	if err := p.cmd.Start(); err != nil {
		t.Fatalf("start worker: %v", err)
	}
	go func() {
		_ = p.cmd.Wait() // the exit is read from ProcessState
		close(p.exited)
	}()
	t.Cleanup(func() {
		_ = p.cmd.Process.Kill()
		<-p.exited
		if t.Failed() {
			t.Logf("worker output:\n%s", p.output.String())
		}
	})
	db.WaitForLockWait(t, ctx, "CleanupCveRawPayloads", p.exited)
	return p
}

func (p *workerProcess) terminate(t *testing.T) {
	t.Helper()
	if err := p.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatalf("signal worker: %v", err)
	}
}

// waitExit waits far less than the 10 minutes a job may run.
func (p *workerProcess) waitExit(t *testing.T) {
	t.Helper()
	select {
	case <-p.exited:
	case <-time.After(time.Minute):
		t.Fatal("worker still running a minute after it was told to stop")
	}
}

func TestWorker_StopsWithinShutdownTimeout(t *testing.T) {
	t.Parallel()
	p := startWorkerWithBlockedJob(t, "1")
	p.terminate(t)
	p.waitExit(t)
	if code := p.cmd.ProcessState.ExitCode(); code != 0 {
		t.Errorf("exit code %d, want 0", code)
	}
	if !strings.Contains(p.output.String(), "worker pool did not stop within shutdown timeout") {
		t.Error("the worker did not log that it left a job running")
	}
}

func TestWorker_SecondSignalStopsAtOnce(t *testing.T) {
	t.Parallel()
	p := startWorkerWithBlockedJob(t, "600")
	p.terminate(t)
	deadline := time.Now().Add(time.Minute)
	for !strings.Contains(p.output.String(), "shutting down") {
		if time.Now().After(deadline) {
			t.Fatal("worker did not start to shut down")
		}
		time.Sleep(20 * time.Millisecond)
	}
	p.terminate(t)
	p.waitExit(t)
	if status, ok := p.cmd.ProcessState.Sys().(syscall.WaitStatus); !ok || !status.Signaled() {
		t.Errorf("worker ended with %v, want termination by the second signal", p.cmd.ProcessState)
	}
}
