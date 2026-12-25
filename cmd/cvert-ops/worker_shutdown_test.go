// ABOUTME: Tests how `cvert-ops serve` and `worker` stop while a job is running, as separate processes.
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

	"github.com/scarson/cvert-ops/internal/retention"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// workerProcess is a running `cvert-ops` serve or worker.
type workerProcess struct {
	cmd    *exec.Cmd
	output *testutil.CapturedLog
	exited chan struct{} // closed when the process has ended
	db     *testutil.TestDB
	// unblock releases the lock that startWithBlockedJob has the retention cleanup wait for.
	unblock func()
}

// startWithBlockedJob starts a process and returns once its retention cleanup waits for a lock.
func startWithBlockedJob(t *testing.T, command, shutdownTimeoutSeconds string) *workerProcess {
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
	unblock := func() { _ = lock.Rollback(ctx) }
	t.Cleanup(unblock)
	if _, err := lock.Exec(ctx, "LOCK TABLE cve_raw_payloads IN ACCESS EXCLUSIVE MODE"); err != nil {
		t.Fatalf("lock table: %v", err)
	}

	p := startProcess(t, db, command,
		"RETENTION_CLEANUP_ENABLED=true",
		"DB_STATEMENT_TIMEOUT_MS=0", // the blocked statement must outlast the test
		"SHUTDOWN_TIMEOUT_SECONDS="+shutdownTimeoutSeconds,
	)
	p.unblock = unblock
	db.WaitForLockWait(t, ctx, "CleanupCveRawPayloads", p.exited)
	return p
}

// startProcess runs `cvert-ops` serve or worker on db with the feed scheduler off and env
// added to its environment, until the test ends.
func startProcess(t *testing.T, db *testutil.TestDB, command string, env ...string) *workerProcess {
	t.Helper()
	p := &workerProcess{output: &testutil.CapturedLog{}, exited: make(chan struct{}), db: db}
	p.cmd = exec.Command(os.Args[0]) //nolint:gosec,noctx // G204: this test binary; stopped by signals and the cleanup below
	p.cmd.Env = append(os.Environ(),
		processCommandEnv+"="+command,
		"LISTEN_ADDR=127.0.0.1:0",
		"DATABASE_URL="+db.Pool().Config().ConnString(),
		"JWT_SECRET=worker-shutdown-test-secret-32-bytes!",
		"SSO_ENCRYPTION_KEY=5ec7e75ec7e75ec7e75ec7e75ec7e75ec7e75ec7e75ec7e75ec7e75ec7e75ec7",
		"APP_ENV=development",
		"FEED_SCHEDULER_ENABLED=false",
		"METRICS_PORT=0",
	)
	p.cmd.Env = append(p.cmd.Env, env...)
	p.cmd.Stdout, p.cmd.Stderr = p.output, p.output
	if err := p.cmd.Start(); err != nil {
		t.Fatalf("start %s: %v", command, err)
	}
	go func() {
		_ = p.cmd.Wait() // the exit is read from ProcessState
		close(p.exited)
	}()
	t.Cleanup(func() {
		_ = p.cmd.Process.Kill()
		<-p.exited
		if t.Failed() {
			t.Logf("%s output:\n%s", command, p.output.String())
		}
	})
	return p
}

func (p *workerProcess) terminate(t *testing.T) {
	t.Helper()
	if err := p.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatalf("signal process: %v", err)
	}
}

// waitOutput waits until the process has logged text.
func (p *workerProcess) waitOutput(t *testing.T, text string) {
	t.Helper()
	deadline := time.Now().Add(time.Minute)
	for !strings.Contains(p.output.String(), text) {
		if time.Now().After(deadline) {
			t.Fatalf("process did not log %q", text)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// waitExit waits far less than the 10 minutes a job may run.
func (p *workerProcess) waitExit(t *testing.T) {
	t.Helper()
	select {
	case <-p.exited:
	case <-time.After(time.Minute):
		t.Fatal("process still running a minute after it was told to stop")
	}
}

func TestWorker_StopsWithinShutdownTimeout(t *testing.T) {
	t.Parallel()
	p := startWithBlockedJob(t, "worker", "1")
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
	p := startWithBlockedJob(t, "worker", "600")
	p.terminate(t)
	p.waitOutput(t, "shutting down")
	p.terminate(t)
	p.waitExit(t)
	if status, ok := p.cmd.ProcessState.Sys().(syscall.WaitStatus); !ok || !status.Signaled() {
		t.Errorf("worker ended with %v, want termination by the second signal", p.cmd.ProcessState)
	}
}

// TestServe_WaitsForRunningJob covers a job in progress when serve is told to stop: it may
// finish within the shutdown timeout, so that it is not left claimed by a process that is
// gone. The job is released only once everything else in serve has stopped.
func TestServe_WaitsForRunningJob(t *testing.T) {
	t.Parallel()
	p := startWithBlockedJob(t, "serve", "600")
	p.terminate(t)
	p.waitOutput(t, "delivery worker stopped")
	p.unblock()
	p.waitExit(t)
	if code := p.cmd.ProcessState.ExitCode(); code != 0 {
		t.Errorf("exit code %d, want 0", code)
	}
	var status string
	if err := p.db.Pool().QueryRow(context.Background(),
		"SELECT status FROM job_queue WHERE queue = $1", retention.JobQueue).Scan(&status); err != nil {
		t.Fatalf("read job: %v", err)
	}
	if status != "succeeded" {
		t.Errorf("job status after the shutdown = %q, want succeeded", status)
	}
}

// TestWaitStopped_ComponentStoppedAtTimeout covers a component that has stopped by the time
// its turn to be waited for comes, after another one used up the shutdown timeout.
func TestWaitStopped_ComponentStoppedAtTimeout(t *testing.T) {
	logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	stopped := make(chan struct{})
	close(stopped)
	const waits = 50 // a select between two ready channels picks at random
	for range waits {
		waitStopped(ended, "delivery worker", stopped)
	}
	if n := len(logs.JSONRecords(t, "msg", "delivery worker stopped")); n != waits {
		t.Errorf("logged as stopped %d times of %d", n, waits)
	}
}
