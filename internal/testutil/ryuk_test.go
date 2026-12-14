// ABOUTME: Verifies that Ryuk (testcontainers reaper) cleans up containers when the test process crashes.
// ABOUTME: Launches a subprocess that starts a container and exits without cleanup; asserts the container is reaped.
package testutil_test

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	cerrdefs "github.com/containerd/errdefs"
	"github.com/google/uuid"
	"github.com/moby/moby/client"
	"github.com/testcontainers/testcontainers-go"

	"github.com/scarson/cvert-ops/internal/testutil"
)

// TestRyuk_ReapsOrphanedContainers verifies that when a test process exits
// without calling t.Cleanup (simulating a crash), Ryuk detects the broken
// connection and removes the container automatically.
//
// Flow:
//  1. Build a helper binary that starts a Postgres testcontainer and os.Exit(1)
//  2. Run the binary — capture the container ID from stdout
//  3. Wait up to 30s for Docker to report the container as removed
//  4. Assert the container no longer exists
//
// It runs in parallel with the package's other tests: the helper's container
// carries no owner labels, so no orphan sweep removes it, and the test shares
// no package state.
func TestRyuk_ReapsOrphanedContainers(t *testing.T) {
	t.Parallel()
	if os.Getenv("TESTCONTAINERS_RYUK_DISABLED") == "true" {
		t.Skip("Ryuk is disabled via TESTCONTAINERS_RYUK_DISABLED env var")
	}

	ctx := context.Background()

	// Build the crash helper as a standalone binary.
	helperBin := t.TempDir() + "/ryuk_crash_helper.exe"
	build := exec.CommandContext(ctx, "go", "build", "-o", helperBin, "./internal/testutil/testdata/ryuk_crash_helper") //nolint:gosec // test helper, args are hardcoded
	build.Dir = findProjectRoot(t)
	build.Stderr = os.Stderr
	if err := build.Run(); err != nil {
		t.Fatalf("build crash helper: %v", err)
	}

	// Run the crash helper — it prints the container ID to stdout and exits.
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, helperBin) //nolint:gosec // test helper, path from t.TempDir()
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	cmd.Dir = findProjectRoot(t)
	// The helper gets its own Ryuk session. With TESTCONTAINERS_SESSION_ID or
	// a session.id property set, it would otherwise join this binary's
	// session, and Ryuk, which reaps only when every client of a session has
	// disconnected, would wait for the shared Postgres container's connection,
	// which lasts until the package's tests end.
	cmd.Env = append(os.Environ(), "TESTCONTAINERS_SESSION_ID="+uuid.NewString())

	// The helper exits non-zero on purpose — we expect an error.
	err := cmd.Run()
	if err == nil {
		t.Fatal("expected crash helper to exit non-zero")
	}

	containerID := strings.TrimSpace(stdout.String())
	if containerID == "" {
		t.Fatalf("crash helper produced no container ID; stderr:\n%s", stderr.String())
	}
	t.Logf("crash helper started container %s and exited", containerID)

	// Connect to Docker and poll until the container is gone. The client
	// resolves the daemon as testcontainers does in the helper (tc.host before
	// DOCKER_HOST), so a not-found answer comes from the daemon that ran the
	// container, not from another one.
	cli, err := testcontainers.NewDockerClientWithOpts(ctx)
	if err != nil {
		t.Fatalf("docker client: %v", err)
	}
	defer cli.Close() //nolint:errcheck

	// Each daemon call is bounded: the client sets no request timeout, so an
	// unresponsive daemon would otherwise hold the test past its deadline.
	inspect := func() (client.ContainerInspectResult, error) {
		callCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		return cli.ContainerInspect(callCtx, containerID, client.ContainerInspectOptions{})
	}
	// removeOrphan force-removes the container with a fresh context and
	// describes any failure other than not-found, for the failure message.
	removeOrphan := func() string {
		callCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_, err := cli.ContainerRemove(callCtx, containerID, client.ContainerRemoveOptions{Force: true})
		if err != nil && !cerrdefs.IsNotFound(err) {
			return fmt.Sprintf("\nForced removal also failed, so the container may still exist: %v", err)
		}
		return ""
	}

	start := time.Now()
	deadline := start.Add(30 * time.Second)
	for time.Now().Before(deadline) {
		info, inspectErr := inspect()
		absent, err := testutil.ContainerAbsent(inspectErr)
		switch {
		case absent:
			t.Logf("container %s reaped by Ryuk after %s", containerID, time.Since(start).Round(time.Second))
			return
		case err != nil:
			// Not a not-found error, so it says nothing about removal: keep polling.
			t.Logf("inspect container %s: %v; polling again", containerID, err)
		case info.Container.State != nil && !info.Container.State.Running:
			// State is a pointer and may be nil in the inspect response.
			t.Logf("container %s stopped, waiting for removal...", containerID)
		}
		time.Sleep(1 * time.Second)
	}

	// Last check — maybe it was removed right at the deadline.
	_, inspectErr := inspect()
	absent, err := testutil.ContainerAbsent(inspectErr)
	if absent {
		t.Logf("container %s reaped by Ryuk (at deadline)", containerID)
		return
	}
	if err != nil {
		t.Fatalf("inspect container %s at the deadline: %v; cannot tell whether Ryuk reaped it%s", containerID, err, removeOrphan())
	}

	// Clean up the orphan ourselves, then fail.
	t.Fatalf("Ryuk did NOT reap container %s within 30s — container was orphaned.\n"+
		"Check that ryuk.disabled is not set in ~/.testcontainers.properties\n"+
		"Crash helper stderr:\n%s%s", containerID, stderr.String(), removeOrphan())
}

// findProjectRoot walks up from CWD to find go.mod.
func findProjectRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	for {
		if _, err := os.Stat(dir + "/go.mod"); err == nil {
			return dir
		}
		parent := dir[:strings.LastIndex(dir, string(os.PathSeparator))]
		if parent == dir {
			t.Fatal("could not find project root (go.mod)")
		}
		dir = parent
	}
}
