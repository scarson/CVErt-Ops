// ABOUTME: Tests of the shared SMTP sink's lifecycle: one start per binary, cached failure, cleanup.
// ABOUTME: Start-once tests use a fake start; cleanup tests start real owner-labelled Inbucket containers.
package testutil

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	cerrdefs "github.com/containerd/errdefs"
	"github.com/google/uuid"
	"github.com/moby/moby/client"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

func TestSmtpShare_ConcurrentFirstUseStartsOnce(t *testing.T) {
	t.Parallel()
	var starts atomic.Int32
	want := &smtpSink{info: &TestSMTP{Host: "fake"}}
	share := &smtpShare{start: func(context.Context) (*smtpSink, error) {
		starts.Add(1)
		return want, nil
	}}

	var got [8]*smtpSink
	var errs [8]error
	var wg sync.WaitGroup
	for i := range got {
		wg.Go(func() { got[i], errs[i] = share.get(context.Background()) })
	}
	wg.Wait()

	if n := starts.Load(); n != 1 {
		t.Errorf("start ran %d times for eight concurrent first callers, want 1", n)
	}
	for i := range got {
		if got[i] != want || errs[i] != nil {
			t.Errorf("caller %d got (%p, %v), want (%p, nil)", i, got[i], errs[i], want)
		}
	}
}

func TestSmtpShare_CachesFailedStart(t *testing.T) {
	t.Parallel()
	errStart := errors.New("start failed")
	var starts atomic.Int32
	share := &smtpShare{start: func(context.Context) (*smtpSink, error) {
		starts.Add(1)
		return nil, errStart
	}}

	var errs [8]error
	var wg sync.WaitGroup
	for i := range errs {
		wg.Go(func() { _, errs[i] = share.get(context.Background()) })
	}
	wg.Wait()

	for i, err := range errs {
		if !errors.Is(err, errStart) {
			t.Errorf("caller %d error = %v, want %v", i, err, errStart)
		}
	}
	if _, err := share.get(context.Background()); !errors.Is(err, errStart) {
		t.Errorf("later caller error = %v, want the cached %v", err, errStart)
	}
	if n := starts.Load(); n != 1 {
		t.Errorf("start ran %d times, want 1", n)
	}
}

func TestSmtpShare_InterruptedStartLeavesError(t *testing.T) {
	t.Parallel()
	type startPanic struct{}
	share := &smtpShare{start: func(context.Context) (*smtpSink, error) { panic(startPanic{}) }}

	recovered := func() (r any) {
		defer func() { r = recover() }()
		_, _ = share.get(context.Background())
		return nil
	}()

	if recovered != (startPanic{}) {
		t.Fatalf("get recovered %v, want the start's panic", recovered)
	}
	sink, err := share.get(context.Background())
	if sink != nil || !errors.Is(err, errSMTPStartInterrupted) {
		t.Errorf("get after the panic = (%v, %v), want (nil, %v)", sink, err, errSMTPStartInterrupted)
	}
}

// TestSharedSMTPInfo_RequiresRun is not parallel: it turns off the flag Run sets.
// Parallel tests resume only after it has finished and restored the flag.
func TestSharedSMTPInfo_RequiresRun(t *testing.T) {
	prev := runActive.Load()
	runActive.Store(false)
	t.Cleanup(func() { runActive.Store(prev) })

	_, err := sharedSMTPInfo()

	if err == nil || !strings.Contains(err.Error(), "testutil.Run") || !strings.Contains(err.Error(), "SharedSMTP") {
		t.Errorf("sharedSMTPInfo without testutil.Run = %v, want an error that names SharedSMTP and tells the reader to call testutil.Run", err)
	}
}

func TestSharedSMTP_OneServerPerBinary(t *testing.T) {
	t.Parallel()
	first, second := SharedSMTP(t), SharedSMTP(t)
	if first != second {
		t.Fatalf("SharedSMTP returned %p and %p, want one server", first, second)
	}
	a, b := first.NewMailbox(t), second.NewMailbox(t)
	sendTestMail(t, second, a.Address, "through the second")
	sendTestMail(t, first, b.Address, "through the first")
	if got := a.WaitForMessages(t, 1); got[0].Subject != "through the second" {
		t.Errorf("mailbox a holds %+v", got)
	}
	if got := b.WaitForMessages(t, 1); got[0].Subject != "through the first" {
		t.Errorf("mailbox b holds %+v", got)
	}
}

// recordingStrategy is a readiness check that records the container it was
// given and then fails, so a test can follow that container's cleanup.
type recordingStrategy struct {
	err    error
	mu     sync.Mutex
	id     string
	labels map[string]string
}

func (s *recordingStrategy) WaitUntilReady(ctx context.Context, target wait.StrategyTarget) error {
	resp, err := target.Inspect(ctx)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.id, s.labels = resp.ID, resp.Config.Labels
	return s.err
}

func (s *recordingStrategy) recorded() (string, map[string]string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.id, s.labels
}

// capturingLogger keeps a test's testcontainers output, so the expected
// readiness failure is checked here instead of reaching the shared log.
type capturingLogger struct {
	mu    sync.Mutex
	lines []string
}

func (l *capturingLogger) Printf(format string, v ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, fmt.Sprintf(format, v...))
}

func (l *capturingLogger) text() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Join(l.lines, "\n")
}

// containersWithLabel lists the containers, running or not, carrying label=value.
func containersWithLabel(t *testing.T, cli *testcontainers.DockerClient, label, value string) []string {
	t.Helper()
	list, err := cli.ContainerList(context.Background(), client.ContainerListOptions{
		All:     true,
		Filters: make(client.Filters).Add("label", label+"="+value),
	})
	if err != nil {
		t.Fatalf("list containers: %v", err)
	}
	ids := make([]string, 0, len(list.Items))
	for _, c := range list.Items {
		ids = append(ids, c.ID)
	}
	return ids
}

func dockerClient(t *testing.T) *testcontainers.DockerClient {
	t.Helper()
	cli, err := testcontainers.NewDockerClientWithOpts(context.Background())
	if err != nil {
		t.Fatalf("docker client: %v", err)
	}
	t.Cleanup(func() { _ = cli.Close() })
	return cli
}

func TestStartSMTP_RemovesContainerThatFailsToStart(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	cli := dockerClient(t)
	marker := uuid.NewString()
	errNotReady := errors.New("deliberately not ready")
	strategy := &recordingStrategy{err: errNotReady}
	logs := &capturingLogger{}
	wantOwner, err := ownerLabels()
	if err != nil {
		t.Fatalf("owner labels: %v", err)
	}

	sink, err := startSMTP(ctx,
		testcontainers.WithLogger(logs),
		testcontainers.WithLabels(map[string]string{"cvert-ops.test.case": marker}),
		testcontainers.WithWaitStrategy(strategy),
	)
	id, labels := strategy.recorded()
	// The captured output is shown only when this test fails. Registered first,
	// so it runs last (cleanups run last-in first-out) and also covers a failed
	// emergency removal.
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("testcontainers output:\n%s", logs.text())
		}
	})
	// Registered before any assertion, so a leaked container never outlives the
	// test. RemoveVolumes also drops the image's anonymous /config and /storage
	// volumes, which a plain removal keeps.
	t.Cleanup(func() {
		if id == "" {
			return
		}
		if _, err := cli.ContainerRemove(context.Background(), id, client.ContainerRemoveOptions{Force: true, RemoveVolumes: true}); err != nil && !cerrdefs.IsNotFound(err) {
			t.Errorf("remove leaked container %s: %v", id, err)
		}
	})

	if err == nil {
		closeSharedContainers(nil, sink)
		t.Fatal("startSMTP succeeded although its readiness check failed")
	}
	if !errors.Is(err, errNotReady) {
		t.Fatalf("startSMTP error = %v, want the readiness check's %v", err, errNotReady)
	}
	if id == "" {
		t.Fatal("the readiness check never saw a container")
	}
	want := map[string]string{
		"cvert-ops.test.case": marker,
		ownerPIDLabel:         wantOwner[ownerPIDLabel],
		ownerStartLabel:       wantOwner[ownerStartLabel],
	}
	for label, value := range want {
		if value == "" || labels[label] != value {
			t.Errorf("the container's label %s = %q, want %q", label, labels[label], value)
		}
	}
	if out := logs.text(); !strings.Contains(out, errNotReady.Error()) {
		t.Errorf("testcontainers output does not report the readiness failure %q:\n%s", errNotReady, out)
	}
	if _, err := cli.ContainerInspect(ctx, id, client.ContainerInspectOptions{}); !cerrdefs.IsNotFound(err) {
		t.Errorf("inspect the failed container %s = %v, want not found", id, err)
	}
	if left := containersWithLabel(t, cli, "cvert-ops.test.case", marker); len(left) != 0 {
		t.Errorf("containers left with the marker label: %v", left)
	}
}

// TestCloseSharedContainers_TerminatesSMTPWithoutCluster is the teardown of a
// binary that used the SMTP sink and never started Postgres.
func TestCloseSharedContainers_TerminatesSMTPWithoutCluster(t *testing.T) {
	t.Parallel()
	cli := dockerClient(t)
	marker := uuid.NewString()
	sink, err := startSMTP(context.Background(), testcontainers.WithLabels(map[string]string{"cvert-ops.test.case": marker}))
	if err != nil {
		t.Fatalf("startSMTP: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := sink.ctr.Terminate(ctx); err != nil && !cerrdefs.IsNotFound(err) && !strings.Contains(err.Error(), "No such container") {
			t.Errorf("emergency terminate: %v", err)
		}
	})
	if running := containersWithLabel(t, cli, "cvert-ops.test.case", marker); len(running) != 1 {
		t.Fatalf("containers with the marker label before teardown: %v, want 1", running)
	}

	closeSharedContainers(nil, sink)

	if left := containersWithLabel(t, cli, "cvert-ops.test.case", marker); len(left) != 0 {
		t.Errorf("containers left with the marker label after teardown: %v", left)
	}
}
