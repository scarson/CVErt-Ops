// ABOUTME: Test helper that captures what the process-wide default slog logger writes.
// ABOUTME: It refuses to run in a parallel test, because every test in the binary shares that logger.
package testutil

import (
	"bytes"
	"log"
	"log/slog"
	"sync"
	"testing"

	logpkg "github.com/scarson/cvert-ops/internal/log"
)

// LogFormat selects the handler that CaptureDefaultLog installs.
type LogFormat int

// The formats CaptureDefaultLog can write: slog's text and JSON handlers.
const (
	TextLog LogFormat = iota
	JSONLog
)

// CapturedLog collects log output. Writes and reads are locked: detached goroutines
// that an earlier test started may still log while a later test reads.
type CapturedLog struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (c *CapturedLog) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.buf.Write(p)
}

// Bytes returns a copy of everything written so far.
func (c *CapturedLog) Bytes() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return bytes.Clone(c.buf.Bytes())
}

func (c *CapturedLog) String() string {
	return string(c.Bytes())
}

// Reset discards everything written so far.
func (c *CapturedLog) Reset() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.buf.Reset()
}

// CaptureDefaultLog replaces the process-wide default slog logger with one that
// writes to the returned buffer in the given format, and restores it when the test
// ends. Application code logs through the default logger, so a test that checks what
// it logs has to replace it. Like the server's logger, the replacement writes the
// attributes a record's context carries (logpkg.NewHandler).
//
// The default logger is shared by every test in the binary, so a test that replaces
// it must not run alongside another test: a parallel test logging at the same time
// would write into this test's buffer, and a parallel test replacing it too would
// take this test's records. The t.Setenv call makes the testing package enforce that:
// t.Setenv panics in a test that called t.Parallel, and t.Parallel panics in a test
// that called t.Setenv. The variable itself is read by nothing.
//
// slog.SetDefault with a handler other than slog's own default also points the
// standard log package at that handler and clears its flags, and restoring the slog
// default does not undo that, so the log package's writer and flags are restored too.
func CaptureDefaultLog(t testing.TB, format LogFormat, opts *slog.HandlerOptions) *CapturedLog {
	t.Helper()
	t.Setenv("CVERT_OPS_TEST_REPLACES_DEFAULT_LOGGER", "1")

	logs := &CapturedLog{}
	var handler slog.Handler
	switch format {
	case TextLog:
		handler = slog.NewTextHandler(logs, opts)
	case JSONLog:
		handler = slog.NewJSONHandler(logs, opts)
	default:
		t.Fatalf("CaptureDefaultLog: unknown log format %d", format)
	}

	origSlog, origLogWriter, origLogFlags := slog.Default(), log.Writer(), log.Flags()
	slog.SetDefault(slog.New(logpkg.NewHandler(handler)))
	t.Cleanup(func() {
		slog.SetDefault(origSlog)
		log.SetOutput(origLogWriter)
		log.SetFlags(origLogFlags)
	})
	return logs
}
