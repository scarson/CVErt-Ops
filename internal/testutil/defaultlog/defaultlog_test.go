// ABOUTME: Tests that Preserve and Replace restore slog's default logger and the log package's
// ABOUTME: writer, flags and prefix exactly, from a known baseline, and refuse parallel tests.
package defaultlog_test

import (
	"bytes"
	"fmt"
	"io"
	"log"
	"log/slog"
	"strings"
	"testing"

	"github.com/scarson/cvert-ops/internal/testutil/defaultlog"
)

// initialDefault is slog's own default logger. Package-level variables are
// initialized before any test runs, so no test can have replaced it yet.
var initialDefault = slog.Default()

const (
	baseFlags  = log.LstdFlags | log.Lshortfile
	basePrefix = "base: "
)

// state is everything Preserve restores.
type state struct {
	logger *slog.Logger
	writer io.Writer
	flags  int
	prefix string
}

func current() state {
	return state{slog.Default(), log.Writer(), log.Flags(), log.Prefix()}
}

func requireState(t *testing.T, got, want state) {
	t.Helper()
	if got.logger != want.logger {
		t.Error("slog.Default() is not the logger from before")
	}
	if got.writer != want.writer {
		t.Errorf("log.Writer() is %T %p, want %T %p", got.writer, got.writer, want.writer, want.writer)
	}
	if got.flags != want.flags {
		t.Errorf("log.Flags() = %d, want %d", got.flags, want.flags)
	}
	if got.prefix != want.prefix {
		t.Errorf("log.Prefix() = %q, want %q", got.prefix, want.prefix)
	}
}

// builtinBaseline preserves the test's state and sets a known one: slog's own
// default logger, which writes through the log package, and the log package
// writing to real, the stand-in for the test binary's real output.
func builtinBaseline(t *testing.T) (real *bytes.Buffer) {
	t.Helper()
	defaultlog.Preserve(t)
	real = &bytes.Buffer{}
	slog.SetDefault(initialDefault) // slog's own handler: the log package is left alone
	log.SetOutput(real)
	log.SetFlags(baseFlags)
	log.SetPrefix(basePrefix)
	return real
}

// customBaseline preserves the test's state, installs a custom slog logger,
// which redirects the log package, then sets the log package independently.
func customBaseline(t *testing.T) state {
	t.Helper()
	defaultlog.Preserve(t)
	slog.SetDefault(slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil)))
	log.SetOutput(&bytes.Buffer{})
	log.SetFlags(baseFlags)
	log.SetPrefix(basePrefix)
	return current()
}

func TestReplace_LaterLinesReachTheRealOutput(t *testing.T) {
	real := builtinBaseline(t)
	var capture bytes.Buffer
	t.Run("replace", func(t *testing.T) {
		defaultlog.Replace(t, slog.NewTextHandler(&capture, nil))
		slog.Info("M-INSIDE")
	})

	slog.Info("M-SLOG-AFTER")
	log.Print("M-LOG-AFTER")

	for _, marker := range []string{"M-SLOG-AFTER", "M-LOG-AFTER"} {
		if !strings.Contains(real.String(), marker) {
			t.Errorf("real output lacks %s, logged after the replacement ended: %q", marker, real.String())
		}
		if strings.Contains(capture.String(), marker) {
			t.Errorf("the replaced handler received %s after the replacement ended", marker)
		}
	}
	if !strings.Contains(capture.String(), "M-INSIDE") {
		t.Errorf("the replaced handler lacks M-INSIDE: %q", capture.String())
	}
	if strings.Contains(real.String(), "M-INSIDE") {
		t.Error("real output received M-INSIDE, logged while the handler was replaced")
	}
}

func TestReplace_RestoresExactlyFromTheBuiltinBaseline(t *testing.T) {
	builtinBaseline(t)
	want := current()
	t.Run("replace", func(t *testing.T) {
		defaultlog.Replace(t, slog.NewTextHandler(&bytes.Buffer{}, nil))
		log.SetPrefix("changed: ")
	})
	requireState(t, current(), want)
	if slog.Default() != initialDefault {
		t.Error("slog.Default() is not slog's own default logger after the replacement ended")
	}
}

// TestReplace_RestoresExactlyFromACustomBaseline starts from a custom logger:
// restoring it calls slog.SetDefault with a non-default handler, which resets
// the log writer and flags, so they must be restored after it.
func TestReplace_RestoresExactlyFromACustomBaseline(t *testing.T) {
	want := customBaseline(t)
	t.Run("replace", func(t *testing.T) {
		defaultlog.Replace(t, slog.NewJSONHandler(&bytes.Buffer{}, nil))
		log.SetPrefix("changed: ")
	})
	requireState(t, current(), want)
}

func TestPreserve_RestoresWhatTheCodeUnderTestReplaced(t *testing.T) {
	real := builtinBaseline(t)
	want := current()
	var other bytes.Buffer
	t.Run("command replaces the logger", func(t *testing.T) {
		defaultlog.Preserve(t)
		// What the serve and worker commands do at startup.
		slog.SetDefault(slog.New(slog.NewJSONHandler(&other, nil)))
		log.SetPrefix("cmd: ")
	})
	requireState(t, current(), want)
	slog.Info("M-SLOG-AFTER")
	if !strings.Contains(real.String(), "M-SLOG-AFTER") || strings.Contains(other.String(), "M-SLOG-AFTER") {
		t.Errorf("after Preserve's restore, M-SLOG-AFTER reached real %q and other %q; want real only", real.String(), other.String())
	}
}

func TestReplace_NestedReplacementsUnwindInOrder(t *testing.T) {
	want := customBaseline(t)
	t.Run("A", func(t *testing.T) {
		var bufA bytes.Buffer
		defaultlog.Replace(t, slog.NewTextHandler(&bufA, nil))
		afterA := current()
		t.Run("B", func(t *testing.T) {
			defaultlog.Replace(t, slog.NewTextHandler(&bytes.Buffer{}, nil))
		})
		requireState(t, current(), afterA)
		slog.Info("M-INSIDE")
		if !strings.Contains(bufA.String(), "M-INSIDE") {
			t.Errorf("after B ended, A's handler lacks M-INSIDE: %q", bufA.String())
		}
	})
	requireState(t, current(), want)
}

// expectParallelPanic is deferred directly, so its recover call recovers.
func expectParallelPanic(t *testing.T) {
	t.Helper()
	r := recover()
	if r == nil {
		t.Error("no panic: a default-logger replacement ran in a parallel test")
		return
	}
	if !strings.Contains(fmt.Sprint(r), "t.Parallel") {
		t.Errorf("panic %v, want the testing package's refusal naming t.Parallel", r)
	}
}

// Each refusal case has its own serial parent, which preserves the logger, so
// that even with the guard broken no two cases replace it at once and nothing
// is left behind.

func TestReplace_RefusedInAParallelTest(t *testing.T) {
	defaultlog.Preserve(t)
	t.Run("parallel", func(t *testing.T) {
		t.Parallel()
		defer expectParallelPanic(t)
		defaultlog.Replace(t, slog.NewTextHandler(&bytes.Buffer{}, nil))
	})
}

func TestPreserve_ThenParallelIsRefused(t *testing.T) {
	defaultlog.Preserve(t)
	t.Run("preserve then parallel", func(t *testing.T) {
		defaultlog.Preserve(t)
		defer expectParallelPanic(t)
		t.Parallel()
	})
}

// TestReplace_RefusedUnderAParallelAncestor is the nvd shape: a serial subtest
// whose parent is parallel still runs alongside other parallel tests.
func TestReplace_RefusedUnderAParallelAncestor(t *testing.T) {
	defaultlog.Preserve(t)
	t.Run("parallel parent", func(t *testing.T) {
		t.Parallel()
		t.Run("serial child", func(t *testing.T) {
			defer expectParallelPanic(t)
			defaultlog.Replace(t, slog.NewTextHandler(&bytes.Buffer{}, nil))
		})
	})
}
