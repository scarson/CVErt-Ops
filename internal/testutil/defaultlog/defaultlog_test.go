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

// isolate restores the four values at the end of t on its own, without
// defaultlog, then calls Preserve. Its cleanup is registered first, so it runs
// last: a broken Preserve under a break test cannot leave state behind for
// later tests in the binary.
func isolate(t *testing.T) {
	t.Helper()
	before := current()
	t.Cleanup(func() {
		slog.SetDefault(before.logger)
		log.SetOutput(before.writer)
		log.SetFlags(before.flags)
		log.SetPrefix(before.prefix)
	})
	defaultlog.Preserve(t)
}

// skipUnlessRan skips the parent when a -run filter left out the subtest its
// assertions depend on, so a filtered run neither fails nor passes vacuously.
func skipUnlessRan(t *testing.T, ran bool) {
	t.Helper()
	if !ran {
		t.Skip("the subtest under test was filtered out")
	}
}

// builtinBaseline isolates the test and sets a known state: slog's own
// default logger, which writes through the log package, and the log package
// writing to real, the stand-in for the test binary's real output.
func builtinBaseline(t *testing.T) (real *bytes.Buffer) {
	t.Helper()
	isolate(t)
	real = &bytes.Buffer{}
	slog.SetDefault(initialDefault) // slog's own handler: the log package is left alone
	log.SetOutput(real)
	log.SetFlags(baseFlags)
	log.SetPrefix(basePrefix)
	return real
}

// customBaseline isolates the test, installs a custom slog logger,
// which redirects the log package, then sets the log package independently.
func customBaseline(t *testing.T) state {
	t.Helper()
	isolate(t)
	slog.SetDefault(slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil)))
	log.SetOutput(&bytes.Buffer{})
	log.SetFlags(baseFlags)
	log.SetPrefix(basePrefix)
	return current()
}

func TestReplace_LaterLinesReachTheRealOutput(t *testing.T) {
	real := builtinBaseline(t)
	var capture bytes.Buffer
	ran := false
	t.Run("replace", func(t *testing.T) {
		ran = true
		defaultlog.Replace(t, slog.NewTextHandler(&capture, nil))
		slog.Info("M-INSIDE")
	})
	skipUnlessRan(t, ran)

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
	ran := false
	t.Run("replace", func(t *testing.T) {
		ran = true
		defaultlog.Replace(t, slog.NewTextHandler(&bytes.Buffer{}, nil))
		log.SetPrefix("changed: ")
	})
	skipUnlessRan(t, ran)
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
	ran := false
	t.Run("replace", func(t *testing.T) {
		ran = true
		defaultlog.Replace(t, slog.NewJSONHandler(&bytes.Buffer{}, nil))
		log.SetPrefix("changed: ")
	})
	skipUnlessRan(t, ran)
	requireState(t, current(), want)
}

func TestPreserve_RestoresWhatTheCodeUnderTestReplaced(t *testing.T) {
	real := builtinBaseline(t)
	want := current()
	var other bytes.Buffer
	ran := false
	t.Run("command replaces the logger", func(t *testing.T) {
		ran = true
		defaultlog.Preserve(t)
		// What the serve and worker commands do at startup.
		slog.SetDefault(slog.New(slog.NewJSONHandler(&other, nil)))
		log.SetPrefix("cmd: ")
	})
	skipUnlessRan(t, ran)
	requireState(t, current(), want)
	slog.Info("M-SLOG-AFTER")
	if !strings.Contains(real.String(), "M-SLOG-AFTER") || strings.Contains(other.String(), "M-SLOG-AFTER") {
		t.Errorf("after Preserve's restore, M-SLOG-AFTER reached real %q and other %q; want real only", real.String(), other.String())
	}
}

func TestReplace_NestedReplacementsUnwindInOrder(t *testing.T) {
	want := customBaseline(t)
	ranA := false
	t.Run("A", func(t *testing.T) {
		ranA = true
		var bufA, bufB bytes.Buffer
		defaultlog.Replace(t, slog.NewTextHandler(&bufA, nil))
		afterA := current()
		ranB := false
		t.Run("B", func(t *testing.T) {
			ranB = true
			defaultlog.Replace(t, slog.NewTextHandler(&bufB, nil))
			slog.Info("M-B")
		})
		skipUnlessRan(t, ranB)
		// B's replacement took effect while it was active, and only for B.
		if !strings.Contains(bufB.String(), "M-B") || strings.Contains(bufA.String(), "M-B") {
			t.Errorf("M-B, logged inside B, reached B %q and A %q; want B only", bufB.String(), bufA.String())
		}
		requireState(t, current(), afterA)
		slog.Info("M-INSIDE")
		if !strings.Contains(bufA.String(), "M-INSIDE") || strings.Contains(bufB.String(), "M-INSIDE") {
			t.Errorf("after B ended, M-INSIDE reached A %q and B %q; want A only", bufA.String(), bufB.String())
		}
	})
	skipUnlessRan(t, ranA)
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
	isolate(t)
	t.Run("parallel", func(t *testing.T) {
		t.Parallel()
		defer expectParallelPanic(t)
		defaultlog.Replace(t, slog.NewTextHandler(&bytes.Buffer{}, nil))
	})
}

func TestPreserve_ThenParallelIsRefused(t *testing.T) {
	isolate(t)
	t.Run("preserve then parallel", func(t *testing.T) {
		defaultlog.Preserve(t)
		defer expectParallelPanic(t)
		t.Parallel()
	})
}

// TestReplace_RefusedUnderAParallelAncestor is the nvd shape: a serial subtest
// whose parent is parallel still runs alongside other parallel tests.
func TestReplace_RefusedUnderAParallelAncestor(t *testing.T) {
	isolate(t)
	t.Run("parallel parent", func(t *testing.T) {
		t.Parallel()
		t.Run("serial child", func(t *testing.T) {
			defer expectParallelPanic(t)
			defaultlog.Replace(t, slog.NewTextHandler(&bytes.Buffer{}, nil))
		})
	})
}
