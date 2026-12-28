// ABOUTME: Replaces the process-wide default slog logger for one test and restores it, together
// ABOUTME: with the standard log package's writer, flags and prefix. Standard library only.

// Package defaultlog replaces the process-wide default slog logger for one
// test and restores it, together with the standard log package.
//
// slog.SetDefault with a handler other than slog's own points the standard
// log package at that handler and clears its flags (Go 1.27.5
// log/slog/logger.go:62-75, handlerWriter at :85). slog's own default handler
// writes through the log package's current output (log/slog/handler.go:114).
// So a test that installs its own handler and then restores only
// slog.Default leaves the log package, and every later line from slog's
// default handler, going to that handler. Preserve snapshots and restores the
// slog default together with the log package's writer, flags and prefix
// (log/log.go:364-393).
//
// It imports only the standard library, so the in-package tests of packages
// that internal/testutil imports can use it.
package defaultlog

import (
	"log"
	"log/slog"
	"testing"
)

// guardEnv is set through t.Setenv only for its parallel check; nothing reads it.
const guardEnv = "CVERT_OPS_TEST_REPLACES_DEFAULT_LOGGER"

// Preserve snapshots, now, slog.Default(), log.Writer(), log.Flags() and
// log.Prefix(), and restores all four when t ends: slog.SetDefault first,
// because with a non-default handler it resets the log writer and flags, then
// log.SetOutput, log.SetFlags and log.SetPrefix. Use it when the code under
// test replaces the default logger itself.
//
// The default logger is shared by every test in the binary, so Preserve
// refuses a parallel test: it calls t.Setenv, which panics in a test that
// called t.Parallel, or whose ancestor did, and makes a later t.Parallel
// panic. Each call makes its own check and registers its own cleanup; the
// variable is read by nothing.
func Preserve(t testing.TB) {
	t.Helper()
	t.Setenv(guardEnv, "1")
	logger, writer, flags, prefix := slog.Default(), log.Writer(), log.Flags(), log.Prefix()
	t.Cleanup(func() {
		slog.SetDefault(logger)
		log.SetOutput(writer)
		log.SetFlags(flags)
		log.SetPrefix(prefix)
	})
}

// Replace calls Preserve, then makes handler the default slog logger's
// handler until t ends. Unless handler is slog's own default handler, that
// also points the log package at handler, which the restore undoes.
func Replace(t testing.TB, handler slog.Handler) {
	t.Helper()
	Preserve(t)
	slog.SetDefault(slog.New(handler))
}
