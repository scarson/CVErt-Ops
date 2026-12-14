// ABOUTME: Tests for context-carried log attributes and the handler that writes them.
// ABOUTME: Verifies attributes reach records, a record's own keys win, and contexts stay independent.
package log_test

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	logpkg "github.com/scarson/cvert-ops/internal/log"
)

// newCapture returns a logger whose JSON output goes to the returned buffer, through
// the context handler.
func newCapture() (*slog.Logger, *bytes.Buffer) {
	var buf bytes.Buffer
	return slog.New(logpkg.NewHandler(slog.NewJSONHandler(&buf, nil))), &buf
}

// decodeOne parses the single JSON record in buf.
func decodeOne(t *testing.T, buf *bytes.Buffer) map[string]any {
	t.Helper()
	var record map[string]any
	require.NoError(t, json.Unmarshal(buf.Bytes(), &record), "record %q", buf.String())
	return record
}

func TestHandler_AddsContextAttributes(t *testing.T) {
	t.Parallel()
	logger, buf := newCapture()
	ctx := logpkg.Enrich(context.Background(), "request_id", "req-1")
	ctx = logpkg.Enrich(ctx, "user_id", "user-1")

	logger.InfoContext(ctx, "message", "status", 200)

	record := decodeOne(t, buf)
	assert.Equal(t, "req-1", record["request_id"])
	assert.Equal(t, "user-1", record["user_id"])
	assert.EqualValues(t, 200, record["status"])
}

func TestHandler_RecordKeyWinsOverContext(t *testing.T) {
	t.Parallel()
	logger, buf := newCapture()
	ctx := logpkg.Enrich(context.Background(), "user_id", "caller")

	logger.InfoContext(ctx, "message", "user_id", "target")

	assert.Equal(t, 1, strings.Count(buf.String(), `"user_id"`), "record %s", buf.String())
	assert.Equal(t, "target", decodeOne(t, buf)["user_id"])
}

func TestHandler_LoggerAttributeWinsOverContext(t *testing.T) {
	t.Parallel()
	logger, buf := newCapture()
	ctx := logpkg.Enrich(context.Background(), "org_id", "from-context")

	logger.With("org_id", "from-logger").InfoContext(ctx, "message")

	assert.Equal(t, 1, strings.Count(buf.String(), `"org_id"`), "record %s", buf.String())
	assert.Equal(t, "from-logger", decodeOne(t, buf)["org_id"])
}

func TestHandler_NoContextAttributes(t *testing.T) {
	t.Parallel()
	logger, buf := newCapture()

	logger.InfoContext(context.Background(), "message", "status", 200)

	record := decodeOne(t, buf)
	assert.Len(t, record, 4, "time, level, msg and status only: %v", record)
}

func TestHandler_RespectsWrappedLevel(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	logger := slog.New(logpkg.NewHandler(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelWarn})))

	logger.InfoContext(logpkg.Enrich(context.Background(), "request_id", "req-1"), "below the level")

	assert.Empty(t, buf.String())
}

func TestEnrich_SameKeyReplacesValue(t *testing.T) {
	t.Parallel()
	logger, buf := newCapture()
	ctx := logpkg.Enrich(context.Background(), "org_id", "first")
	ctx = logpkg.Enrich(ctx, "org_id", "second")

	logger.InfoContext(ctx, "message")

	assert.Equal(t, 1, strings.Count(buf.String(), `"org_id"`), "record %s", buf.String())
	assert.Equal(t, "second", decodeOne(t, buf)["org_id"])
}

// Contexts derived from one parent must not see each other's attributes, even when
// the parent's attribute list has spare capacity.
func TestEnrich_DerivedContextsAreIndependent(t *testing.T) {
	t.Parallel()
	parent := logpkg.Enrich(context.Background(), "request_id", "req-1")
	parent = logpkg.Enrich(parent, "org_id", "org-1")
	parent = logpkg.Enrich(parent, "user_id", "user-1")
	childA := logpkg.Enrich(parent, "a", "only-a")
	childB := logpkg.Enrich(parent, "b", "only-b")

	loggerA, bufA := newCapture()
	loggerA.InfoContext(childA, "message")
	loggerB, bufB := newCapture()
	loggerB.InfoContext(childB, "message")
	loggerP, bufP := newCapture()
	loggerP.InfoContext(parent, "message")

	recordA, recordB, recordP := decodeOne(t, bufA), decodeOne(t, bufB), decodeOne(t, bufP)
	assert.Equal(t, "only-a", recordA["a"])
	assert.NotContains(t, recordA, "b")
	assert.Equal(t, "only-b", recordB["b"])
	assert.NotContains(t, recordB, "a")
	assert.NotContains(t, recordP, "a")
	assert.NotContains(t, recordP, "b")
	assert.Equal(t, "req-1", recordP["request_id"])
}
