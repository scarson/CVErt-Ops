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

	assert.Less(t, strings.Index(buf.String(), `"request_id"`), strings.Index(buf.String(), `"user_id"`),
		"context attributes keep the order Enrich added them: %s", buf.String())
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

// An attribute group with an empty key is written inline by slog's handlers, so
// the keys inside it count as the record's own.
func TestHandler_InlineGroupKeyWinsOverContext(t *testing.T) {
	t.Parallel()
	logger, buf := newCapture()
	ctx := logpkg.Enrich(context.Background(), "user_id", "caller")

	logger.InfoContext(ctx, "message", slog.Group("", slog.String("user_id", "target")))
	logger.With(slog.Group("", slog.String("org_id", "from-logger"))).
		InfoContext(logpkg.Enrich(context.Background(), "org_id", "from-context"), "message")

	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	require.Len(t, lines, 2)
	assert.Equal(t, 1, strings.Count(lines[0], `"user_id"`), "record %s", lines[0])
	assert.Contains(t, lines[0], `"user_id":"target"`)
	assert.Equal(t, 1, strings.Count(lines[1], `"org_id"`), "record %s", lines[1])
	assert.Contains(t, lines[1], `"org_id":"from-logger"`)
}

// slog's handlers drop an empty group, so its key does not displace the context's
// attribute of the same name.
func TestHandler_EmptyGroupDoesNotHideContextAttribute(t *testing.T) {
	t.Parallel()
	logger, buf := newCapture()
	ctx := logpkg.Enrich(context.Background(), "user_id", "caller")

	logger.With(slog.Group("user_id")).InfoContext(ctx, "message", slog.Group("org_id"))

	assert.Equal(t, "caller", decodeOne(t, buf)["user_id"])
}

// A group whose members slog's handlers all drop is itself dropped, so its key
// does not displace the context's attribute.
func TestHandler_GroupOfDroppedMembersDoesNotHideContextAttribute(t *testing.T) {
	t.Parallel()
	logger, buf := newCapture()
	ctx := logpkg.Enrich(context.Background(), "user_id", "caller")

	logger.InfoContext(ctx, "message", slog.Group("user_id", slog.Attr{}))

	assert.Equal(t, "caller", decodeOne(t, buf)["user_id"])
}

// slog's handlers drop a nil or zero *slog.Source, so its key does not displace the
// context's attribute, and a group holding only such a source is dropped too.
func TestHandler_EmptySourceDoesNotHideContextAttribute(t *testing.T) {
	t.Parallel()
	ctx := logpkg.Enrich(context.Background(), "user_id", "caller")
	ctx = logpkg.Enrich(ctx, "org_id", "org-1")

	sourceLogger, sourceBuf := newCapture()
	sourceLogger.InfoContext(ctx, "message",
		slog.Any("user_id", &slog.Source{}), slog.Any("org_id", (*slog.Source)(nil)))
	sourceRecord := decodeOne(t, sourceBuf)
	assert.Equal(t, "caller", sourceRecord["user_id"])
	assert.Equal(t, "org-1", sourceRecord["org_id"])

	groupLogger, groupBuf := newCapture()
	groupLogger.InfoContext(ctx, "message",
		slog.Group("user_id", slog.Any("source", &slog.Source{})), "status", 200)
	groupRecord := decodeOne(t, groupBuf)
	assert.Equal(t, "caller", groupRecord["user_id"])
	assert.EqualValues(t, 200, groupRecord["status"])
}

// A context attribute that is an inline group (empty key) has its members written as
// top-level keys, so a member whose key the record or logger already sets is left
// out and the other members are kept.
func TestHandler_InlineContextGroupSkipsTakenKeys(t *testing.T) {
	t.Parallel()
	ctx := logpkg.Enrich(context.Background(), "",
		slog.GroupValue(slog.String("user_id", "caller"), slog.String("org_id", "org-1")))

	recordLogger, recordBuf := newCapture()
	recordLogger.InfoContext(ctx, "message", "user_id", "target")
	assert.Equal(t, 1, strings.Count(recordBuf.String(), `"user_id"`), "record %s", recordBuf.String())
	recordRecord := decodeOne(t, recordBuf)
	assert.Equal(t, "target", recordRecord["user_id"])
	assert.Equal(t, "org-1", recordRecord["org_id"])

	withLogger, withBuf := newCapture()
	withLogger.With("user_id", "from-logger").InfoContext(ctx, "message", "org_id", "from-record")
	assert.Equal(t, 1, strings.Count(withBuf.String(), `"user_id"`), "record %s", withBuf.String())
	assert.Equal(t, 1, strings.Count(withBuf.String(), `"org_id"`), "record %s", withBuf.String())
	withRecord := decodeOne(t, withBuf)
	assert.Equal(t, "from-logger", withRecord["user_id"])
	assert.Equal(t, "from-record", withRecord["org_id"])
}

// Two context attributes that write the same top-level key, one inside an inline
// group, produce that key once, with the value Enrich added last.
func TestHandler_ContextKeyWrittenOnce(t *testing.T) {
	t.Parallel()
	inline := slog.GroupValue(slog.String("user_id", "inline"))

	groupLastLogger, groupLastBuf := newCapture()
	groupLast := logpkg.Enrich(logpkg.Enrich(context.Background(), "user_id", "plain"), "", inline)
	groupLastLogger.InfoContext(groupLast, "message")
	assert.Equal(t, 1, strings.Count(groupLastBuf.String(), `"user_id"`), "record %s", groupLastBuf.String())
	assert.Equal(t, "inline", decodeOne(t, groupLastBuf)["user_id"])

	plainLastLogger, plainLastBuf := newCapture()
	plainLast := logpkg.Enrich(logpkg.Enrich(context.Background(), "", inline), "user_id", "plain")
	plainLastLogger.InfoContext(plainLast, "message")
	assert.Equal(t, 1, strings.Count(plainLastBuf.String(), `"user_id"`), "record %s", plainLastBuf.String())
	assert.Equal(t, "plain", decodeOne(t, plainLastBuf)["user_id"])
}

// Two members of one inline context group that write the same top-level key, at any
// depth of nesting, produce that key once, with the later member's value.
func TestHandler_InlineContextGroupRepeatedKeyWrittenOnce(t *testing.T) {
	t.Parallel()
	logger, buf := newCapture()
	ctx := logpkg.Enrich(context.Background(), "", slog.GroupValue(
		slog.String("user_id", "first"),
		slog.Group("", slog.String("user_id", "second")),
		slog.String("org_id", "org-1"),
	))

	logger.InfoContext(ctx, "message")

	assert.Equal(t, 1, strings.Count(buf.String(), `"user_id"`), "record %s", buf.String())
	assert.Less(t, strings.Index(buf.String(), `"user_id"`), strings.Index(buf.String(), `"org_id"`),
		"kept members stay in their order: %s", buf.String())
	record := decodeOne(t, buf)
	assert.Equal(t, "second", record["user_id"])
	assert.Equal(t, "org-1", record["org_id"])
}

// slog's handlers write a non-empty attribute with an empty key, so that key counts
// as the record's own.
func TestHandler_EmptyKeyAttributeWinsOverContext(t *testing.T) {
	t.Parallel()
	logger, buf := newCapture()
	ctx := logpkg.Enrich(context.Background(), "", "from-context")

	logger.InfoContext(ctx, "message", slog.String("", "from-record"))

	assert.Equal(t, 1, strings.Count(buf.String(), `"":`), "record %s", buf.String())
	assert.Equal(t, "from-record", decodeOne(t, buf)[""])
}

// flipValuer returns an inline group holding user_id on its first evaluation and
// an empty group afterwards.
type flipValuer struct{ calls *int }

func (v flipValuer) LogValue() slog.Value {
	*v.calls++
	if *v.calls == 1 {
		return slog.GroupValue(slog.String("user_id", "target"))
	}
	return slog.GroupValue()
}

// A LogValuer is evaluated once, so the keys checked for clashes are the keys
// written: the record's user_id is neither lost nor written twice.
func TestHandler_LogValuerEvaluatedOnce(t *testing.T) {
	t.Parallel()
	ctx := logpkg.Enrich(context.Background(), "user_id", "caller")

	recordLogger, recordBuf := newCapture()
	var recordCalls int
	recordLogger.InfoContext(ctx, "message", slog.Any("", flipValuer{&recordCalls}))
	assert.Equal(t, 1, recordCalls)
	assert.Equal(t, 1, strings.Count(recordBuf.String(), `"user_id"`), "record %s", recordBuf.String())
	assert.Equal(t, "target", decodeOne(t, recordBuf)["user_id"])

	withLogger, withBuf := newCapture()
	var withCalls int
	withLogger.With(slog.Any("", flipValuer{&withCalls})).InfoContext(ctx, "message")
	assert.Equal(t, 1, withCalls)
	assert.Equal(t, 1, strings.Count(withBuf.String(), `"user_id"`), "record %s", withBuf.String())
	assert.Equal(t, "target", decodeOne(t, withBuf)["user_id"])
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
