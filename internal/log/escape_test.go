// ABOUTME: Tests for the writer that escapes control and formatting characters in JSON log lines.
// ABOUTME: Every value must decode to what was logged, and no such character may be in the output as it is.
package log_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"unicode"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	logpkg "github.com/scarson/cvert-ops/internal/log"
)

func TestEscapeJSON_EveryFormattingCharacter(t *testing.T) {
	t.Parallel()
	var hidden strings.Builder
	for r := rune(0); r <= unicode.MaxRune; r++ {
		if unicode.In(r, unicode.Cc, unicode.Cf) {
			hidden.WriteRune(r)
		}
	}
	value := "käse 漏洞 🐛 \"quoted\" \\" + hidden.String() + "end"

	var out bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(logpkg.EscapeJSON(&out), nil))
	logger.Info(value, value, value, slog.Group("g", "inner", value))

	line, ended := strings.CutSuffix(out.String(), "\n")
	require.True(t, ended, "the record ends its line")
	for _, r := range line {
		if unicode.In(r, unicode.Cc, unicode.Cf) {
			t.Errorf("the line holds %U as it is", r)
		}
	}
	assert.Contains(t, line, "käse 漏洞 🐛", "printable text is kept as it is")

	var record map[string]any
	require.NoError(t, json.Unmarshal([]byte(line), &record))
	assert.Equal(t, value, record["msg"])
	assert.Equal(t, value, record[value])
	assert.Equal(t, map[string]any{"inner": value}, record["g"])
}

// failingWriter takes the first n bytes of a write and then fails.
type failingWriter struct{ n int }

var errDiskFull = errors.New("disk full")

func (w failingWriter) Write(p []byte) (int, error) { return min(w.n, len(p)), errDiskFull }

func TestEscapeJSON_ReportsTheWriteError(t *testing.T) {
	t.Parallel()
	for _, line := range []string{"{\"a\":\"plain\"}\n", "{\"a\":\"\u009b\"}\n"} {
		n, err := logpkg.EscapeJSON(failingWriter{n: 3}).Write([]byte(line))
		require.ErrorIs(t, err, errDiskFull)
		assert.Less(t, n, len(line))
	}
}
