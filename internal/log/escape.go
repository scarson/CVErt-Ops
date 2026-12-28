// ABOUTME: Writer that escapes control and formatting characters in JSON log lines.
// ABOUTME: slog's JSON handler leaves DEL, C1 controls and bidirectional controls as they are.
package log

import (
	"fmt"
	"io"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

// EscapeJSON returns a writer that passes JSON lines on to out with every control (Cc) and
// formatting (Cf) character from U+007F on replaced by its JSON escape. A terminal can act on
// such a character, and a value can hold one that came from a request or a feed. In JSON they
// can stand only inside strings, where the escape decodes to the same character.
//
// Each Write must hold whole characters, as those of slog.JSONHandler do: one line each.
func EscapeJSON(out io.Writer) io.Writer {
	return jsonEscaper{out}
}

type jsonEscaper struct{ out io.Writer }

func (e jsonEscaper) Write(line []byte) (int, error) {
	var escaped []byte // nil until a character is escaped
	done := 0          // bytes of line that escaped holds
	for i := 0; i < len(line); {
		if line[i] < 0x7f {
			i++
			continue
		}
		r, size := utf8.DecodeRune(line[i:])
		if unicode.In(r, unicode.Cc, unicode.Cf) {
			escaped = append(escaped, line[done:i]...)
			if r > 0xffff {
				high, low := utf16.EncodeRune(r)
				escaped = fmt.Appendf(escaped, `\u%04x\u%04x`, high, low)
			} else {
				escaped = fmt.Appendf(escaped, `\u%04x`, r)
			}
			done = i + size
		}
		i += size
	}
	if escaped == nil {
		return e.out.Write(line)
	}
	if n, err := e.out.Write(append(escaped, line[done:]...)); err != nil {
		return min(n, len(line)-1), err
	}
	return len(line), nil
}
