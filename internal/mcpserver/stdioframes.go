// ABOUTME: The stdio frame reader: one JSON-RPC object per line, read with bounded memory and checked whole (strict JSON,
// ABOUTME: one object of at most 1 MiB, a valid message) before any of it reaches the SDK, which gets the original bytes.
package mcpserver

import (
	"bufio"
	"encoding/json/jsontext"
	"errors"
	"io"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
)

// maxFrameBytes bounds one frame's object, its surrounding whitespace not counted.
const maxFrameBytes = 1 << 20

// ErrMalformedInput ends a stdio session whose input held a line that is not one JSON-RPC
// message of at most 1 MiB, or that is a cancellation with an ID. Its text is fixed and repeats
// nothing of the input.
var ErrMalformedInput = errors.New("the input held a line that is not one valid MCP message of at most 1 MiB in strict JSON")

// ErrInputFailed ends a stdio session whose input could not be read. Its text is fixed.
var ErrInputFailed = errors.New("reading the input failed")

// frameReader reads the frames of a stdio session: each line holds one JSON object, which may
// have JSON whitespace (space, tab, CR) around it and ends with LF or, for the last one, the
// end of input. Lines that are empty or hold only whitespace are skipped. It reads one byte at
// a time from a buffered reader, keeps at most maxFrameBytes of the object and none of the
// whitespace around it, and checks the whole object before returning any of it.
type frameReader struct {
	in  *bufio.Reader
	buf []byte
}

func newFrameReader(in io.Reader) *frameReader {
	return &frameReader{in: bufio.NewReaderSize(in, 64<<10)}
}

// next returns the next frame's object, exactly as written, in a buffer that the next call
// reuses, and the message it decodes to. It returns io.EOF at the end of input between frames, ErrMalformedInput for a line
// that is not one valid frame (a frame unfinished at the end of input included), and
// ErrInputFailed when the input cannot be read.
//
// A frame is valid when its object is at most maxFrameBytes long, is strict JSON (valid
// UTF-8 and escapes, no unpaired surrogate, no repeated member name at any depth, as
// jsontext.Value.IsValid checks), and decodes as a JSON-RPC message with the SDK's own decoder
// that is not a notifications/cancelled with an ID. MCP allows a notification no ID, and the SDK
// answers that one from its read loop, which a blocked output would then keep from the end of
// input.
func (r *frameReader) next() ([]byte, jsonrpc.Message, error) {
	// Leading whitespace, blank lines included; the end of input here is the clean end.
	var b byte
	for {
		var err error
		b, err = r.in.ReadByte()
		if errors.Is(err, io.EOF) {
			return nil, nil, io.EOF
		}
		if err != nil {
			return nil, nil, ErrInputFailed
		}
		if b == ' ' || b == '\t' || b == '\r' || b == '\n' {
			continue
		}
		break
	}
	if b != '{' {
		return nil, nil, ErrMalformedInput
	}
	// The object, up to the brace that closes it: a count of open objects and arrays outside
	// strings finds it; IsValid below checks everything else.
	r.buf = append(r.buf[:0], b)
	depth, inString, escaped := 1, false, false
	for depth > 0 {
		c, err := r.in.ReadByte()
		if errors.Is(err, io.EOF) {
			return nil, nil, ErrMalformedInput
		}
		if err != nil {
			return nil, nil, ErrInputFailed
		}
		if c == '\n' || len(r.buf) == maxFrameBytes {
			return nil, nil, ErrMalformedInput
		}
		r.buf = append(r.buf, c)
		switch {
		case inString && escaped:
			escaped = false
		case inString && c == '\\':
			escaped = true
		case inString && c == '"':
			inString = false
		case inString:
		case c == '"':
			inString = true
		case c == '{' || c == '[':
			depth++
		case c == '}' || c == ']':
			depth--
		}
	}
	// Trailing whitespace up to the line's end, or the end of input, none of it kept.
	for {
		c, err := r.in.ReadByte()
		if errors.Is(err, io.EOF) || err == nil && c == '\n' {
			break
		}
		if err != nil {
			return nil, nil, ErrInputFailed
		}
		if c != ' ' && c != '\t' && c != '\r' {
			return nil, nil, ErrMalformedInput
		}
	}
	if !jsontext.Value(r.buf).IsValid() {
		return nil, nil, ErrMalformedInput
	}
	msg, err := jsonrpc.DecodeMessage(r.buf)
	if err != nil {
		return nil, nil, ErrMalformedInput
	}
	if req, ok := msg.(*jsonrpc.Request); ok && req.IsCall() && req.Method == "notifications/cancelled" {
		return nil, nil, ErrMalformedInput
	}
	return r.buf, msg, nil
}

// retained is the number of bytes the reader holds: its object buffer's capacity and its read
// buffer.
func (r *frameReader) retained() int {
	return cap(r.buf) + r.in.Size()
}
