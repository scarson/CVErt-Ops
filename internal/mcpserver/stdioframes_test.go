// ABOUTME: Tests of the stdio frame reader: one JSON-RPC object per line, checked whole before any of it is passed on,
// ABOUTME: within 1 MiB of object bytes whatever whitespace surrounds it, and a fixed error for anything else.
package mcpserver

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"
)

// pingFrame is a JSON-RPC request the reader passes on.
const pingFrame = `{"jsonrpc":"2.0","id":1,"method":"ping"}`

// cancelWithIDFrame is a cancellation that carries an ID, which no MCP notification may.
const cancelWithIDFrame = `{"jsonrpc":"2.0","id":5,"method":"notifications/cancelled","params":{"requestId":1}}`

// sizedFrame returns a JSON-RPC notification of exactly n bytes.
func sizedFrame(t *testing.T, n int) string {
	t.Helper()
	const head, tail = `{"jsonrpc":"2.0","method":"notifications/padding","params":{"p":"`, `"}}`
	pad := n - len(head) - len(tail)
	if pad < 0 {
		t.Fatalf("a frame of %d bytes is too small", n)
	}
	return head + strings.Repeat("a", pad) + tail
}

// readFrames reads every frame of in, and returns them and the error that ended the reading.
func readFrames(in io.Reader) ([]string, error) {
	r := newFrameReader(in)
	var frames []string
	for {
		frame, _, err := r.next()
		if err != nil {
			return frames, err
		}
		frames = append(frames, string(frame))
	}
}

// spaces is a reader of n spaces that holds none of them in memory at once.
func spaces(n int) io.Reader { return io.LimitReader(repeatReader(' '), int64(n)) }

type repeatReader byte

func (r repeatReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = byte(r)
	}
	return len(p), nil
}

func TestStdioFrameReader(t *testing.T) {
	t.Parallel()

	t.Run("accepted frames are passed on as the original object bytes", func(t *testing.T) {
		t.Parallel()
		maxFrame := sizedFrame(t, maxFrameBytes)
		for _, tc := range []struct {
			name, in string
			want     []string
		}{
			{"two consecutive maximum-size objects", maxFrame + "\n" + maxFrame + "\n", []string{maxFrame, maxFrame}},
			{"CRLF", pingFrame + "\r\n" + pingFrame + "\r\n", []string{pingFrame, pingFrame}},
			{"surrounding spaces and tabs", " \t" + pingFrame + " \t \n", []string{pingFrame}},
			{"blank lines between frames", "\n\r\n" + pingFrame + "\n\n", []string{pingFrame}},
			{"a final object without a newline", pingFrame + "\n" + pingFrame, []string{pingFrame, pingFrame}},
			{"insignificant whitespace inside the object", `{ "jsonrpc" : "2.0", "id" : 1, "method" : "ping" }` + "\n",
				[]string{`{ "jsonrpc" : "2.0", "id" : 1, "method" : "ping" }`}},
			{"a response", `{"jsonrpc":"2.0","id":7,"result":{}}` + "\n", []string{`{"jsonrpc":"2.0","id":7,"result":{}}`}},
			{"a large number kept as written", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x","arguments":{"n":123456789012345678901234567890}}}` + "\n",
				[]string{`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x","arguments":{"n":123456789012345678901234567890}}}`}},
		} {
			for _, split := range []bool{false, true} {
				var in io.Reader = strings.NewReader(tc.in)
				if split {
					in = iotest.OneByteReader(in)
				}
				frames, err := readFrames(in)
				if !errors.Is(err, io.EOF) || len(frames) != len(tc.want) {
					t.Errorf("%s (split reads %v): %d frames, end %v; want %d frames, then io.EOF", tc.name, split, len(frames), err, len(tc.want))
					continue
				}
				for i := range frames {
					if frames[i] != tc.want[i] {
						t.Errorf("%s (split reads %v): frame %d differs from the object as written", tc.name, split, i)
					}
				}
			}
		}
	})

	t.Run("whitespace around a maximum-size object does not count against its bound", func(t *testing.T) {
		t.Parallel()
		maxFrame := sizedFrame(t, maxFrameBytes)
		in := io.MultiReader(spaces(3*maxFrameBytes), strings.NewReader(maxFrame), spaces(3*maxFrameBytes), strings.NewReader("\n"))
		r := newFrameReader(in)
		frame, _, err := r.next()
		if err != nil || string(frame) != maxFrame {
			t.Fatalf("frame of %d bytes, error %v; want the whole maximum-size object", len(frame), err)
		}
		if held := r.retained(); held > 2*maxFrameBytes {
			t.Errorf("the reader holds %d bytes, more than twice the object bound", held)
		}
	})

	t.Run("malformed and oversized input ends the reading with a fixed error", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct{ name, in string }{
			{"an object one byte over the bound", sizedFrame(t, maxFrameBytes+1) + "\n"},
			{"whitespace padding around an object over the bound", "   " + sizedFrame(t, maxFrameBytes+1) + "   \n"},
			{"a batch", "[" + pingFrame + "]\n"},
			{"a string", `"ping"` + "\n"},
			{"two objects on one line", pingFrame + pingFrame + "\n"},
			{"text after the object", pingFrame + " x\n"},
			{"an object split over two lines", `{"jsonrpc":"2.0",` + "\n" + `"id":1,"method":"ping"}` + "\n"},
			{"an unfinished object at the end of input", `{"jsonrpc":"2.0","id":1`},
			{"invalid JSON", `{"jsonrpc":"2.0","id":1,"method":}` + "\n"},
			{"a duplicate member name", `{"jsonrpc":"2.0","id":1,"id":2,"method":"ping"}` + "\n"},
			{"a duplicate member name in a nested object", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"a","name":"b"}}` + "\n"},
			{"invalid UTF-8", "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\",\"x\":\"\xff\"}\n"},
			{"an unpaired surrogate", `{"jsonrpc":"2.0","id":1,"method":"ping","x":"` + `\` + `ud800"}` + "\n"},
			{"valid JSON that is not a JSON-RPC message", "{}\n"},
			{"a cancellation with an ID", cancelWithIDFrame + "\n"},
			{"a cancellation with an ID and no params", `{"jsonrpc":"2.0","id":"c","method":"notifications/cancelled"}` + "\n"},
		} {
			frames, err := readFrames(strings.NewReader(tc.in))
			if !errors.Is(err, ErrMalformedInput) {
				t.Errorf("%s: %d frames, end %v; want ErrMalformedInput", tc.name, len(frames), err)
			}
			if errors.Is(err, io.EOF) {
				t.Errorf("%s: the error is io.EOF, which the SDK reads as a clean end", tc.name)
			}
			if len(frames) != 0 {
				t.Errorf("%s: %d frames of the malformed input were passed on", tc.name, len(frames))
			}
		}
		// A frame that starts like a valid request and never ends is refused at the bound,
		// without reading the rest.
		endless := io.MultiReader(strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x","arguments":{"q":"`), repeatReader('a'))
		if frames, err := readFrames(endless); !errors.Is(err, ErrMalformedInput) || len(frames) != 0 {
			t.Errorf("an endless frame with a valid-looking prefix: %d frames, end %v; want ErrMalformedInput", len(frames), err)
		}
	})

	t.Run("a read error of the input is a fixed input failure", func(t *testing.T) {
		t.Parallel()
		_, err := readFrames(io.MultiReader(strings.NewReader(pingFrame+"\n"), iotest.ErrReader(errors.New("read failed: "+testKey))))
		if !errors.Is(err, ErrInputFailed) || strings.Contains(err.Error(), testKey) {
			t.Errorf("end %v; want ErrInputFailed, repeating nothing of the cause", err)
		}
	})

	t.Run("the frame is the object's bytes alone", func(t *testing.T) {
		t.Parallel()
		frames, _ := readFrames(strings.NewReader("  " + pingFrame + "  \r\n"))
		if len(frames) != 1 || !bytes.Equal([]byte(frames[0]), []byte(pingFrame)) {
			t.Errorf("frames %q, want exactly the object", frames)
		}
	})
}
