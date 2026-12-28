// ABOUTME: Tests of the stdio output owner: one goroutine writes stdout, a frame holding the key is never forwarded,
// ABOUTME: every failed write is a fixed fatal error, shutdown abandons a blocked write, and an acknowledged frame stays delivered.
package mcpserver

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"
)

// recordingWriter keeps what it is asked to write; gate, when set, holds each write until it
// is closed, after closing entered.
type recordingWriter struct {
	gate    chan struct{}
	entered chan struct{}
	err     error
	short   bool

	mu      sync.Mutex
	written bytes.Buffer
	calls   int
}

func (w *recordingWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	w.calls++
	w.mu.Unlock()
	if w.gate != nil {
		close(w.entered)
		<-w.gate
	}
	if w.err != nil {
		return 0, w.err
	}
	n := len(p)
	if w.short {
		n--
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.written.Write(p[:n])
	return n, nil
}

func (w *recordingWriter) state() (string, int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.written.String(), w.calls
}

// failureBound bounds a test's wait for something that should happen at once: it only turns a
// hang into a failure, and is never a timing assumption.
const failureBound = 10 * time.Second

// within receives from ch, failing the test after failureBound.
func within[T any](t *testing.T, ch <-chan T, what string) T {
	t.Helper()
	timer := time.NewTimer(failureBound)
	defer timer.Stop()
	select {
	case v := <-ch:
		return v
	case <-timer.C:
		t.Fatalf("timed out waiting for %s", what)
		var zero T
		return zero
	}
}

// newTestOutput starts an output owner on w, and returns it and a channel that receives each
// fatal signal. The signal can come after the failed Write has returned.
func newTestOutput(t *testing.T, w io.Writer) (*outputOwner, <-chan struct{}) {
	t.Helper()
	fatal := make(chan struct{}, 4)
	o := newOutputOwner(w, newTestClient(t, never(t)), func() { fatal <- struct{}{} })
	t.Cleanup(func() {
		o.shutdown()
		within(t, o.done(), "the output goroutine to end")
	})
	return o, fatal
}

func TestStdioOutputOwner(t *testing.T) {
	t.Parallel()
	frame := []byte(pingFrame + "\n")

	t.Run("a frame is written whole and acknowledged", func(t *testing.T) {
		t.Parallel()
		w := &recordingWriter{}
		o, _ := newTestOutput(t, w)
		if n, err := o.Write(frame); err != nil || n != len(frame) {
			t.Fatalf("Write = %d, %v; want %d, nil", n, err, len(frame))
		}
		if got, _ := w.state(); got != string(frame) {
			t.Errorf("written %q, want the frame", got)
		}
		if fatal, undelivered := o.failure(); fatal != nil || undelivered {
			t.Errorf("failure %v, undelivered %v after a good write", fatal, undelivered)
		}
	})

	t.Run("a frame holding the key is never forwarded and stops the output", func(t *testing.T) {
		t.Parallel()
		escaped := `\` + "u0063" + strings.TrimPrefix(testKey, "c")
		for name, f := range map[string]string{
			"as written":     `{"jsonrpc":"2.0","id":1,"result":{"x":"` + testKey + `"}}` + "\n",
			"in JSON escape": `{"jsonrpc":"2.0","id":1,"result":{"x":"` + escaped + `"}}` + "\n",
			"as a name":      `{"jsonrpc":"2.0","id":1,"result":{"` + escaped + `":1}}` + "\n",
		} {
			w := &recordingWriter{}
			o, onFatal := newTestOutput(t, w)
			n, err := o.Write([]byte(f))
			if err == nil || n != 0 || errors.Is(err, io.EOF) || strings.Contains(err.Error(), testKey) {
				t.Errorf("%s: Write = %d, %v; want 0 and a fixed error that is not io.EOF", name, n, err)
			}
			if got, calls := w.state(); got != "" || calls != 0 {
				t.Errorf("%s: %d writes, %q forwarded", name, calls, got)
			}
			within(t, onFatal, name+": the fatal signal")
			if fatal, _ := o.failure(); !errors.Is(fatal, ErrOutputHeldKey) {
				t.Errorf("%s: failure %v, want ErrOutputHeldKey", name, fatal)
			}
			if _, err := o.Write(frame); err == nil {
				t.Errorf("%s: a frame was accepted after the failure", name)
			}
			if _, calls := w.state(); calls != 0 {
				t.Errorf("%s: the writer was called after the failure", name)
			}
		}
	})

	t.Run("every failed write is a fixed fatal error", func(t *testing.T) {
		t.Parallel()
		for name, w := range map[string]*recordingWriter{
			"io.EOF":           {err: io.EOF},
			"a write error":    {err: errors.New("broken pipe: " + testKey)},
			"a short write":    {short: true},
			"io.ErrShortWrite": {err: io.ErrShortWrite},
		} {
			o, onFatal := newTestOutput(t, w)
			_, err := o.Write(frame)
			if err == nil || errors.Is(err, io.EOF) || strings.Contains(err.Error(), testKey) {
				t.Errorf("%s: Write error %v; want a fixed error that is not io.EOF", name, err)
			}
			within(t, onFatal, name+": the fatal signal")
			if fatal, _ := o.failure(); !errors.Is(fatal, ErrOutputFailed) {
				t.Errorf("%s: failure %v, want ErrOutputFailed", name, fatal)
			}
			if _, err := o.Write(frame); err == nil {
				t.Errorf("%s: a frame was accepted after the failure", name)
			}
			if _, calls := w.state(); calls != 1 {
				t.Errorf("%s: the writer was called %d times, want once", name, calls)
			}
		}
	})

	t.Run("shutdown abandons a blocked write, which keeps the bytes it was given", func(t *testing.T) {
		t.Parallel()
		w := &recordingWriter{gate: make(chan struct{}), entered: make(chan struct{})}
		o, _ := newTestOutput(t, w)
		buf := []byte(pingFrame + "\n")
		result := make(chan error, 1)
		go func() {
			_, err := o.Write(buf)
			result <- err
		}()
		within(t, w.entered, "the blocked write to start")
		o.shutdown()
		if err := within(t, result, "the abandoned Write to return"); err == nil || errors.Is(err, io.EOF) {
			t.Errorf("abandoned Write returned %v, want a fixed error that is not io.EOF", err)
		}
		if fatal, undelivered := o.failure(); fatal != nil || !undelivered {
			t.Errorf("failure %v, undelivered %v; want no failure and an undelivered frame", fatal, undelivered)
		}
		// The caller may reuse its slice once Write has returned.
		copy(buf, bytes.Repeat([]byte("x"), len(buf)))
		close(w.gate)
		within(t, o.done(), "the output goroutine to end")
		if got, _ := w.state(); got != pingFrame+"\n" {
			t.Errorf("written %q, want the bytes as Write was given them", got)
		}
		if _, err := o.Write(frame); err == nil {
			t.Error("a frame was accepted after shutdown")
		}
		// Cleanup is idempotent.
		o.shutdown()
		_ = o.Close()
		_ = o.Close()
	})

	t.Run("an acknowledged frame stays delivered when shutdown comes before the caller reads the acknowledgement", func(t *testing.T) {
		t.Parallel()
		for range 50 {
			w := &recordingWriter{}
			o, _ := newTestOutput(t, w)
			o.afterAck = o.shutdown
			if _, err := o.Write(frame); err != nil {
				t.Fatalf("Write = %v, want success for a frame that was written", err)
			}
			if fatal, undelivered := o.failure(); fatal != nil || undelivered {
				t.Fatalf("failure %v, undelivered %v; want neither", fatal, undelivered)
			}
		}
	})
}
