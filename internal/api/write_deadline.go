// ABOUTME: Bounds how long a client may take to read a response, so that one that reads slowly or not at
// ABOUTME: all cannot hold a handler and its connection. A handler may set a deadline of its own instead.
package api

import (
	"errors"
	"log/slog"
	"net/http"
	"time"
)

// responseWriteTimeout is how long a client may take to read a whole response, from its first
// byte. The time the handler takes before that does not count.
const responseWriteTimeout = 60 * time.Second

// writeDeadline returns middleware that gives each response a write deadline of timeout after
// its first byte. When it passes, the handler's write fails and the connection is closed. The
// deadline covers the whole response and does not move as the client reads, so a response that
// streams for longer must set a deadline of its own through http.ResponseController; the
// middleware then leaves it alone.
//
// It must run inside middleware.RequestSize: http.MaxBytesReader closes the connection of an
// oversized request only when it holds the server's own ResponseWriter.
func writeDeadline(timeout time.Duration) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			dw := &deadlineResponseWriter{ResponseWriter: w, request: r, timeout: timeout}
			// Until the response starts, the server may write a 100 Continue as the handler reads
			// the body, and a client that reads nothing could hold that write too.
			dw.setDeadline()
			next.ServeHTTP(dw, r)
			// The server sends the headers of a response the handler never wrote.
			dw.start()
		})
	}
}

// deadlineResponseWriter sets the write deadline when the response starts.
type deadlineResponseWriter struct {
	http.ResponseWriter
	request *http.Request
	timeout time.Duration
	started bool // the response started, or the handler set a deadline of its own
}

func (w *deadlineResponseWriter) WriteHeader(code int) {
	w.start()
	w.ResponseWriter.WriteHeader(code)
}

func (w *deadlineResponseWriter) Write(b []byte) (int, error) {
	w.start()
	return w.ResponseWriter.Write(b)
}

// FlushError sends what the handler wrote so far, or only the headers, called through
// http.ResponseController.
func (w *deadlineResponseWriter) FlushError() error {
	w.start()
	return http.NewResponseController(w.ResponseWriter).Flush()
}

// SetWriteDeadline sets a handler's own deadline, called through http.ResponseController.
func (w *deadlineResponseWriter) SetWriteDeadline(deadline time.Time) error {
	w.started = true
	return http.NewResponseController(w.ResponseWriter).SetWriteDeadline(deadline)
}

// Unwrap returns the underlying ResponseWriter for http.ResponseController.
func (w *deadlineResponseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

// start sets the deadline of a response that is about to send its first byte.
func (w *deadlineResponseWriter) start() {
	if !w.started {
		w.started = true
		w.setDeadline()
	}
}

func (w *deadlineResponseWriter) setDeadline() {
	// A writer with no connection, such as the MCP endpoint's in-process one, supports none.
	err := http.NewResponseController(w.ResponseWriter).SetWriteDeadline(time.Now().Add(w.timeout))
	if err != nil && !errors.Is(err, http.ErrNotSupported) {
		slog.WarnContext(w.request.Context(), "set response write deadline", "error", err)
	}
}
