// ABOUTME: Tests of the response write deadline, over real TCP connections with a short deadline.
// ABOUTME: A client that reads slowly or not at all is cut off, and a slow handler's answer is not.
package api

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/scarson/cvert-ops/internal/config"
)

// writeDeadlineWait bounds each wait for something the deadline must cause. It is far above
// the deadlines the tests set, so only a missing deadline reaches it.
const writeDeadlineWait = 30 * time.Second

// dialRaw opens a TCP connection to ts and sends request on it.
func dialRaw(t *testing.T, ts *httptest.Server, request string) net.Conn {
	t.Helper()
	conn, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", ts.Listener.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { conn.Close() }) //nolint:errcheck,gosec // test
	if _, err := io.WriteString(conn, request); err != nil {
		t.Fatalf("send request: %v", err)
	}
	return conn
}

// TestWriteDeadline_SlowReaders checks that a handler is released, and the connection closed,
// when the client reads nothing, and also when it keeps reading a response that does not end:
// the deadline does not move as the client reads.
func TestWriteDeadline_SlowReaders(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		read func(net.Conn)
	}{
		{"reads nothing", func(net.Conn) {}},
		{"keeps reading", func(conn net.Conn) { io.Copy(io.Discard, conn) }}, //nolint:errcheck,gosec // test: it ends when the connection does
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			const timeout = 300 * time.Millisecond
			released := make(chan error, 1)
			endless := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				chunk := make([]byte, 64<<10)
				for {
					if _, err := w.Write(chunk); err != nil {
						released <- err
						return
					}
				}
			})
			closed := make(chan struct{})
			ts := httptest.NewUnstartedServer(writeDeadline(timeout)(endless))
			ts.Config.ConnState = func(_ net.Conn, state http.ConnState) {
				if state == http.StateClosed {
					close(closed)
				}
			}
			ts.Start()
			t.Cleanup(ts.Close)

			conn := dialRaw(t, ts, "GET / HTTP/1.1\r\nHost: test\r\n\r\n")
			go tc.read(conn)

			select {
			case err := <-released:
				if !errors.Is(err, os.ErrDeadlineExceeded) {
					t.Errorf("the handler's write failed with %v, want a passed deadline", err)
				}
			case <-time.After(writeDeadlineWait):
				t.Fatal("the handler is still held by a client that does not finish its response")
			}
			select {
			case <-closed:
			case <-time.After(writeDeadlineWait):
				t.Fatal("the connection is still open after the write deadline passed")
			}
		})
	}
}

// TestWriteDeadline_ServerCutsOffUnreadResponses checks the whole server: a client that sends
// request after request on one connection and reads no answer loses the connection, whether the
// routes or the CORS middleware ahead of them answer.
func TestWriteDeadline_ServerCutsOffUnreadResponses(t *testing.T) {
	t.Parallel()
	const origin = "https://app.example.test"
	for _, tc := range []struct{ name, request string }{
		{"API document", "GET /api/v1/openapi.json HTTP/1.1\r\nHost: test\r\n\r\n"},
		{"CORS preflight", "OPTIONS /api/v1/cves HTTP/1.1\r\nHost: test\r\nOrigin: " + origin + "\r\nAccess-Control-Request-Method: GET\r\n\r\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg := &config.Config{JWTSecret: testJWTSecret, CORSAllowedOrigins: origin} //nolint:exhaustruct // test: only these settings matter
			srv, err := NewServer(nil, cfg, ServerDeps{})                               //nolint:exhaustruct // test: no store is needed
			if err != nil {
				t.Fatalf("NewServer: %v", err)
			}
			t.Cleanup(srv.Close)
			srv.writeTimeout = 300 * time.Millisecond
			closed := make(chan struct{})
			ts := httptest.NewUnstartedServer(srv.Handler())
			ts.Config.ConnState = func(_ net.Conn, state http.ConnState) {
				if state == http.StateClosed {
					close(closed)
				}
			}
			ts.Start()
			t.Cleanup(ts.Close)

			// It sends until the server, blocked on the answers, stops reading and then closes.
			conn := dialRaw(t, ts, tc.request)
			go func() {
				batch := strings.Repeat(tc.request, 100)
				for {
					if _, err := io.WriteString(conn, batch); err != nil {
						return
					}
				}
			}()
			select {
			case <-closed:
			case <-time.After(writeDeadlineWait):
				t.Fatal("the server still holds a connection whose client reads nothing")
			}
		})
	}
}

// TestWriteDeadline_SlowHandlerIsAnswered checks that the time a handler takes before it
// answers does not count, whether the response starts with a write, with a flush or after the
// handler returns, and that a request on a kept-alive connection is not cut by the deadline of
// the one before it.
func TestWriteDeadline_SlowHandlerIsAnswered(t *testing.T) {
	t.Parallel()
	const timeout = time.Second
	ts := httptest.NewServer(writeDeadline(timeout)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-time.After(timeout + timeout/4) // the handler's own work, longer than the deadline
		if r.URL.Path == "/flushed" {
			if err := http.NewResponseController(w).Flush(); err != nil {
				t.Errorf("flush: %v", err)
			}
		}
		if r.URL.Path != "/empty" {
			fmt.Fprint(w, "done") //nolint:errcheck // test
		}
	})))
	t.Cleanup(ts.Close)

	for i, tc := range []struct{ path, want string }{{"/body", "done"}, {"/empty", ""}, {"/flushed", "done"}, {"/body", "done"}} {
		var reused bool
		ctx := httptrace.WithClientTrace(t.Context(), &httptrace.ClientTrace{ //nolint:exhaustruct // test
			GotConn: func(info httptrace.GotConnInfo) { reused = info.Reused },
		})
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+tc.path, nil)
		if err != nil {
			t.Fatalf("build request: %v", err)
		}
		resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive: the test server's URL
		if err != nil {
			t.Fatalf("request %d, GET %s: %v", i+1, tc.path, err)
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close() //nolint:errcheck,gosec // test
		if err != nil || resp.StatusCode != http.StatusOK || string(body) != tc.want {
			t.Errorf("request %d, GET %s: status %d, body %q, error %v; want 200 and %q", i+1, tc.path, resp.StatusCode, body, err, tc.want)
		}
		if wantReused := i > 0; reused != wantReused {
			t.Errorf("request %d: connection reused = %v, want %v", i+1, reused, wantReused)
		}
	}
}

// deadlineWriter records the write deadlines set on it.
type deadlineWriter struct {
	*httptest.ResponseRecorder
	deadlines []time.Time
}

func (w *deadlineWriter) SetWriteDeadline(deadline time.Time) error {
	w.deadlines = append(w.deadlines, deadline)
	return nil
}

// TestWriteDeadline_HandlerDeadlineWins checks that a deadline the handler sets is not
// replaced when the response starts.
func TestWriteDeadline_HandlerDeadlineWins(t *testing.T) {
	t.Parallel()
	own := time.Now().Add(time.Hour)
	w := &deadlineWriter{ResponseRecorder: httptest.NewRecorder()} //nolint:exhaustruct // test
	writeDeadline(time.Minute)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if err := http.NewResponseController(w).SetWriteDeadline(own); err != nil {
			t.Errorf("SetWriteDeadline: %v", err)
		}
		fmt.Fprint(w, "done") //nolint:errcheck // test
	})).ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil))
	if n := len(w.deadlines); n == 0 || !w.deadlines[n-1].Equal(own) {
		t.Errorf("deadlines = %v, want the last to be the handler's %v", w.deadlines, own)
	}
}

// TestWriteDeadline_SetBeforeHandlerRuns checks that a deadline is in place while the handler
// reads the request, when the server may write a 100 Continue.
func TestWriteDeadline_SetBeforeHandlerRuns(t *testing.T) {
	t.Parallel()
	w := &deadlineWriter{ResponseRecorder: httptest.NewRecorder()} //nolint:exhaustruct // test
	writeDeadline(time.Minute)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		if len(w.deadlines) != 1 {
			t.Errorf("deadlines when the handler starts = %v, want one", w.deadlines)
		}
	})).ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", nil))
}

// TestWriteDeadline_BodyLimitStillClosesConnection checks that a request body over the global
// limit is refused with 413 as a problem and closes the connection.
func TestWriteDeadline_BodyLimitStillClosesConnection(t *testing.T) {
	t.Parallel()
	srv, err := NewServer(nil, &config.Config{JWTSecret: testJWTSecret}, ServerDeps{}) //nolint:exhaustruct // test: the body is refused before any store read
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	t.Cleanup(srv.Close)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	const size = 1<<20 + 1
	conn := dialRaw(t, ts, fmt.Sprintf("POST /api/v1/auth/login HTTP/1.1\r\nHost: test\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
		size, `{"email":"`+strings.Repeat("a", size-len(`{"email":"`))))
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck // test
	if resp.StatusCode != http.StatusRequestEntityTooLarge || !resp.Close {
		t.Errorf("status %d, connection closed = %v; want 413 and true", resp.StatusCode, resp.Close)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/problem+json" {
		t.Errorf("Content-Type = %q, want application/problem+json", ct)
	}
}
