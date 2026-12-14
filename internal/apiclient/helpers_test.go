// ABOUTME: Shared helpers for the API client wrapper's tests: a recognisable fake key, scripted transports and clients.
// ABOUTME: No helper opens a network connection beyond httptest on loopback, starts a container or sleeps.
package apiclient_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/scarson/cvert-ops/internal/apiclient"
)

// testKeyHex is the recognisable part of the fake key that secrecy tests search
// for in every formatting of the configuration, the client and its errors.
const testKeyHex = "5ec2e75ec2e75ec2e75ec2e75ec2e75ec2e75ec2e75ec2e75ec2e75ec2e75ec2"

const testKey = "cvo_" + testKeyHex

// roundTripFunc adapts a function to http.RoundTripper.
type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// handlerTransport answers each request by running h with a response recorder,
// in memory, with no network connection.
func handlerTransport(h http.Handler) http.RoundTripper {
	return roundTripFunc(func(r *http.Request) (*http.Response, error) {
		rec := httptest.NewRecorder()
		if r.Body == nil {
			// A server-side request always has a body; a client-side GET has none.
			r.Body = http.NoBody
		}
		h.ServeHTTP(rec, r)
		resp := rec.Result()
		resp.Request = r
		return resp, nil
	})
}

// inProcessClient builds an in-process client over rt with the fake key.
func inProcessClient(t *testing.T, rt http.RoundTripper) *apiclient.Client {
	t.Helper()
	c, err := apiclient.NewInProcess(rt, testKey, "apiclient-test/1")
	if err != nil {
		t.Fatalf("NewInProcess: %v", err)
	}
	return c
}

// handlerClient builds an in-process client that answers with h.
func handlerClient(t *testing.T, h http.HandlerFunc) *apiclient.Client {
	t.Helper()
	return inProcessClient(t, handlerTransport(h))
}

// fakeClock records each wait and returns at once. onSleep, when set, runs
// before the wait returns and may cancel the context.
type fakeClock struct {
	mu      sync.Mutex
	now     time.Time
	sleeps  []time.Duration
	onSleep func()
}

func newFakeClock() *fakeClock {
	return &fakeClock{now: time.Now()}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Sleep(ctx context.Context, d time.Duration) error {
	c.mu.Lock()
	c.sleeps = append(c.sleeps, d)
	c.now = c.now.Add(d)
	hook := c.onSleep
	c.mu.Unlock()
	if hook != nil {
		hook()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return nil
}

func (c *fakeClock) waits() []time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]time.Duration(nil), c.sleeps...)
}

// containsKey reports whether s holds the fake key or its recognisable part.
func containsKey(s string) bool {
	return strings.Contains(s, testKey) || strings.Contains(s, testKeyHex[:16])
}

// whoamiBody is a valid whoami answer for an API key.
const whoamiBody = `{
  "principal": "api_key",
  "user_id": "3c4d5e6f-7a8b-4c9d-8e0f-1a2b3c4d5e6f",
  "server": {"version": "1.4.2"},
  "api_key": {"id": "4d5e6f7a-8b9c-4d0e-9f1a-2b3c4d5e6f7a", "name": "ci", "role": "member", "scope": "full", "expires_at": null},
  "org": {
    "id": "6f1c2b0e-3d4a-4e5f-8a9b-0c1d2e3f4a5b",
    "name": "Acme",
    "role": "member",
    "suspended": false,
    "tier": "free",
    "rate_limit": {"requests_per_minute": 60, "burst": 10, "scope": "org"}
  }
}`

// jsonResponse builds a response to r with status, a JSON content type and body.
func jsonResponse(r *http.Request, status int, body string) *http.Response {
	return textResponse(r, status, "application/json", body)
}

// textResponse builds a response to r with status, content type and body.
func textResponse(r *http.Request, status int, contentType, body string) *http.Response {
	h := http.Header{}
	if contentType != "" {
		h.Set("Content-Type", contentType)
	}
	return &http.Response{
		StatusCode:    status,
		Status:        http.StatusText(status),
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        h,
		Body:          io.NopCloser(strings.NewReader(body)),
		ContentLength: int64(len(body)),
		Request:       r,
	}
}

// countingServer is an httptest server on loopback that counts the requests it
// receives and answers each with handler, or with whoamiBody when none is set.
type countingServer struct {
	*httptest.Server
	count atomic.Int32
}

func newCountingServer(t *testing.T) *countingServer {
	t.Helper()
	cs := &countingServer{}
	cs.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		cs.count.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, whoamiBody)
	}))
	t.Cleanup(cs.Close)
	return cs
}

func ptr[T any](v T) *T { return &v }
