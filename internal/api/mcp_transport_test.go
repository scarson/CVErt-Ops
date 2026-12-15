// ABOUTME: Tests of the MCP endpoint's in-process transport: its allow-list against openapi.json,
// ABOUTME: refusals before dispatch, the clean inner request, both cancellation links and the bounded writer.
package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus"
	promtestutil "github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/scarson/cvert-ops/internal/apiclient"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// mcpTestKey is a well-formed key no server issued, recognisable in any text it reaches.
const mcpTestKey = "cvo_feedfacefeedfacefeedfacefeedfacefeedfacefeedfacefeedfacefeedface"

// transportCtxKey marks a value only the outer request's context holds.
type transportCtxKey struct{}

// mcpTransportFixture is the production router with the endpoint enabled, an outer request
// as the endpoint would hold it, and a dispatch handler that records each inner request.
type mcpTransportFixture struct {
	root       *chi.Mux
	outer      *http.Request
	orgID      uuid.UUID
	dispatched atomic.Int32
	inner      chan *http.Request
}

func newMCPTransportFixture(t *testing.T) *mcpTransportFixture {
	t.Helper()
	srv := newDBFreeTestServer(t)
	srv.cfg.MCPEnabled = true
	srv.Handler()
	outer := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://cvert.example.test/api/v1/mcp", strings.NewReader("{}"))
	outer.RemoteAddr = "203.0.113.7:51234"
	outer.Header.Set("Authorization", "Bearer "+mcpTestKey)
	outer.Header.Add("X-Forwarded-For", "198.51.100.1")
	outer.Header.Add("X-Forwarded-For", "198.51.100.2")
	outer.Header.Set("X-Forwarded-Proto", "https")
	outer.Header.Set("Origin", "https://evil.example")
	outer.Header.Set("Mcp-Protocol-Version", "2026-07-28")
	outer.Header.Set("Mcp-Method", "tools/call")
	outer.AddCookie(requestCookie("access_token", "session"))
	ctx := context.WithValue(outer.Context(), transportCtxKey{}, "outer")
	ctx = context.WithValue(ctx, middleware.RequestIDKey, "req-outer-1")
	ctx = context.WithValue(ctx, ctxUserID, uuid.New())
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("org_id", "outer-param")
	ctx = context.WithValue(ctx, chi.RouteCtxKey, rctx)
	return &mcpTransportFixture{
		root:  srv.rootRouter,
		outer: outer.WithContext(ctx),
		orgID: uuid.New(),
		inner: make(chan *http.Request, 8),
	}
}

// transport returns a transport that dispatches to h, recording each inner request.
func (f *mcpTransportFixture) transport(h http.Handler) *mcpTransport {
	return newMCPTransport(f.root, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.dispatched.Add(1)
		select {
		case f.inner <- r:
		default:
		}
		h.ServeHTTP(w, r)
	}), f.outer, f.orgID)
}

// request builds an inner request as the wrapper would: at the in-process origin.
func transportRequest(t *testing.T, ctx context.Context, method, path string) *http.Request {
	t.Helper()
	r, err := http.NewRequestWithContext(ctx, method, apiclient.InProcessOrigin+path, nil)
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	r.Header.Set("Accept", "application/json")
	r.Header.Set("Authorization", "Bearer "+mcpTestKey)
	return r
}

func readAll(t *testing.T, resp *http.Response) []byte {
	t.Helper()
	defer resp.Body.Close() //nolint:errcheck
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return b
}

// writeN writes n bytes of 'x' to w in writes of at most chunk bytes and returns what each
// write reported.
func writeN(w http.ResponseWriter, n, chunk int) (written int, err error) {
	for n > 0 {
		size := min(n, chunk)
		got, werr := w.Write(bytes.Repeat([]byte("x"), size))
		written += got
		if werr != nil {
			return written, werr
		}
		n -= size
	}
	return written, nil
}

// whoamiTransportBody is a whole GET /whoami answer for an API key, as the client decodes it.
const whoamiTransportBody = `{"principal":"api_key","user_id":"0b7ab0c4-2b0e-4a5d-9b7e-2f6b1f3c4d5e",` +
	`"api_key":{"id":"4c1d8f8e-0f3a-4f6c-8e0e-6d5b3a2c1f0e","name":"k","role":"member","scope":"full","expires_at":null},` +
	`"org":{"id":"6f1c2c43-6a4b-4f43-9a55-0d3f2b0c9e11","name":"o","role":"member","tier":"free","suspended":false,` +
	`"rate_limit":{"scope":"org","requests_per_minute":60,"burst":10}},"server":{"version":"v1"}}`

// panicRecorder is a request log entry that records the panics Recoverer reports to it, so
// that a panic a test causes on purpose is asserted and not printed.
type panicRecorder struct{ panics *[]any }

func (panicRecorder) Write(int, int, http.Header, time.Duration, any) {}

func (p panicRecorder) Panic(v any, _ []byte) { *p.panics = append(*p.panics, v) }

// wantPanics checks that Recoverer recovered exactly the panic value want.
func wantPanics(t *testing.T, got []any, want any) {
	t.Helper()
	if len(got) != 1 || got[0] != want {
		t.Errorf("Recoverer recovered %v, want only %v", got, want)
	}
}

// expiringContext is a context whose deadline the test reaches by calling expire: it then
// reports context.DeadlineExceeded, as a context past its deadline does, without a wait.
type expiringContext struct {
	context.Context
	done chan struct{}
	once sync.Once
}

func newExpiringContext(parent context.Context) *expiringContext {
	return &expiringContext{Context: parent, done: make(chan struct{})}
}

func (c *expiringContext) Deadline() (time.Time, bool) { return time.Now().Add(time.Hour), true }
func (c *expiringContext) Done() <-chan struct{}       { return c.done }
func (c *expiringContext) Err() error {
	select {
	case <-c.done:
		return context.DeadlineExceeded
	default:
		return nil
	}
}
func (c *expiringContext) expire() { c.once.Do(func() { close(c.done) }) }

func TestMCPTransport(t *testing.T) {
	t.Run("allow-list equals the operations resolved through openapi.json", func(t *testing.T) {
		// Written out independently of mcpTransportRoutes: the operations the tools call.
		wantOps := []apiclient.Operation{
			apiclient.OpWhoami, apiclient.OpListCVEs, apiclient.OpGetCVE,
			apiclient.OpGetCVEFixStatus, apiclient.OpCheckComponents,
			apiclient.OpListAlertEvents, apiclient.OpListWatchlists, apiclient.OpListWatchlistItems,
			apiclient.OpCreateWatchlistItem, apiclient.OpDeleteWatchlistItem,
			apiclient.OpListAlertRules, apiclient.OpValidateAlertRule, apiclient.OpDryRunUnsavedAlertRule, apiclient.OpDryRunAlertRule,
		}
		raw, err := os.ReadFile(filepath.Join("..", "..", "openapi.json"))
		if err != nil {
			t.Fatalf("read openapi.json: %v", err)
		}
		var spec struct {
			Paths map[string]map[string]struct {
				OperationID string `json:"operationId"`
			} `json:"paths"`
		}
		if err := json.Unmarshal(raw, &spec); err != nil {
			t.Fatalf("decode openapi.json: %v", err)
		}
		want := map[string]apiclient.Operation{}
		for path, item := range spec.Paths {
			for method, op := range item {
				if slices.Contains(wantOps, apiclient.Operation(op.OperationID)) {
					want[strings.ToUpper(method)+" /api/v1"+path] = apiclient.Operation(op.OperationID)
				}
			}
		}
		if len(want) != len(wantOps) {
			t.Fatalf("resolved %v from openapi.json, want one route per operation %v", want, wantOps)
		}
		if !maps.Equal(mcpTransportRoutes, want) {
			t.Errorf("mcpTransportRoutes = %v, want %v", mcpTransportRoutes, want)
		}
	})

	t.Run("refused before dispatch", func(t *testing.T) {
		f := newMCPTransportFixture(t)
		other := uuid.New()
		tr := f.transport(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
		// The production allow-list admits the check route, so the org rule is what
		// refuses another org's.
		cases := []struct{ name, method, path string }{
			{"CVE sources", http.MethodGet, "/api/v1/cves/CVE-2026-0001/sources"},
			{"the endpoint itself", http.MethodPost, "/api/v1/mcp"},
			{"whole-list replace", http.MethodPut, "/api/v1/orgs/" + f.orgID.String() + "/watchlists/" + uuid.NewString() + "/items"},
			{"CVE-only replace", http.MethodPut, "/api/v1/orgs/" + f.orgID.String() + "/watchlists/" + uuid.NewString() + "/cve-items"},
			{"an admin route", http.MethodGet, "/api/v1/admin/feeds"},
			{"an unmatched route", http.MethodGet, "/api/v1/no-such-route"},
			{"a wrong method", http.MethodPost, "/api/v1/whoami"},
			{"another org", http.MethodPost, "/api/v1/orgs/" + other.String() + "/check"},
			{"another org's alert events", http.MethodGet, "/api/v1/orgs/" + other.String() + "/alert-events"},
			{"another org's watchlist items", http.MethodGet, "/api/v1/orgs/" + other.String() + "/watchlists/" + uuid.NewString() + "/items"},
			{"an item add in another org", http.MethodPost, "/api/v1/orgs/" + other.String() + "/watchlists/" + uuid.NewString() + "/items"},
			{"an item removal in another org", http.MethodDelete, "/api/v1/orgs/" + other.String() + "/watchlists/" + uuid.NewString() + "/items/" + uuid.NewString()},
			{"a whole watchlist removal", http.MethodDelete, "/api/v1/orgs/" + f.orgID.String() + "/watchlists/" + uuid.NewString()},
			{"another org's rules", http.MethodGet, "/api/v1/orgs/" + other.String() + "/alert-rules"},
			{"a rule validation in another org", http.MethodPost, "/api/v1/orgs/" + other.String() + "/alert-rules/validate"},
			{"an unsaved dry-run in another org", http.MethodPost, "/api/v1/orgs/" + other.String() + "/alert-rules/dry-run"},
			{"a saved dry-run in another org", http.MethodPost, "/api/v1/orgs/" + other.String() + "/alert-rules/" + uuid.NewString() + "/dry-run"},
			{"a rule creation", http.MethodPost, "/api/v1/orgs/" + f.orgID.String() + "/alert-rules"},
			{"a rule read the tools do not make", http.MethodGet, "/api/v1/orgs/" + f.orgID.String() + "/alert-rules/" + uuid.NewString()},
			{"a watchlist read the tools do not make", http.MethodGet, "/api/v1/orgs/" + f.orgID.String() + "/watchlists/" + uuid.NewString()},
			{"an org ID that is not a UUID", http.MethodPost, "/api/v1/orgs/not-a-uuid/check"},
		}
		for _, tc := range cases {
			resp, err := tr.RoundTrip(transportRequest(t, t.Context(), tc.method, tc.path))
			if err == nil {
				readAll(t, resp)
				t.Errorf("%s: %s %s was dispatched, status %d", tc.name, tc.method, tc.path, resp.StatusCode)
			}
		}
		if n := f.dispatched.Load(); n != 0 {
			t.Errorf("dispatched %d refused requests", n)
		}
		// The key's own org is admitted, the two item writes and the four rule reads included.
		for i, req := range [][2]string{
			{http.MethodPost, "/api/v1/orgs/" + f.orgID.String() + "/check"},
			{http.MethodPost, "/api/v1/orgs/" + f.orgID.String() + "/watchlists/" + uuid.NewString() + "/items"},
			{http.MethodDelete, "/api/v1/orgs/" + f.orgID.String() + "/watchlists/" + uuid.NewString() + "/items/" + uuid.NewString()},
			{http.MethodGet, "/api/v1/orgs/" + f.orgID.String() + "/alert-rules"},
			{http.MethodPost, "/api/v1/orgs/" + f.orgID.String() + "/alert-rules/validate"},
			{http.MethodPost, "/api/v1/orgs/" + f.orgID.String() + "/alert-rules/dry-run"},
			{http.MethodPost, "/api/v1/orgs/" + f.orgID.String() + "/alert-rules/" + uuid.NewString() + "/dry-run"},
		} {
			resp, err := tr.RoundTrip(transportRequest(t, t.Context(), req[0], req[1]))
			if err != nil {
				t.Fatalf("own org's %s %s: %v", req[0], req[1], err)
			}
			readAll(t, resp)
			if f.dispatched.Load() != int32(i+1) {
				t.Errorf("own org's %s %s was not dispatched", req[0], req[1])
			}
		}
	})

	t.Run("the inner request is built new", func(t *testing.T) {
		f := newMCPTransportFixture(t)
		var seen struct {
			userIDPresent, outerValuePresent bool
			routeCtx                         *chi.Context
			deadline                         time.Time
			hasDeadline                      bool
		}
		tr := f.transport(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, seen.userIDPresent = r.Context().Value(ctxUserID).(uuid.UUID)
			seen.outerValuePresent = r.Context().Value(transportCtxKey{}) != nil
			seen.routeCtx = chi.RouteContext(r.Context())
			seen.deadline, seen.hasDeadline = r.Context().Deadline()
			w.WriteHeader(http.StatusOK)
		}))
		deadline := time.Now().Add(time.Minute)
		ctx, cancel := context.WithDeadline(t.Context(), deadline)
		defer cancel()
		req := transportRequest(t, ctx, http.MethodGet, "/api/v1/whoami?x=1")
		req.Header.Set("Cookie", "access_token=inner")
		req.Header.Set("Origin", "https://inner.example")
		resp, err := tr.RoundTrip(req)
		if err != nil {
			t.Fatalf("round trip: %v", err)
		}
		readAll(t, resp)
		inner := <-f.inner
		if inner.Method != http.MethodGet || inner.URL.Path != "/api/v1/whoami" || inner.URL.RawQuery != "x=1" || inner.RequestURI != "/api/v1/whoami?x=1" {
			t.Errorf("method, path, query, RequestURI = %s %s %q %q", inner.Method, inner.URL.Path, inner.URL.RawQuery, inner.RequestURI)
		}
		if got := inner.Header.Get("Authorization"); got != "Bearer "+mcpTestKey {
			t.Errorf("Authorization = %q, want the caller's", got)
		}
		if got := inner.Header.Get("Accept"); got != "application/json" {
			t.Errorf("Accept = %q, want application/json", got)
		}
		for _, h := range []string{"Cookie", "Origin", "Mcp-Protocol-Version", "Mcp-Method"} {
			if v := inner.Header.Values(h); len(v) != 0 {
				t.Errorf("inner request carries %s: %q", h, v)
			}
		}
		if len(inner.Cookies()) != 0 {
			t.Errorf("inner request carries cookies %v", inner.Cookies())
		}
		if inner.Host == f.outer.Host {
			t.Errorf("inner Host = outer Host %q", inner.Host)
		}
		if seen.userIDPresent || seen.outerValuePresent {
			t.Errorf("inner context carries outer values: user ID %v, outer value %v", seen.userIDPresent, seen.outerValuePresent)
		}
		if seen.routeCtx != nil {
			t.Errorf("inner context carries a chi route context with params %v", seen.routeCtx.URLParams)
		}
		if !seen.hasDeadline || !seen.deadline.Equal(deadline) {
			t.Errorf("inner deadline = %v (%v), want the attempt's %v", seen.deadline, seen.hasDeadline, deadline)
		}
		// Peer address, forwarding headers and request ID, so client-IP rules and log lines agree.
		if inner.RemoteAddr != f.outer.RemoteAddr {
			t.Errorf("RemoteAddr = %q, want %q", inner.RemoteAddr, f.outer.RemoteAddr)
		}
		if got := inner.Header.Values("X-Forwarded-For"); !slices.Equal(got, []string{"198.51.100.1", "198.51.100.2"}) {
			t.Errorf("X-Forwarded-For = %q, want both outer values", got)
		}
		if got := inner.Header.Get("X-Forwarded-Proto"); got != "https" {
			t.Errorf("X-Forwarded-Proto = %q, want https", got)
		}
		if got := inner.Header.Get("X-Request-Id"); got != "req-outer-1" {
			t.Errorf("X-Request-Id = %q, want the outer request's ID", got)
		}
	})

	t.Run("cancellation from both links", func(t *testing.T) {
		for _, which := range []string{"attempt", "outer"} {
			t.Run(which, func(t *testing.T) {
				f := newMCPTransportFixture(t)
				outerCtx, cancelOuter := context.WithCancel(f.outer.Context())
				defer cancelOuter()
				f.outer = f.outer.WithContext(outerCtx)
				attemptCtx, cancelAttempt := context.WithCancel(t.Context())
				defer cancelAttempt()
				started := make(chan struct{})
				cancelled := make(chan error, 1)
				// The handler's wait is bounded on its own, so a missing link fails the test
				// instead of hanging it.
				tr := f.transport(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
					close(started)
					select {
					case <-r.Context().Done():
						cancelled <- r.Context().Err()
					case <-time.After(10 * time.Second):
						cancelled <- errors.New("the inner request was not cancelled within 10 seconds")
					}
				}))
				// The worker cancels once the handler has started, and is released when the test
				// ends however it ends, so a request that is never dispatched cannot hold it.
				testDone := make(chan struct{})
				defer close(testDone)
				go func() {
					select {
					case <-started:
					case <-testDone:
						return
					}
					if which == "attempt" {
						cancelAttempt()
					} else {
						cancelOuter()
					}
				}()
				resp, err := tr.RoundTrip(transportRequest(t, attemptCtx, http.MethodGet, "/api/v1/whoami"))
				if err == nil {
					readAll(t, resp)
					t.Errorf("a cancelled attempt returned a response, status %d; want the context's error", resp.StatusCode)
				}
				select {
				case got := <-cancelled:
					if !errors.Is(got, context.Canceled) {
						t.Errorf("inner context ended with %v, want context.Canceled", got)
					}
				case <-time.After(10 * time.Second):
					t.Errorf("the handler never ran or never reported (RoundTrip error: %v)", err)
				}
			})
		}
		t.Run("already cancelled", func(t *testing.T) {
			for _, which := range []string{"attempt", "outer"} {
				f := newMCPTransportFixture(t)
				outerCtx, cancelOuter := context.WithCancel(f.outer.Context())
				f.outer = f.outer.WithContext(outerCtx)
				attemptCtx, cancelAttempt := context.WithCancel(t.Context())
				if which == "attempt" {
					cancelAttempt()
				} else {
					cancelOuter()
				}
				tr := f.transport(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
				if resp, err := tr.RoundTrip(transportRequest(t, attemptCtx, http.MethodGet, "/api/v1/whoami")); err == nil {
					readAll(t, resp)
					t.Errorf("%s cancelled: dispatched anyway", which)
				}
				if f.dispatched.Load() != 0 {
					t.Errorf("%s cancelled: the handler ran", which)
				}
				cancelOuter()
				cancelAttempt()
			}
		})
	})

	t.Run("bounded response writer", func(t *testing.T) {
		const limit = 8
		type outcome struct {
			status       int
			body         []byte
			err          error
			innerEnded   bool
			writeResults []int
			// panics are the values Recoverer recovered, as its log entry recorded them.
			panics []any
		}
		run := func(t *testing.T, h func(w http.ResponseWriter, r *http.Request, o *outcome)) outcome {
			t.Helper()
			f := newMCPTransportFixture(t)
			var o outcome
			inner := chi.NewRouter()
			// Recoverer reports a recovered panic to the request's log entry, and prints its
			// stack only when there is none; this entry records it for the test instead.
			inner.Use(func(next http.Handler) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					next.ServeHTTP(w, middleware.WithLogEntry(r, panicRecorder{panics: &o.panics}))
				})
			})
			// As the production root router: Recoverer, then the marker of a panic in an
			// inner dispatch.
			inner.Use(middleware.Recoverer)
			inner.Use(markInnerDispatchPanic)
			inner.Get("/api/v1/whoami", func(w http.ResponseWriter, r *http.Request) {
				h(w, r, &o)
				o.innerEnded = r.Context().Err() != nil
			})
			tr := f.transport(inner)
			tr.limit = func(apiclient.Operation) int64 { return limit }
			resp, err := tr.RoundTrip(transportRequest(t, t.Context(), http.MethodGet, "/api/v1/whoami"))
			o.err = err
			if err == nil {
				o.status = resp.StatusCode
				o.body = readAll(t, resp)
			}
			return o
		}
		write := func(n, chunk int) func(w http.ResponseWriter, _ *http.Request, o *outcome) {
			return func(w http.ResponseWriter, _ *http.Request, o *outcome) {
				written, _ := writeN(w, n, chunk)
				o.writeResults = append(o.writeResults, written)
			}
		}

		t.Run("a body of exactly the limit", func(t *testing.T) {
			o := run(t, write(limit, 3))
			if o.err != nil || o.status != http.StatusOK || len(o.body) != limit || o.innerEnded {
				t.Errorf("err %v, status %d, %d bytes, inner ended %v; want 200 with %d bytes, not cancelled", o.err, o.status, len(o.body), o.innerEnded, limit)
			}
		})
		t.Run("a body of the limit plus one", func(t *testing.T) {
			o := run(t, write(limit+1, 3))
			if o.err != nil || len(o.body) != limit+1 || !o.innerEnded {
				t.Errorf("err %v, %d bytes, inner ended %v; want %d bytes kept and the dispatch cancelled", o.err, len(o.body), o.innerEnded, limit+1)
			}
		})
		t.Run("an overflow in the middle of a write", func(t *testing.T) {
			o := run(t, func(w http.ResponseWriter, _ *http.Request, _ *outcome) {
				for _, size := range []int{5, 10, 4} {
					n, err := w.Write(bytes.Repeat([]byte("y"), size))
					if err != nil || n != size {
						t.Errorf("write of %d reported %d, %v; want %d, nil", size, n, err, size)
					}
				}
			})
			if o.err != nil || len(o.body) != limit+1 || !o.innerEnded {
				t.Errorf("err %v, %d bytes, inner ended %v; want %d bytes and the dispatch cancelled", o.err, len(o.body), o.innerEnded, limit+1)
			}
		})
		t.Run("a status change after the first write", func(t *testing.T) {
			o := run(t, func(w http.ResponseWriter, _ *http.Request, _ *outcome) {
				w.Header().Set("X-Before", "1")
				_, _ = w.Write([]byte("ok"))
				w.Header().Set("X-After", "1")
				w.WriteHeader(499)
			})
			if o.status != http.StatusOK || string(o.body) != "ok" {
				t.Errorf("status %d body %q; want the committed 200 and ok", o.status, o.body)
			}
		})
		t.Run("a status change after WriteHeader", func(t *testing.T) {
			o := run(t, func(w http.ResponseWriter, _ *http.Request, _ *outcome) {
				w.WriteHeader(http.StatusCreated)
				w.WriteHeader(http.StatusInternalServerError)
			})
			if o.status != http.StatusCreated {
				t.Errorf("status %d, want the first status 201", o.status)
			}
		})
		t.Run("a write after cancellation", func(t *testing.T) {
			o := run(t, func(w http.ResponseWriter, r *http.Request, _ *outcome) {
				_, _ = writeN(w, limit+1, limit+1)
				select {
				case <-r.Context().Done():
				case <-time.After(10 * time.Second):
					t.Error("reaching the cap did not cancel the inner dispatch within 10 seconds")
				}
				n, err := w.Write([]byte("more"))
				if n != 4 || err != nil {
					t.Errorf("write after cancellation reported %d, %v; want 4, nil", n, err)
				}
			})
			if o.err != nil || len(o.body) != limit+1 {
				t.Errorf("err %v, %d bytes; want the %d bytes kept", o.err, len(o.body), limit+1)
			}
		})
		t.Run("a panic after the cap", func(t *testing.T) {
			o := run(t, func(w http.ResponseWriter, _ *http.Request, _ *outcome) {
				_, _ = writeN(w, limit+1, limit+1)
				panic("handler failed")
			})
			if o.err != nil || o.status != http.StatusOK || len(o.body) != limit+1 {
				t.Errorf("err %v, status %d, %d bytes; want the over-limit 200 response", o.err, o.status, len(o.body))
			}
			wantPanics(t, o.panics, "handler failed")
		})
		t.Run("a panic after a committed success below the cap", func(t *testing.T) {
			o := run(t, func(w http.ResponseWriter, _ *http.Request, _ *outcome) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{}`)) // a whole, decodable body
				panic("handler failed after writing")
			})
			if !errors.Is(o.err, errMCPHandlerPanicked) {
				t.Errorf("err %v, status %d, body %q; want errMCPHandlerPanicked and no response", o.err, o.status, o.body)
			}
			wantPanics(t, o.panics, "handler failed after writing")
		})
		t.Run("a panic before any write", func(t *testing.T) {
			o := run(t, func(_ http.ResponseWriter, _ *http.Request, _ *outcome) {
				panic("handler failed before writing")
			})
			if o.err != nil || o.status != http.StatusInternalServerError {
				t.Errorf("err %v, status %d; want Recoverer's 500 as the response", o.err, o.status)
			}
			wantPanics(t, o.panics, "handler failed before writing")
		})
		t.Run("ErrAbortHandler before the cap", func(t *testing.T) {
			o := run(t, func(w http.ResponseWriter, _ *http.Request, _ *outcome) {
				_, _ = w.Write([]byte(`{"ok":`))
				panic(http.ErrAbortHandler)
			})
			if o.err == nil {
				t.Errorf("a handler that aborted gave status %d body %q; want an error", o.status, o.body)
			}
		})
		t.Run("ErrAbortHandler after the cap", func(t *testing.T) {
			o := run(t, func(w http.ResponseWriter, _ *http.Request, _ *outcome) {
				_, _ = writeN(w, limit+1, limit+1)
				panic(http.ErrAbortHandler)
			})
			if o.err != nil || len(o.body) != limit+1 {
				t.Errorf("err %v, %d bytes; want the over-limit response", o.err, len(o.body))
			}
		})
	})

	t.Run("an attempt that ends during dispatch returns its error, whatever the handler then writes", func(t *testing.T) {
		writes := map[string]func(w http.ResponseWriter){
			"a success": func(w http.ResponseWriter) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(whoamiTransportBody))
			},
			"nothing": func(http.ResponseWriter) {},
			"a problem": func(w http.ResponseWriter) {
				writeProblemTyped(w, http.StatusTooManyRequests, problemTypeRateLimited, "rate limit exceeded")
			},
		}
		for name, write := range writes {
			for _, which := range []string{"attempt deadline", "outer request"} {
				f := newMCPTransportFixture(t)
				outerCtx, cancelOuter := context.WithCancel(f.outer.Context())
				f.outer = f.outer.WithContext(outerCtx)
				attempt := newExpiringContext(t.Context())
				entered := make(chan struct{})
				release := make(chan struct{})
				t.Cleanup(func() {
					cancelOuter()
					attempt.expire()
				})
				// The handler is held until the attempt has ended, then writes as a late handler would.
				tr := f.transport(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					close(entered)
					select {
					case <-release:
					case <-time.After(10 * time.Second):
						t.Error("the handler was not released within 10 seconds")
					}
					write(w)
				}))
				req := transportRequest(t, attempt, http.MethodGet, "/api/v1/whoami")
				done := make(chan error, 1)
				go func() {
					resp, err := tr.RoundTrip(req)
					if err == nil {
						_ = resp.Body.Close()
					}
					done <- err
				}()
				select {
				case <-entered:
				case <-time.After(10 * time.Second):
					t.Fatalf("%s, %s: the request was not dispatched within 10 seconds", name, which)
				}
				if which == "attempt deadline" {
					attempt.expire()
				} else {
					cancelOuter()
				}
				close(release)
				var err error
				select {
				case err = <-done:
				case <-time.After(10 * time.Second):
					t.Fatalf("%s, %s: RoundTrip did not return within 10 seconds", name, which)
				}
				want := context.DeadlineExceeded
				if which == "outer request" {
					want = context.Canceled
				}
				if !errors.Is(err, want) {
					t.Errorf("handler wrote %s after the %s ended: err = %v, want %v", name, which, err, want)
				}
			}
		}

		// Through the wrapper: the call reports the context's end, never the late answer.
		f := newMCPTransportFixture(t)
		attempt := newExpiringContext(t.Context())
		t.Cleanup(attempt.expire)
		tr := f.transport(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			attempt.expire()
			select {
			case <-r.Context().Done():
			case <-time.After(10 * time.Second):
				t.Error("the inner request was not cancelled within 10 seconds")
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(whoamiTransportBody))
		}))
		client, err := apiclient.NewInProcess(tr, mcpTestKey, "transport-test")
		if err != nil {
			t.Fatalf("NewInProcess: %v", err)
		}
		res, err := client.Whoami(apiclient.NewExecution(attempt, apiclient.MCPPolicy()))
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("Whoami after the deadline: result %v, err %v; want an error that is context.DeadlineExceeded", res, err)
		}
		if p, ok := errors.AsType[*apiclient.Problem](err); ok {
			t.Errorf("the late answer came back as a problem %v", p)
		}
	})

	t.Run("a response ready exactly as the deadline passes", func(t *testing.T) {
		deadline := time.Now().Add(time.Hour)
		for _, tc := range []struct {
			name      string
			body      int // bytes written
			wantError bool
		}{
			{"below the cap", 2, true},
			{"over the limit", 9, false},
		} {
			f := newMCPTransportFixture(t)
			tr := f.transport(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = writeN(w, tc.body, tc.body)
			}))
			tr.limit = func(apiclient.Operation) int64 { return 8 }
			// The clock reads the deadline itself when the response is ready; neither
			// context's timer has fired.
			tr.now = func() time.Time { return deadline }
			ctx, cancel := context.WithDeadline(t.Context(), deadline)
			resp, err := tr.RoundTrip(transportRequest(t, ctx, http.MethodGet, "/api/v1/whoami"))
			cancel()
			if tc.wantError {
				if !errors.Is(err, context.DeadlineExceeded) {
					t.Errorf("%s: err = %v, want context.DeadlineExceeded", tc.name, err)
				}
				if err == nil {
					readAll(t, resp)
				}
				continue
			}
			if err != nil {
				t.Errorf("%s: err = %v, want the over-limit response, which the client refuses by size", tc.name, err)
				continue
			}
			if body := readAll(t, resp); len(body) != 9 {
				t.Errorf("%s: body %d bytes, want 9", tc.name, len(body))
			}
		}
	})

	t.Run("an over-limit body with a 429 or 503 status reaches the wrapper as too large", func(t *testing.T) {
		for _, status := range []int{http.StatusTooManyRequests, http.StatusServiceUnavailable} {
			f := newMCPTransportFixture(t)
			tr := f.transport(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/problem+json")
				w.Header().Set("Retry-After", "1")
				w.WriteHeader(status)
				_, _ = writeN(w, int(apiclient.MaxResponseBytes)+100, 1<<20)
			}))
			client, err := apiclient.NewInProcess(tr, mcpTestKey, "transport-test")
			if err != nil {
				t.Fatalf("NewInProcess: %v", err)
			}
			_, err = client.Whoami(apiclient.NewExecution(t.Context(), apiclient.MCPPolicy()))
			var tooLarge *apiclient.BodyTooLargeError
			if !errors.As(err, &tooLarge) || tooLarge.Status != status {
				t.Errorf("status %d: error = %v, want *BodyTooLargeError with status %d", status, err, status)
			}
			if n := f.dispatched.Load(); n != 1 {
				t.Errorf("status %d: dispatched %d times, want 1 (an over-limit answer is never resent)", status, n)
			}
		}
	})

	t.Run("what an overflow leaves in the logs and the HTTP metrics", func(t *testing.T) {
		// CaptureDefaultLog also restores the standard log package's writer and flags, which
		// slog.SetDefault redirects and restoring the slog default does not put back.
		logs := testutil.CaptureDefaultLog(t, testutil.TextLog, nil)

		f := newMCPTransportFixture(t)
		total := prometheus.NewCounterVec(prometheus.CounterOpts{Name: "mcp_transport_test_requests_total"}, []string{"method", "route", "status_code"})
		duration := prometheus.NewHistogramVec(prometheus.HistogramOpts{Name: "mcp_transport_test_duration_seconds"}, []string{"method", "route"})
		inner := chi.NewRouter()
		inner.Use(httpMetricsMiddleware(total, duration))
		inner.Get("/api/v1/whoami", func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(w, http.StatusOK, map[string]string{"payload": strings.Repeat("z", 64)})
		})
		tr := f.transport(inner)
		tr.limit = func(apiclient.Operation) int64 { return 16 }
		resp, err := tr.RoundTrip(transportRequest(t, t.Context(), http.MethodGet, "/api/v1/whoami"))
		if err != nil {
			t.Fatalf("round trip: %v", err)
		}
		if body := readAll(t, resp); len(body) != 17 {
			t.Errorf("body %d bytes, want 17", len(body))
		}
		if strings.Contains(logs.String(), "response write failed") {
			t.Errorf("the expected overflow was logged as a write failure:\n%s", logs.String())
		}
		if got := promtestutil.ToFloat64(total.WithLabelValues(http.MethodGet, "/api/v1/whoami", "200")); got != 1 {
			t.Errorf("metrics counted %v requests for GET /api/v1/whoami 200, want 1", got)
		}
	})
}
