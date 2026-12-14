// ABOUTME: Tests for reroute through real local servers: every request reaches the target
// ABOUTME: server with its path, query and headers, none reaches the original, and the caller's request is unchanged.
package reroute_test

import (
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/url"
	"slices"
	"sync/atomic"
	"testing"

	"github.com/scarson/cvert-ops/internal/testutil/reroute"
)

// received is what the target server saw of one request.
type received struct {
	path, rawQuery, host string
	header               http.Header
}

// servers starts the target server, which records what it receives, and a
// second local server standing for the original upstream, which counts any
// request that reaches it. Both are loopback, so no test here can reach the
// network even if rerouting breaks.
func servers(t *testing.T) (target *httptest.Server, got chan received, original *httptest.Server, originalHits *atomic.Int32) {
	t.Helper()
	got = make(chan received, 8)
	target = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got <- received{path: r.URL.Path, rawQuery: r.URL.RawQuery, host: r.Host, header: r.Header.Clone()}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(target.Close)
	originalHits = &atomic.Int32{}
	original = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		originalHits.Add(1)
		w.WriteHeader(http.StatusTeapot)
	}))
	t.Cleanup(original.Close)
	return target, got, original, originalHits
}

func roundTrip(t *testing.T, rt http.RoundTripper, req *http.Request) {
	t.Helper()
	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip %s: %v", req.URL, err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("RoundTrip %s: status %d, want 200 from the target server", req.URL, resp.StatusCode)
	}
}

func newRequest(t *testing.T, rawURL string) *http.Request {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, rawURL, nil)
	if err != nil {
		t.Fatalf("new request %s: %v", rawURL, err)
	}
	return req
}

func TestTo_SendsEveryRequestToTheTargetWithItsPathAndQuery(t *testing.T) {
	t.Parallel()
	target, got, original, originalHits := servers(t)
	rt := reroute.To(target.URL)

	for _, pathAndQuery := range []string{"/rest/json/cves/2.0?startIndex=0&resultsPerPage=2000", "/CVEProject/cvelistV5/archive/refs/heads/main.zip"} {
		roundTrip(t, rt, newRequest(t, original.URL+pathAndQuery))
		r := <-got
		want, _ := url.Parse(pathAndQuery)
		if r.path != want.Path || r.rawQuery != want.RawQuery {
			t.Errorf("target received %q?%q, want %q?%q", r.path, r.rawQuery, want.Path, want.RawQuery)
		}
	}
	if n := originalHits.Load(); n != 0 {
		t.Errorf("the original server received %d requests, want 0", n)
	}
}

func TestTo_KeepsEveryHeaderAndTheOriginalHost(t *testing.T) {
	t.Parallel()
	target, got, original, originalHits := servers(t)

	req := newRequest(t, original.URL+"/feed")
	// Set and Add canonicalize names as the adapters' own calls do (the NVD
	// adapter's Header.Set("apiKey", ...) stores "Apikey"), so a transport that
	// deleted a header by its adapter name would remove it here too.
	want := http.Header{}
	want.Set("apiKey", "nvd-key-from-the-environment") //nolint:canonicalheader // the name the NVD adapter sets
	want.Set("Authorization", "Bearer token-from-the-environment")
	want.Set("User-Agent", "cvert-ops-test")
	want.Add("X-Custom", "one")
	want.Add("X-Custom", "two")
	// A copy, so a transport that changed a value in place cannot change want too.
	req.Header = want.Clone()
	roundTrip(t, reroute.To(target.URL), req)

	r := <-got
	for name, values := range want {
		// The server canonicalizes names it receives.
		if gotValues := r.header.Values(name); !slices.Equal(gotValues, values) {
			t.Errorf("target received %s %q, want %q", name, gotValues, values)
		}
	}
	originalHost := req.URL.Host
	if r.host != originalHost {
		t.Errorf("target received Host %q, want the original %q", r.host, originalHost)
	}
	if n := originalHits.Load(); n != 0 {
		t.Errorf("the original server received %d requests, want 0", n)
	}
}

// TestTo_SurvivesCloseIdleConnectionsOnTheDefaultTransport closes
// http.DefaultTransport's idle connections, as httptest.Server.Close does,
// from a PutIdleConn trace hook. net/http calls that hook on the read-loop
// goroutine after pooling the connection of a bodyless response and before
// handing the response to RoundTrip, so the close lands in that gap on every
// round trip. Through the shared default transport a few percent of these
// round trips fail with "http: CloseIdleConnections called".
//
// It is not parallel: it closes the default transport's idle connections, and
// a parallel sibling using that transport could be hit by it.
func TestTo_SurvivesCloseIdleConnectionsOnTheDefaultTransport(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK) // no body, so the connection is pooled before RoundTrip returns
	}))
	t.Cleanup(target.Close)
	// The original upstream is a second loopback server, so a rerouting
	// failure reaches no real host.
	original := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusTeapot)
	}))
	t.Cleanup(original.Close)
	var pooled atomic.Int32
	trace := &httptrace.ClientTrace{PutIdleConn: func(err error) {
		if err == nil {
			pooled.Add(1)
			http.DefaultTransport.(*http.Transport).CloseIdleConnections()
		}
	}}
	ctx := httptrace.WithClientTrace(t.Context(), trace)
	rt := reroute.To(target.URL)

	const n = 500
	for i := range n {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, original.URL+"/x", nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := rt.RoundTrip(req)
		if err != nil {
			t.Fatalf("round trip %d of %d: %v", i+1, n, err)
		}
		_ = resp.Body.Close()
		// A response with a body is pooled only after RoundTrip returns, so the
		// close would no longer land in the gap: the target must stay bodyless.
		if resp.StatusCode != http.StatusOK || resp.ContentLength != 0 {
			t.Fatalf("round trip %d of %d: status %d, Content-Length %d; want 200 with no body from the target", i+1, n, resp.StatusCode, resp.ContentLength)
		}
	}
	// The hook must have run, or the test proved nothing about the gap.
	if got := pooled.Load(); got == 0 {
		t.Fatalf("PutIdleConn reported no pooled connection in %d round trips; the close never ran in the gap", n)
	}
}

func TestTo_LeavesTheCallersRequestUnchanged(t *testing.T) {
	t.Parallel()
	target, got, original, _ := servers(t)

	req := newRequest(t, original.URL+"/feed?page=1")
	req.Header.Set("Authorization", "Bearer token")
	wantURL, wantHost, wantHeader := req.URL.String(), req.Host, req.Header.Clone()

	roundTrip(t, reroute.To(target.URL), req)
	<-got

	if req.URL.String() != wantURL {
		t.Errorf("caller's URL is %q after RoundTrip, want %q", req.URL.String(), wantURL)
	}
	if req.Host != wantHost {
		t.Errorf("caller's Host is %q after RoundTrip, want %q", req.Host, wantHost)
	}
	if !maps.EqualFunc(req.Header, wantHeader, slices.Equal[[]string]) {
		t.Errorf("caller's headers are %v after RoundTrip, want %v", req.Header, wantHeader)
	}
}
