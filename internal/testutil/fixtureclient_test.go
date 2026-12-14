// ABOUTME: Tests of the exported fixture client as another package uses it: rewrite to the
// ABOUTME: fixture server, credentials dropped, and every other destination refused.
package testutil_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/scarson/cvert-ops/internal/testutil"
)

func TestNewFixtureClient_RewritesAndDropsCredentials(t *testing.T) {
	t.Parallel()
	var (
		mu   sync.Mutex
		seen []*http.Request
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Clone(context.Background()))
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	client := testutil.NewFixtureClient("https://services.nvd.nist.gov", srv)

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet,
		"https://services.nvd.nist.gov/rest/json/cves/2.0?startIndex=0", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("apiKey", "synthetic-key")           //nolint:canonicalheader // written as the NVD adapter writes it
	req.Header.Set("Authorization", "Bearer synthetic") //nolint:gosec // G101: a synthetic test value
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("GET through the fixture client: %v", err)
	}
	_ = resp.Body.Close()

	mu.Lock()
	defer mu.Unlock()
	if len(seen) != 1 {
		t.Fatalf("fixture server saw %d requests, want 1", len(seen))
	}
	got := seen[0]
	if got.URL.Path != "/rest/json/cves/2.0" || got.URL.RawQuery != "startIndex=0" {
		t.Errorf("fixture server saw %s?%s, want /rest/json/cves/2.0?startIndex=0", got.URL.Path, got.URL.RawQuery)
	}
	if len(got.Header.Values("apiKey")) != 0 || len(got.Header.Values("Authorization")) != 0 { //nolint:canonicalheader // as above
		t.Errorf("fixture server saw credentials: apiKey %v, Authorization %q", got.Header.Values("apiKey"), got.Header.Get("Authorization")) //nolint:canonicalheader // as above
	}
}

// TestNewFixtureClient_RefusesOtherDestinations sends a request for a second,
// reachable local server: a client that only rewrote and stripped, and passed
// other hosts through, would reach it.
func TestNewFixtureClient_RefusesOtherDestinations(t *testing.T) {
	t.Parallel()
	var fixtureHits, otherHits atomic.Int32
	fixture := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fixtureHits.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer fixture.Close()
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		otherHits.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer other.Close()
	client := testutil.NewFixtureClient("https://services.nvd.nist.gov", fixture)

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, other.URL+"/anything", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	resp, err := client.Do(req)
	if err == nil {
		_ = resp.Body.Close()
	}
	if err == nil || !strings.Contains(err.Error(), "fixture client refused") {
		t.Errorf("request for another host: error %v, want the fixture client's refusal", err)
	}
	if n := otherHits.Load(); n != 0 {
		t.Errorf("the other server received %d requests, want 0", n)
	}
	if n := fixtureHits.Load(); n != 0 {
		t.Errorf("the fixture server received %d requests for another host, want 0", n)
	}
}
