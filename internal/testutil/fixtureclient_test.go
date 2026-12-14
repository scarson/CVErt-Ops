// ABOUTME: Tests of the exported fixture client as another package uses it: rewrite to the
// ABOUTME: fixture server, credentials dropped, and every other destination refused.
package testutil_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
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
	if len(got.Header.Values("apiKey")) != 0 || got.Header.Get("Authorization") != "" { //nolint:canonicalheader // as above
		t.Errorf("fixture server saw credentials: apiKey %v, Authorization %q", got.Header.Values("apiKey"), got.Header.Get("Authorization")) //nolint:canonicalheader // as above
	}
}

func TestNewFixtureClient_RefusesOtherDestinations(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Error("the fixture server was reached by a request for another host")
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	client := testutil.NewFixtureClient("https://services.nvd.nist.gov", srv)

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://example.invalid/anything", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	if resp, err := client.Do(req); err == nil {
		_ = resp.Body.Close()
		t.Fatal("the fixture client sent a request to another host, want it refused")
	}
}
