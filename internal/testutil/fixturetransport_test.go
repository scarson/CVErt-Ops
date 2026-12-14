// ABOUTME: Tests for the transport behind SeedCorpus's and GoldenPatch's fixture clients.
// ABOUTME: It must drop credentials and refuse any host but loopback, so golden fetches stay local.
package testutil

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestFixtureTransport_DropsAPIKeyHeader(t *testing.T) {
	t.Parallel()
	got := make(chan string, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got <- r.Header.Get("apiKey") //nolint:canonicalheader // the NVD adapter sends this exact name
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(srv.Close)

	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("apiKey", "real-key-from-the-environment") //nolint:canonicalheader // the NVD adapter sends this exact name
	resp, err := fixtureTransport{}.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip to the fixture server: %v", err)
	}
	_ = resp.Body.Close()
	if key := <-got; key != "" {
		t.Errorf("fixture server received apiKey %q; want the header removed", key)
	}
	if req.Header.Get("apiKey") == "" { //nolint:canonicalheader // the NVD adapter sends this exact name
		t.Error("RoundTrip changed the caller's request; it must work on a copy")
	}
}

func TestFixtureTransport_RefusesNonLoopbackHost(t *testing.T) {
	t.Parallel()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://services.nvd.nist.gov/rest/json/cves/2.0", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := fixtureTransport{}.RoundTrip(req)
	if err == nil {
		_ = resp.Body.Close()
		t.Fatal("RoundTrip to a non-loopback host succeeded; want it refused")
	}
	if !strings.Contains(err.Error(), "services.nvd.nist.gov") {
		t.Errorf("error %q does not name the refused host", err)
	}
}
