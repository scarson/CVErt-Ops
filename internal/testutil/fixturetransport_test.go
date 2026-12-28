// ABOUTME: Tests for the transport behind SeedCorpus's and GoldenPatch's fixture clients.
// ABOUTME: It must drop credentials and send only to its own fixture server, so golden fetches stay local.
package testutil

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// credentialHeaders are the headers adapters fill from the environment: the NVD
// adapter's API key and the GHSA adapter's bearer token.
var credentialHeaders = []string{"apiKey", "Authorization"}

func TestFixtureTransport_DropsCredentialHeaders(t *testing.T) {
	t.Parallel()
	got := make(chan http.Header, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got <- r.Header.Clone()
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(srv.Close)

	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL+"/page", nil)
	if err != nil {
		t.Fatal(err)
	}
	const secret = "secret-from-the-environment"
	for _, h := range credentialHeaders {
		req.Header.Set(h, secret)
	}
	resp, err := newFixtureTransport(srv).RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip to the fixture server: %v", err)
	}
	_ = resp.Body.Close()

	received := <-got
	for _, h := range credentialHeaders {
		if v := received.Get(h); v != "" {
			t.Errorf("fixture server received %s %q; want the header removed", h, v)
		}
		// The caller's request keeps exactly the value it set: a transport that
		// changed the caller's header, not only one that removed it, fails.
		if vs := req.Header.Values(h); len(vs) != 1 || vs[0] != secret {
			t.Errorf("caller's request has %s %q after RoundTrip; want exactly [%q]: it must work on a copy", h, vs, secret)
		}
	}
}

// recordingTransport counts the requests that reach it and answers none of them.
type recordingTransport struct{ calls int }

func (r *recordingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	r.calls++
	return nil, errors.New("recordingTransport: no request should reach the network")
}

func TestFixtureTransport_RefusesEveryOtherDestination(t *testing.T) {
	t.Parallel()
	const fixtureHost = "127.0.0.1:41000"
	for _, target := range []string{
		"https://services.nvd.nist.gov/rest/json/cves/2.0", // the real upstream
		"http://127.0.0.1:41001/page",                      // another loopback port
		"http://localhost:41000/page",                      // the same port by name
		"http://[::1]:41000/page",                          // the same port over IPv6
		"https://127.0.0.1:41000/page",                     // another scheme
	} {
		t.Run(target, func(t *testing.T) {
			t.Parallel()
			next := &recordingTransport{}
			tr := fixtureTransport{scheme: "http", host: fixtureHost, next: next}
			req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, target, nil)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := tr.RoundTrip(req)
			if err == nil {
				_ = resp.Body.Close()
				t.Fatalf("RoundTrip to %s succeeded; want it refused", target)
			}
			if !strings.Contains(err.Error(), "fixture client refused") {
				t.Errorf("error %q is not the guard's refusal", err)
			}
			if next.calls != 0 {
				t.Errorf("%d requests reached the underlying transport; want 0", next.calls)
			}
		})
	}
}
