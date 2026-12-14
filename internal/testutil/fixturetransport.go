// ABOUTME: The HTTP client that feed adapters fetch golden fixtures through, in testutil and in golden tests.
// ABOUTME: It sends only to its own fixture server and drops the credentials adapters read from the environment.
package testutil

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
)

// NewFixtureClient returns a client for an adapter whose requests to originalBase
// are served by srv instead. It refuses every other destination and removes the
// apiKey and Authorization headers adapters add from the environment, so a golden
// test neither reaches a real upstream nor sends a real credential.
// SeedCorpus, GoldenPatch and golden tests in other packages use it.
func NewFixtureClient(originalBase string, srv *httptest.Server) *http.Client {
	return &http.Client{Transport: NewURLRewriteTransport(originalBase, srv.URL, newFixtureTransport(srv))}
}

// fixtureTransport sends requests to one fixture server and refuses every other
// destination: URLRewriteTransport passes a URL it does not match through unchanged,
// and such a request must fail rather than reach a real upstream. Adapters read
// credentials from the environment (the NVD adapter sends NVD_API_KEY in an apiKey
// header, the GHSA adapter GITHUB_GHSA_TOKEN as a bearer token), so it also removes
// those headers before a request leaves the process.
type fixtureTransport struct {
	scheme string // the fixture server's scheme
	host   string // the fixture server's host and port
	next   http.RoundTripper
}

// newFixtureTransport returns a fixtureTransport for srv over http.DefaultTransport.
func newFixtureTransport(srv *httptest.Server) fixtureTransport {
	u, err := url.Parse(srv.URL)
	if err != nil {
		panic(fmt.Sprintf("httptest server URL %q: %v", srv.URL, err))
	}
	return fixtureTransport{scheme: u.Scheme, host: u.Host, next: http.DefaultTransport}
}

func (t fixtureTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Scheme != t.scheme || req.URL.Host != t.host {
		return nil, fmt.Errorf("fixture client refused request to %s://%s: only the fixture server %s://%s is allowed",
			req.URL.Scheme, req.URL.Host, t.scheme, t.host)
	}
	req = req.Clone(req.Context())
	req.Header.Del("apiKey")
	req.Header.Del("Authorization")
	return t.next.RoundTrip(req)
}
