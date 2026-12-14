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
// are served by srv, a local fixture server, instead. It refuses every other
// destination, so a golden test cannot reach a real upstream. It removes two
// headers, apiKey (the NVD adapter's NVD_API_KEY) and Authorization (the GHSA
// adapter's GITHUB_GHSA_TOKEN); a credential sent in any other header, such as a
// generic adapter's configured header, still reaches srv.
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
