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

// NewRedHatFixtureClient is NewFixtureClient for the Red Hat adapter, which
// reads two hosts: the Security Data API's, and the one that serves changes.csv.
func NewRedHatFixtureClient(srv *httptest.Server) *http.Client {
	client := NewFixtureClient("https://access.redhat.com", srv)
	client.Transport = NewURLRewriteTransport("https://security.access.redhat.com", srv.URL, client.Transport)
	return client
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

// newFixtureTransport returns a fixtureTransport for srv over its own clone of
// http.DefaultTransport, never http.DefaultTransport itself.
// httptest.Server.Close calls http.DefaultTransport.CloseIdleConnections
// (net/http/httptest/server.go:515 in Go 1.27.5), so in a parallel test binary
// any test's server close reaches every idle connection in the shared pool.
// For a response with no body, (*persistConn).readLoop puts the connection in
// the idle pool (net/http/transport.go:2561) before it hands the response to
// RoundTrip (transport.go:2568). A close landing between the two can make
// RoundTrip fail with "http: CloseIdleConnections called". No other test's
// server close reaches a private clone. A clone's connections all go to srv,
// and they end when srv closes them, which its Close does to every idle
// connection. internal/testutil/reroute's To does the same, for the same reason.
func newFixtureTransport(srv *httptest.Server) fixtureTransport {
	u, err := url.Parse(srv.URL)
	if err != nil {
		panic(fmt.Sprintf("httptest server URL %q: %v", srv.URL, err))
	}
	return fixtureTransport{scheme: u.Scheme, host: u.Host, next: http.DefaultTransport.(*http.Transport).Clone()}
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
