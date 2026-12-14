// ABOUTME: An HTTP transport for tests that sends every request to one local server, keeping its
// ABOUTME: path, query, headers and Host. Standard library only, so adapters' in-package tests can import it.

// Package reroute sends every HTTP request to one local test server.
//
// It imports nothing from this repository: internal/testutil imports the feed
// adapters, so an adapter's in-package test cannot import testutil, and needs
// this package instead. Unlike testutil.NewFixtureClient it keeps credential
// headers, and unlike testutil.NewURLRewriteTransport it sends every request,
// whatever its host, to the one server.
package reroute

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
)

// transport is the http.RoundTripper To returns.
type transport struct {
	scheme, host string
	err          error
	next         http.RoundTripper
}

// To returns a transport that sends every request to the server at serverURL,
// an httptest.Server's URL, whatever host the request names. The path, query
// and every header are kept, and so is the Host header, which still names the
// original upstream. It works on a copy: the caller's request is unchanged.
// If serverURL does not parse, or has no scheme or no host, every round trip
// returns that error and sends nothing.
func To(serverURL string) http.RoundTripper {
	t := &transport{next: http.DefaultTransport}
	u, err := url.Parse(serverURL)
	switch {
	case err != nil:
		t.err = fmt.Errorf("reroute: target %q: %w", serverURL, err)
	case u.Scheme == "" || u.Host == "":
		t.err = fmt.Errorf("reroute: target %q: %w", serverURL, errNotAbsolute)
	default:
		t.scheme, t.host = u.Scheme, u.Host
	}
	return t
}

var errNotAbsolute = errors.New("needs a scheme and a host")

// RoundTrip sends a copy of req to the target server.
func (t *transport) RoundTrip(req *http.Request) (*http.Response, error) {
	if t.err != nil {
		// A RoundTripper must close the body even when it fails.
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, t.err
	}
	// Clone copies the URL and headers, so the caller's request is unchanged.
	// It shares the body, which next closes.
	clone := req.Clone(req.Context())
	clone.URL.Scheme = t.scheme
	clone.URL.Host = t.host
	return t.next.RoundTrip(clone)
}
