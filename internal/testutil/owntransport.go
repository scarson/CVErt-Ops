// ABOUTME: An HTTP transport that belongs to one test, for clients that send to httptest servers.
// ABOUTME: Another test's httptest.Server.Close cannot reach its connections, as it can http.DefaultTransport's.
package testutil

import (
	"net/http"
	"testing"
)

// NewOwnTransport returns a clone of http.DefaultTransport for one test, whose idle
// connections are closed when the test ends. A parallel test's client needs it, or its
// server's Client(), when an answer can have no body: http.DefaultTransport, which a nil
// Transport and http.DefaultClient mean too, is shared with every other test in the
// binary, and each httptest.Server.Close closes its idle connections. The comment on
// newFixtureTransport says how that makes the request fail.
func NewOwnTransport(tb testing.TB) *http.Transport {
	tb.Helper()
	transport := http.DefaultTransport.(*http.Transport).Clone()
	tb.Cleanup(transport.CloseIdleConnections)
	return transport
}
