// ABOUTME: Tests reroute's destination without any network: a recorder replaces the transport's
// ABOUTME: next hop, so the host it would dial is observed directly, and a bad target sends nothing.
package reroute

import (
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
)

// recorder saves every request it is given and answers 204 without dialling.
type recorder struct {
	mu   sync.Mutex
	reqs []*http.Request
}

func (r *recorder) RoundTrip(req *http.Request) (*http.Response, error) {
	r.mu.Lock()
	r.reqs = append(r.reqs, req)
	r.mu.Unlock()
	if req.Body != nil {
		_ = req.Body.Close()
	}
	return &http.Response{StatusCode: http.StatusNoContent, Body: http.NoBody, Request: req}, nil
}

// recorded builds a transport with To, as callers do, and replaces only that
// instance's next hop with a recorder.
func recorded(t *testing.T, serverURL string) (http.RoundTripper, *recorder) {
	t.Helper()
	rt := To(serverURL)
	tr, ok := rt.(*transport)
	if !ok {
		t.Fatalf("To returned %T, want *transport", rt)
	}
	rec := &recorder{}
	tr.next = rec
	return rt, rec
}

func TestTo_NeverDialsTheOriginalHost(t *testing.T) {
	t.Parallel()
	const target = "http://127.0.0.1:41234"
	tests := []struct {
		name     string
		original string
		host     string // a Host set separately on the request, if any
		wantHost string // the Host the next hop must see
	}{
		{"https upstream with a query", "https://services.nvd.nist.gov/rest/json/cves/2.0?startIndex=0", "", "services.nvd.nist.gov"},
		{"http upstream", "http://www.cisa.gov/feed.json", "", "www.cisa.gov"},
		{"archive download", "https://github.com/CVEProject/cvelistV5/archive/refs/heads/main.zip", "", "github.com"},
		{"Host set separately", "https://services.nvd.nist.gov/x", "other.example", "other.example"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			rt, rec := recorded(t, target)
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, tt.original, nil)
			if err != nil {
				t.Fatal(err)
			}
			if tt.host != "" {
				req.Host = tt.host
			}
			resp, err := rt.RoundTrip(req)
			if err != nil {
				t.Fatalf("RoundTrip: %v", err)
			}
			_ = resp.Body.Close()

			if len(rec.reqs) != 1 {
				t.Fatalf("next hop received %d requests, want exactly 1", len(rec.reqs))
			}
			sent := rec.reqs[0]
			if sent.URL.Scheme != "http" || sent.URL.Host != "127.0.0.1:41234" {
				t.Errorf("next hop would dial %s://%s, want the target http://127.0.0.1:41234", sent.URL.Scheme, sent.URL.Host)
			}
			if sent.URL.Path != req.URL.Path || sent.URL.RawQuery != req.URL.RawQuery {
				t.Errorf("next hop got %q?%q, want the original's %q?%q", sent.URL.Path, sent.URL.RawQuery, req.URL.Path, req.URL.RawQuery)
			}
			if sent.Host != tt.wantHost {
				t.Errorf("next hop got Host %q, want %q", sent.Host, tt.wantHost)
			}
		})
	}
}

// trackingBody records whether it was closed.
type trackingBody struct {
	io.Reader
	closed bool
}

func (b *trackingBody) Close() error {
	b.closed = true
	return nil
}

func TestTo_BadTargetSendsNothingAndClosesTheBody(t *testing.T) {
	t.Parallel()
	for _, target := range []string{
		"http://[::1",      // does not parse
		"http:///path",     // no host
		"//127.0.0.1:1234", // no scheme
	} {
		t.Run(target, func(t *testing.T) {
			t.Parallel()
			rt, rec := recorded(t, target)
			body := &trackingBody{Reader: strings.NewReader("payload")}
			req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://services.nvd.nist.gov/x", body)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := rt.RoundTrip(req)
			if err == nil {
				_ = resp.Body.Close()
				t.Fatal("RoundTrip succeeded with a bad target, want an error")
			}
			if len(rec.reqs) != 0 {
				t.Errorf("next hop received %d requests, want none", len(rec.reqs))
			}
			if !body.closed {
				t.Error("the request body was not closed; a RoundTripper must close it even on error")
			}
		})
	}
}
