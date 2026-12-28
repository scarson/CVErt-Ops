// ABOUTME: Tests of one request: path resolution, headers, TLS with a private CA, the bounded body read, raw bytes kept,
// ABOUTME: redirects refused and not followed, no cookies, bodies closed on every path, and transport errors.
package apiclient_test

import (
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/scarson/cvert-ops/internal/apiclient"
)

// newTLSWhoamiServer starts a TLS httptest server on loopback that answers
// every request with whoamiBody.
func newTLSWhoamiServer(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, whoamiBody)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func exec(t *testing.T) *apiclient.Execution {
	t.Helper()
	return apiclient.NewExecution(t.Context(), apiclient.Policy{})
}

func TestRequestPathWithAndWithoutPrefix(t *testing.T) {
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, whoamiBody)
	}))
	t.Cleanup(srv.Close)
	for _, suffix := range []string{"", "/", "/prefix", "/prefix/", "/prefix/api/v1"} {
		c, err := apiclient.New(apiclient.Config{URL: srv.URL + suffix, APIKey: testKey})
		if err != nil {
			t.Fatalf("New(%q): %v", suffix, err)
		}
		if _, err := c.Whoami(exec(t)); err != nil {
			t.Fatalf("Whoami with base %q: %v", suffix, err)
		}
	}
	want := []string{"/api/v1/whoami", "/api/v1/whoami", "/prefix/api/v1/whoami", "/prefix/api/v1/whoami", "/prefix/api/v1/whoami"}
	if strings.Join(paths, " ") != strings.Join(want, " ") {
		t.Fatalf("paths = %v, want %v", paths, want)
	}
}

func TestRequestHeaders(t *testing.T) {
	var got http.Header
	c := inProcessClient(t, roundTripFunc(func(r *http.Request) (*http.Response, error) {
		got = r.Header.Clone()
		return jsonResponse(r, http.StatusOK, whoamiBody), nil
	}))
	if _, err := c.Whoami(exec(t)); err != nil {
		t.Fatal(err)
	}
	if v := got.Get("Authorization"); v != "Bearer "+testKey {
		t.Errorf("Authorization = %q, want the bearer key", v)
	}
	if v := got.Get("User-Agent"); v != "apiclient-test/1" {
		t.Errorf("User-Agent = %q", v)
	}
	if v := got.Get("Accept"); !strings.Contains(v, "application/json") || !strings.Contains(v, "application/problem+json") {
		t.Errorf("Accept = %q", v)
	}
	if v := got.Get("Cookie"); v != "" {
		t.Errorf("Cookie = %q, want none", v)
	}
}

func TestTLSWithPrivateCA(t *testing.T) {
	srv := newTLSWhoamiServer(t)
	path := filepath.Join(t.TempDir(), "ca.pem")
	block := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(path, block, 0o600); err != nil {
		t.Fatal(err)
	}
	trusted, err := apiclient.New(apiclient.Config{URL: srv.URL, APIKey: testKey, CAFile: path})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := trusted.Whoami(exec(t)); err != nil {
		t.Fatalf("whoami with the private CA: %v", err)
	}
	untrusted, err := apiclient.New(apiclient.Config{URL: srv.URL, APIKey: testKey})
	if err != nil {
		t.Fatal(err)
	}
	_, err = untrusted.Whoami(exec(t))
	var te *apiclient.TransportError
	if !errors.As(err, &te) {
		t.Fatalf("whoami without the CA: err = %v, want a *TransportError", err)
	}
}

func TestInProcessRequestsGoToSyntheticOriginOnly(t *testing.T) {
	var hosts []string
	c := inProcessClient(t, roundTripFunc(func(r *http.Request) (*http.Response, error) {
		hosts = append(hosts, r.URL.Scheme+"://"+r.URL.Host)
		return jsonResponse(r, http.StatusOK, whoamiBody), nil
	}))
	if _, err := c.Whoami(exec(t)); err != nil {
		t.Fatalf("Whoami: %v", err)
	}
	if len(hosts) != 1 || hosts[0] != apiclient.InProcessOrigin {
		t.Fatalf("requests went to %v, want one to %s", hosts, apiclient.InProcessOrigin)
	}
}

func TestRedirectRefusedAndNotFollowed(t *testing.T) {
	var followed atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { followed.Add(1) }))
	t.Cleanup(other.Close)
	for _, status := range []int{http.StatusMovedPermanently, http.StatusFound, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Request-Id", "req-redirect")
			http.Redirect(w, r, other.URL+"/api/v1/whoami", status)
		}))
		c, err := apiclient.New(apiclient.Config{URL: srv.URL, APIKey: testKey})
		if err != nil {
			t.Fatal(err)
		}
		_, err = c.Whoami(exec(t))
		srv.Close()
		var re *apiclient.RedirectError
		if !errors.As(err, &re) {
			t.Fatalf("status %d: err = %v, want *RedirectError", status, err)
		}
		if re.Status != status || re.Location != other.URL+"/api/v1/whoami" || re.RequestID != "req-redirect" {
			t.Errorf("status %d: RedirectError = %+v", status, re)
		}
		var p *apiclient.Problem
		if errors.As(err, &p) {
			t.Errorf("status %d: a redirect is also a *Problem", status)
		}
	}
	if n := followed.Load(); n != 0 {
		t.Fatalf("the redirect target received %d requests, want 0", n)
	}
}

func TestNoCookieStoredOrSent(t *testing.T) {
	var cookies []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cookies = append(cookies, r.Header.Get("Cookie"))
		http.SetCookie(w, &http.Cookie{Name: "session", Value: "abc", Path: "/"}) //nolint:gosec // G124: a test server's cookie that the client must ignore

		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, whoamiBody)
	}))
	t.Cleanup(srv.Close)
	c, err := apiclient.New(apiclient.Config{URL: srv.URL, APIKey: testKey})
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := c.Whoami(exec(t)); err != nil {
			t.Fatal(err)
		}
	}
	if len(cookies) != 2 || cookies[0] != "" || cookies[1] != "" {
		t.Fatalf("Cookie headers sent = %q, want none", cookies)
	}
}

// sizedBody yields prefix and then spaces up to n bytes in all, without
// holding n bytes in memory.
type sizedBody struct {
	prefix string
	n      int64
	off    int64
	closed *atomic.Bool
}

func (b *sizedBody) Read(p []byte) (int, error) {
	if b.off >= b.n {
		return 0, io.EOF
	}
	i := 0
	for i < len(p) && b.off < b.n {
		if b.off < int64(len(b.prefix)) {
			p[i] = b.prefix[b.off]
		} else {
			p[i] = ' '
		}
		i++
		b.off++
	}
	return i, nil
}

func (b *sizedBody) Close() error {
	if b.closed != nil {
		b.closed.Store(true)
	}
	return nil
}

func sizedResponse(r *http.Request, status int, prefix string, n int64, closed *atomic.Bool) *http.Response {
	resp := jsonResponse(r, status, "")
	resp.Body = &sizedBody{prefix: prefix, n: n, closed: closed}
	resp.ContentLength = n
	resp.Header.Set("X-Request-Id", "req-big")
	return resp
}

func TestBodyOverLimitIsAnError(t *testing.T) {
	limit := apiclient.MaxResponseBytes
	for _, status := range []int{http.StatusOK, http.StatusTooManyRequests, http.StatusServiceUnavailable, http.StatusBadRequest} {
		var calls atomic.Int32
		c := inProcessClient(t, roundTripFunc(func(r *http.Request) (*http.Response, error) {
			calls.Add(1)
			return sizedResponse(r, status, whoamiBody, limit+1, nil), nil
		}))
		res, err := c.Whoami(exec(t))
		var tl *apiclient.BodyTooLargeError
		if !errors.As(err, &tl) {
			t.Fatalf("status %d: err = %v, want *BodyTooLargeError", status, err)
		}
		if res != nil {
			t.Errorf("status %d: a result came with the over-limit error", status)
		}
		if tl.Status != status || tl.Limit != limit || tl.RequestID != "req-big" || tl.Operation != apiclient.OpWhoami {
			t.Errorf("status %d: BodyTooLargeError = %+v", status, tl)
		}
		var p *apiclient.Problem
		if errors.As(err, &p) {
			t.Errorf("status %d: the over-limit error is also a *Problem", status)
		}
		if n := calls.Load(); n != 1 {
			t.Errorf("status %d: %d requests, want 1", status, n)
		}
	}
}

func TestBodyAtLimitDecodes(t *testing.T) {
	limit := apiclient.MaxResponseBytes
	c := inProcessClient(t, roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return sizedResponse(r, http.StatusOK, whoamiBody, limit, nil), nil
	}))
	res, err := c.Whoami(exec(t))
	if err != nil {
		t.Fatalf("a body of exactly the limit: %v", err)
	}
	if int64(len(res.Raw)) != limit {
		t.Fatalf("raw body has %d bytes, want %d", len(res.Raw), limit)
	}
}

func TestResponseLimits(t *testing.T) {
	if apiclient.MaxResponseBytes != 16<<20 || apiclient.MaxCheckResponseBytes != 64<<20 {
		t.Fatalf("limits = %d, %d; want 16 MiB and 64 MiB", apiclient.MaxResponseBytes, apiclient.MaxCheckResponseBytes)
	}
	if got := apiclient.OpCheckComponents.ResponseLimit(); got != apiclient.MaxCheckResponseBytes {
		t.Errorf("check-components limit = %d", got)
	}
	for _, op := range apiclient.Operations() {
		if op == apiclient.OpCheckComponents {
			continue
		}
		if got := op.ResponseLimit(); got != apiclient.MaxResponseBytes {
			t.Errorf("%s limit = %d, want %d", op, got, apiclient.MaxResponseBytes)
		}
	}
	if n := len(apiclient.Operations()); n != 18 {
		t.Errorf("Operations() has %d entries, want 18", n)
	}
}

func TestRawBytesKept(t *testing.T) {
	body := whoamiBody + "\n"
	c := inProcessClient(t, roundTripFunc(func(r *http.Request) (*http.Response, error) {
		resp := jsonResponse(r, http.StatusOK, body)
		resp.Header.Set("X-Request-Id", "req-1")
		return resp, nil
	}))
	res, err := c.Whoami(exec(t))
	if err != nil {
		t.Fatal(err)
	}
	if string(res.Raw) != body || res.Status != http.StatusOK || res.RequestID != "req-1" {
		t.Fatalf("result = status %d, request %q, raw %q", res.Status, res.RequestID, res.Raw)
	}
	if res.Value.Server.Version != "1.4.2" {
		t.Fatalf("decoded server version = %q", res.Value.Server.Version)
	}
}

func TestSuccessBodyThatDoesNotDecode(t *testing.T) {
	const body = `{"principal": 7}`
	c := inProcessClient(t, roundTripFunc(func(r *http.Request) (*http.Response, error) {
		resp := jsonResponse(r, http.StatusOK, body)
		resp.Header.Set("X-Request-Id", "req-bad")
		return resp, nil
	}))
	_, err := c.Whoami(exec(t))
	var de *apiclient.DecodeError
	if !errors.As(err, &de) {
		t.Fatalf("err = %v, want *DecodeError", err)
	}
	if string(de.RawBody()) != body || de.Status != http.StatusOK || de.RequestID != "req-bad" {
		t.Fatalf("DecodeError = %+v raw %q", de, de.RawBody())
	}
}

func TestBodyClosedOnEveryPath(t *testing.T) {
	cases := map[string]func(r *http.Request, closed *atomic.Bool) *http.Response{
		"success": func(r *http.Request, closed *atomic.Bool) *http.Response {
			return sizedResponse(r, http.StatusOK, whoamiBody, int64(len(whoamiBody)), closed)
		},
		"undecodable": func(r *http.Request, closed *atomic.Bool) *http.Response {
			return sizedResponse(r, http.StatusOK, "{", 1, closed)
		},
		"problem": func(r *http.Request, closed *atomic.Bool) *http.Response {
			return sizedResponse(r, http.StatusNotFound, `{"status":404}`, 14, closed)
		},
		"over limit": func(r *http.Request, closed *atomic.Bool) *http.Response {
			return sizedResponse(r, http.StatusOK, whoamiBody, apiclient.MaxResponseBytes+1, closed)
		},
		"redirect": func(r *http.Request, closed *atomic.Bool) *http.Response {
			resp := sizedResponse(r, http.StatusFound, "", 0, closed)
			resp.Header.Set("Location", "/elsewhere")
			return resp
		},
	}
	for name, respond := range cases {
		var closed atomic.Bool
		c := inProcessClient(t, roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return respond(r, &closed), nil
		}))
		_, _ = c.Whoami(exec(t))
		if !closed.Load() {
			t.Errorf("%s: the response body was not closed", name)
		}
	}
}

func TestRoundTripErrorIsTransportErrorAndNotRetried(t *testing.T) {
	var calls atomic.Int32
	aborted := errors.New("handler aborted")
	c := inProcessClient(t, roundTripFunc(func(*http.Request) (*http.Response, error) {
		calls.Add(1)
		return nil, aborted
	}))
	_, err := c.Whoami(exec(t))
	var te *apiclient.TransportError
	if !errors.As(err, &te) || !errors.Is(err, aborted) {
		t.Fatalf("err = %v, want a *TransportError wrapping the transport's error", err)
	}
	if n := calls.Load(); n != 1 {
		t.Fatalf("%d attempts, want 1", n)
	}
}

func TestMalformedRedirectLocationIsJudgedLikeAnyResponse(t *testing.T) {
	const location = "http://[::1:bad/%zz"
	redirect := func(size int64) *apiclient.Client {
		return inProcessClient(t, roundTripFunc(func(r *http.Request) (*http.Response, error) {
			resp := sizedResponse(r, http.StatusFound, "<html>moved</html>", size, nil)
			resp.Header.Set("Location", location)
			resp.Header.Set("X-Request-Id", "req-loc")
			return resp, nil
		}))
	}

	_, err := redirect(64).Whoami(exec(t))
	var re *apiclient.RedirectError
	if !errors.As(err, &re) {
		t.Fatalf("ordinary body: err = %v, want *RedirectError", err)
	}
	if re.Status != http.StatusFound || re.RequestID != "req-loc" || re.Location != location {
		t.Fatalf("ordinary body: RedirectError = %+v", re)
	}

	_, err = redirect(apiclient.MaxResponseBytes + 1).Whoami(exec(t))
	var tl *apiclient.BodyTooLargeError
	if !errors.As(err, &tl) || tl.Status != http.StatusFound || tl.RequestID != "req-loc" {
		t.Fatalf("oversized body: err = %v, want *BodyTooLargeError for the 302", err)
	}
}
