// ABOUTME: Tests for outbound webhook delivery: HMAC signing, body discard, redirect rejection.
package notify_test

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/scarson/cvert-ops/internal/notify"
	"github.com/scarson/cvert-ops/internal/store"
)

// TestPlainHTTPClient_SurvivesCloseOfAnotherTestsServer closes http.DefaultTransport's
// idle connections, as every httptest.Server.Close does, from a PutIdleConn trace hook.
// net/http calls that hook after it pools the connection of an answer with no body and
// before it hands the answer to the caller, so the close lands in that gap on every send.
// Through http.DefaultTransport some of the sends fail with "http: CloseIdleConnections
// called".
//
// It is not parallel: its closes could hit a parallel test that uses the default transport.
func TestPlainHTTPClient_SurvivesCloseOfAnotherTestsServer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK) // no body, so the connection is pooled before the answer is returned
	}))
	t.Cleanup(srv.Close)
	var pooled atomic.Int32
	ctx := httptrace.WithClientTrace(t.Context(), &httptrace.ClientTrace{PutIdleConn: func(err error) {
		if err == nil {
			pooled.Add(1)
			http.DefaultTransport.(*http.Transport).CloseIdleConnections()
		}
	}})
	client := plainHTTPClient(t)

	const n = 2000
	for i := range n {
		if err := notify.Send(ctx, client, notify.WebhookConfig{URL: srv.URL}, []byte(`{}`)); err != nil {
			t.Fatalf("send %d of %d: %v", i+1, n, err)
		}
	}
	// Every connection must have been pooled, or the closes did not land in the gap.
	if got := pooled.Load(); got != n {
		t.Fatalf("PutIdleConn reported %d pooled connections in %d sends", got, n)
	}
}

func TestSend_HMACHeadersCorrect(t *testing.T) {
	var gotTS, gotSig string
	var gotBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotTS = r.Header.Get("X-CVErt-Timestamp")
		gotSig = r.Header.Get("X-CVErtOps-Signature")
		gotBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	payload := []byte(`[{"cve_id":"CVE-2024-1234","severity":"CRITICAL"}]`)
	secret := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" // 64 hex chars = 32 bytes

	err := notify.Send(context.Background(), plainHTTPClient(t), notify.WebhookConfig{
		URL:           srv.URL,
		SigningSecret: secret,
	}, payload)
	require.NoError(t, err)

	require.NotEmpty(t, gotTS)
	assertTimestampAndSignature(t, secret, gotTS, gotBody, gotSig)
}

func TestSend_Non2xxReturnsError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	err := notify.Send(context.Background(), plainHTTPClient(t), notify.WebhookConfig{
		URL: srv.URL, SigningSecret: "x",
	}, []byte(`[]`))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "500")
}

// TestSend_RetryAfter checks the wait a receiver's 429 asks for: Retry-After as
// delta-seconds or an HTTP-date, and nothing when the header is absent, unparseable,
// negative or on another status.
func TestSend_RetryAfter(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		status     int
		retryAfter func() string // header value; empty means no header
		wantMin    time.Duration
		wantMax    time.Duration
	}{
		{name: "seconds", status: http.StatusTooManyRequests, retryAfter: func() string { return "120" }, wantMin: 120 * time.Second, wantMax: 120 * time.Second},
		{name: "zero seconds", status: http.StatusTooManyRequests, retryAfter: func() string { return "0" }},
		{
			name:   "HTTP-date",
			status: http.StatusTooManyRequests,
			retryAfter: func() string {
				return time.Now().Add(90 * time.Second).UTC().Format(http.TimeFormat)
			},
			// The date has whole seconds and is read a moment after it is written, on a
			// wall clock that can step by about a second either way in between
			// (TestParseRetryAfter checks the value exactly against a fixed now).
			wantMin: 83 * time.Second,
			wantMax: 92 * time.Second,
		},
		{name: "HTTP-date passed", status: http.StatusTooManyRequests, retryAfter: func() string {
			return time.Now().Add(-time.Hour).UTC().Format(http.TimeFormat)
		}},
		{name: "absent", status: http.StatusTooManyRequests, retryAfter: func() string { return "" }},
		{name: "garbage", status: http.StatusTooManyRequests, retryAfter: func() string { return "soon" }},
		{name: "negative", status: http.StatusTooManyRequests, retryAfter: func() string { return "-5" }},
		{name: "fraction", status: http.StatusTooManyRequests, retryAfter: func() string { return "1.5" }},
		// A wait too long to hold in seconds as an int32 is cut to that; it is far
		// beyond the one-hour limit either way.
		{name: "huge", status: http.StatusTooManyRequests, retryAfter: func() string { return "99999999999999999999999" }, wantMin: math.MaxInt32 * time.Second, wantMax: math.MaxInt32 * time.Second},
		{name: "other status", status: http.StatusServiceUnavailable, retryAfter: func() string { return "120" }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			header := tc.retryAfter()
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if header != "" {
					w.Header().Set("Retry-After", header)
				}
				w.WriteHeader(tc.status)
			}))
			defer srv.Close()

			err := notify.Send(context.Background(), plainHTTPClient(t), notify.WebhookConfig{URL: srv.URL}, []byte(`{}`))
			statusErr, ok := errors.AsType[*notify.StatusError](err)
			require.True(t, ok, "error %v must be a *notify.StatusError", err)
			assert.Equal(t, tc.status, statusErr.StatusCode)
			assert.GreaterOrEqual(t, statusErr.RetryAfter, tc.wantMin)
			assert.LessOrEqual(t, statusErr.RetryAfter, tc.wantMax)
		})
	}
}

func TestSend_DeniedHeaderStripped(t *testing.T) {
	var gotContentType, gotTS, gotSig string
	var gotBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotContentType = r.Header.Get("Content-Type")
		gotTS = r.Header.Get("X-CVErt-Timestamp")
		gotSig = r.Header.Get("X-CVErtOps-Signature")
		gotBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	secret := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	payload := []byte(`[]`)
	err := notify.Send(context.Background(), plainHTTPClient(t), notify.WebhookConfig{
		URL:           srv.URL,
		SigningSecret: secret,
		CustomHeaders: map[string]string{
			"Content-Type":         "text/plain",    // denylist: must stay application/json
			"X-CVErt-Timestamp":    "0",             // denylist: must be real timestamp
			"X-CVErtOps-Signature": "sha256=forged", // denylist: must be real HMAC
		},
	}, payload)
	// The receiver's headers are what this test checks, so the send must have reached it.
	require.NoError(t, err)

	// Denied headers must not override Send's computed values.
	assert.Equal(t, "application/json", gotContentType)
	assertTimestampAndSignature(t, secret, gotTS, gotBody, gotSig)
}

// assertTimestampAndSignature checks the headers Send computes: ts is the current Unix
// time, and sig is the HMAC-SHA256 of ts, ".", and body under secret.
func assertTimestampAndSignature(t *testing.T, secret, ts string, body []byte, sig string) {
	t.Helper()
	tsInt, err := strconv.ParseInt(ts, 10, 64)
	require.NoErrorf(t, err, "timestamp %q", ts)
	assert.InDelta(t, time.Now().Unix(), tsInt, 5)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(ts + "." + string(body)))
	assert.Equal(t, "sha256="+hex.EncodeToString(mac.Sum(nil)), sig)
}

func TestSend_SecondarySignatureEmittedWhenSet(t *testing.T) {
	var gotPrimary, gotSecondary, gotTS string
	var gotBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPrimary = r.Header.Get("X-CVErtOps-Signature")
		gotSecondary = r.Header.Get("X-CVErtOps-Signature-Secondary")
		gotTS = r.Header.Get("X-CVErt-Timestamp")
		gotBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	primary := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	secondary := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	payload := []byte(`{"cve_id":"CVE-2024-9999"}`)

	err := notify.Send(context.Background(), plainHTTPClient(t), notify.WebhookConfig{
		URL:                    srv.URL,
		SigningSecret:          primary,
		SigningSecretSecondary: secondary,
	}, payload)
	require.NoError(t, err)

	// Primary signature must be valid.
	mac1 := hmac.New(sha256.New, []byte(primary))
	mac1.Write([]byte(gotTS + "." + string(gotBody)))
	assert.Equal(t, "sha256="+hex.EncodeToString(mac1.Sum(nil)), gotPrimary)

	// Secondary signature must be valid with the secondary secret.
	mac2 := hmac.New(sha256.New, []byte(secondary))
	mac2.Write([]byte(gotTS + "." + string(gotBody)))
	assert.Equal(t, "sha256="+hex.EncodeToString(mac2.Sum(nil)), gotSecondary)

	// Different secrets → different signatures.
	assert.NotEqual(t, gotPrimary, gotSecondary)
}

func TestSend_SecondarySignatureAbsentWhenNotSet(t *testing.T) {
	var gotSecondary []string
	var gotPrimary string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Values, not Get: Get reads a header sent with an empty value as absent.
		gotSecondary = r.Header.Values("X-CVErtOps-Signature-Secondary")
		gotPrimary = r.Header.Get("X-CVErtOps-Signature")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	err := notify.Send(context.Background(), plainHTTPClient(t), notify.WebhookConfig{
		URL:           srv.URL,
		SigningSecret: "x",
	}, []byte(`[]`))
	// A failed send would also leave the header empty, so the send must have succeeded.
	require.NoError(t, err)

	assert.True(t, strings.HasPrefix(gotPrimary, "sha256="), "the request must carry its primary signature")
	assert.Empty(t, gotSecondary, "secondary signature header must be absent when SigningSecretSecondary is empty")
}

func TestSend_DeniedHeaderMixedCase(t *testing.T) {
	var gotContentType, gotCustom, gotHost, gotTS, gotSig string
	var gotTransferEncoding []string
	var gotBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotContentType = r.Header.Get("Content-Type")
		gotCustom = r.Header.Get("X-Custom")
		gotHost = r.Host
		gotTransferEncoding = r.TransferEncoding
		gotTS = r.Header.Get("X-CVErt-Timestamp")
		gotSig = r.Header.Get("X-CVErtOps-Signature")
		gotBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	err := notify.Send(context.Background(), plainHTTPClient(t), notify.WebhookConfig{
		URL:           srv.URL,
		SigningSecret: "x",
		CustomHeaders: map[string]string{
			"CONTENT-TYPE":      "text/plain",
			"HoSt":              "evil.com",
			"Transfer-ENCODING": "chunked",
			"X-CVERT-TIMESTAMP": "0",
			"X-Custom":          "allowed",
		},
	}, []byte(`[]`))
	require.NoError(t, err)

	// Mixed-case custom headers must leave the receiver's content type, host, transfer
	// encoding and computed signatures intact.
	assert.Equal(t, "application/json", gotContentType)
	assert.Equal(t, strings.TrimPrefix(srv.URL, "http://"), gotHost, "Host must be the webhook URL's")
	assert.Empty(t, gotTransferEncoding, "Transfer-Encoding must not be chunked")
	assertTimestampAndSignature(t, "x", gotTS, gotBody, gotSig)
	// Allowed headers must pass through.
	assert.Equal(t, "allowed", gotCustom)
}

func TestSend_NetworkError(t *testing.T) {
	// Point at a port that's not listening.
	err := notify.Send(context.Background(), plainHTTPClient(t), notify.WebhookConfig{
		URL: "http://127.0.0.1:1", SigningSecret: "x",
	}, []byte(`[]`))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "webhook POST")
}

// closedPort returns a loopback port that nothing listens on for the whole test run:
// port 1. Tests bind servers to port 0, and neither Linux (32768-60999 by default) nor
// Windows (49152 and up) gives port 1 to a port-0 bind, so no parallel test's server
// can be given it. A port freed by closing a listener can be given to another test's
// server before the dial, which then succeeds. The helper assumes that nothing on the
// test host listens on port 1 on purpose; TestClosedPort_RefusesDials checks that.
func closedPort(t *testing.T) string {
	t.Helper()
	return "1"
}

// TestClosedPort_RefusesDials checks closedPort's port on the host the tests run on:
// nothing listens on it, so a dial is refused. A dial that times out instead (packets
// dropped, not refused) fails the test, because the callers rely on a prompt refusal.
func TestClosedPort_RefusesDials(t *testing.T) {
	t.Parallel()
	addr := "127.0.0.1:" + closedPort(t)
	conn, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(context.Background(), "tcp", addr)
	if err == nil {
		_ = conn.Close()
		t.Fatalf("dial %s succeeded, want it refused", addr)
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		t.Errorf("dial %s timed out, want it refused: %v", addr, err)
	}
}

// TestSend_ErrorHidesURLPath checks that an error from Send names the webhook URL only
// by scheme and host: a Slack incoming-webhook URL's path is its credential, and the
// error reaches last_error and the logs.
func TestSend_ErrorHidesURLPath(t *testing.T) {
	t.Parallel()
	const secretPath = "/services/T0000/B0000/xoxSecretToken"
	port := closedPort(t)
	tests := []struct {
		name     string
		url      string
		wantText string
	}{
		{name: "dial refused", url: "http://127.0.0.1:" + port + secretPath + "?token=xoxSecretToken", wantText: "http://127.0.0.1:" + port + "/***"},
		{name: "unresolvable host", url: "http://hooks.invalid" + secretPath, wantText: "http://hooks.invalid/***"},
		// A URL that does not parse is withheld whole.
		{name: "malformed", url: "http://hooks.example.com" + secretPath + "\x7f", wantText: notify.RedactedValue},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := notify.Send(context.Background(), plainHTTPClient(t), notify.WebhookConfig{URL: tc.url}, []byte(`[]`))
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.wantText)
			assert.NotContains(t, err.Error(), "xoxSecretToken")
			assert.NotContains(t, err.Error(), "/services/")
		})
	}
}

// malformedLocations are Location values that do not parse and repeat the request's
// path and query, as a receiver echoing the request might, by name: an absolute URL,
// and a reference relative to the request's path, which has no leading slash.
var malformedLocations = map[string]func(r *http.Request) string{
	"absolute": func(r *http.Request) string { return "http://x/%zz" + r.URL.RequestURI() },
	"relative": func(r *http.Request) string {
		location := strings.TrimPrefix(r.URL.EscapedPath(), "/") + "%zz"
		if r.URL.RawQuery != "" {
			location += "?" + r.URL.RawQuery
		}
		return location
	},
}

// malformedLocationDiagnostic is the text Send's error gives for a redirect whose
// Location does not parse, in place of Go's, which quotes the Location.
const malformedLocationDiagnostic = "receiver answered a redirect with a malformed Location header"

// redirectEchoingPath returns a receiver that answers every request 302 with the
// Location that location gives for it.
func redirectEchoingPath(t *testing.T, location func(r *http.Request) string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", location(r))
		w.WriteHeader(http.StatusFound)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// TestSend_MalformedRedirectLocationHidesURLPath checks that a 3xx answer whose Location
// does not parse, and repeats the webhook URL's path, gives a fixed diagnostic with no
// part of the Location: Go's client quotes the Location in its error before any
// redirect policy runs.
func TestSend_MalformedRedirectLocationHidesURLPath(t *testing.T) {
	t.Parallel()
	for name, location := range malformedLocations {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			srv := redirectEchoingPath(t, location)
			for _, suffix := range []string{"/services/T0/B0/secret", "/services/T0/B0/secret?token=querysecret"} {
				err := notify.Send(context.Background(), plainHTTPClient(t), notify.WebhookConfig{URL: srv.URL + suffix}, []byte(`[]`))
				require.Error(t, err)
				assert.Equal(t, `webhook POST: Post "`+srv.URL+`/***": `+malformedLocationDiagnostic, err.Error())
				for _, leaked := range []string{"secret", "services/", "%zz"} {
					assert.NotContains(t, err.Error(), leaked)
				}
				var urlErr *url.Error
				assert.True(t, errors.As(err, &urlErr), "error %v is not a *url.Error", err)
			}
		})
	}
}

// TestSend_TimeoutKeepsItsType checks that hiding the URL in a timeout's error leaves it
// reporting a timeout.
func TestSend_TimeoutKeepsItsType(t *testing.T) {
	t.Parallel()
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(release) })

	client := plainHTTPClient(t)
	client.Timeout = 50 * time.Millisecond
	err := notify.Send(context.Background(), client, notify.WebhookConfig{URL: srv.URL + "/services/T0/B0/secret"}, []byte(`[]`))
	var urlErr *url.Error
	require.True(t, errors.As(err, &urlErr), "error %v is not a *url.Error", err)
	assert.True(t, urlErr.Timeout(), "error %v does not report a timeout", err)
	assert.NotContains(t, err.Error(), "secret")
}

func TestRedactURL(t *testing.T) {
	t.Parallel()
	tests := []struct{ raw, want string }{
		{"https://hooks.slack.com/services/T0/B0/secret", "https://hooks.slack.com/***"},
		{"https://user:pass@example.com:8443/hook?token=x#frag", "https://example.com:8443/***"},
		{"://not-a-url", notify.RedactedValue},
	}
	for _, tc := range tests {
		t.Run(tc.raw, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, notify.RedactURL(tc.raw), "RedactURL(%q)", tc.raw)
		})
	}
}

func TestErrorForOrg(t *testing.T) {
	assert.NoError(t, notify.ErrorForOrg(nil))

	// A receiver's answer is the org's own endpoint talking, so it is shown.
	status := &notify.StatusError{StatusCode: http.StatusInternalServerError}
	assert.Equal(t, status, notify.ErrorForOrg(status))
	wrapped := fmt.Errorf("deliver: %w", status)
	assert.Equal(t, wrapped, notify.ErrorForOrg(wrapped))

	// A failure before any answer can name the address a host name resolved to.
	dialErr := notify.Send(context.Background(), plainHTTPClient(t), notify.WebhookConfig{
		URL: "http://127.0.0.1:1", SigningSecret: "x",
	}, []byte(`[]`))
	require.Error(t, dialErr)
	assert.Equal(t, notify.ErrCauseWithheld, notify.ErrorForOrg(dialErr))
	assert.NotContains(t, notify.ErrCauseWithheld.Error(), "127.0.0.1")
}

func TestSend_ContextCancellation(t *testing.T) {
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusOK)
	}))

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // Cancel before the send: it must fail without reaching the server.

	err := notify.Send(ctx, plainHTTPClient(t), notify.WebhookConfig{
		URL: srv.URL, SigningSecret: "x",
	}, []byte(`[]`))
	// Close waits for any request still in its handler, so the count below is final.
	srv.Close()
	require.ErrorIs(t, err, context.Canceled)
	assert.Zero(t, requests.Load(), "a cancelled send must not reach the server")
}

func TestSend_EmptySecret_NoSignatureHeaders(t *testing.T) {
	var capturedHeaders http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedHeaders = r.Header.Clone()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	err := notify.Send(context.Background(), plainHTTPClient(t), notify.WebhookConfig{
		URL:           srv.URL,
		SigningSecret: "",
	}, []byte(`{"test":true}`))
	require.NoError(t, err)

	// Signature headers must NOT be present when secret is empty.
	assert.Empty(t, capturedHeaders.Get("X-CVErtOps-Signature"), "signature header should be absent with empty secret")
	assert.Empty(t, capturedHeaders.Get("X-CVErt-Timestamp"), "timestamp header should be absent with empty secret")
}

func TestSend_NonEmptySecret_SignatureHeadersPresent(t *testing.T) {
	var capturedHeaders http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedHeaders = r.Header.Clone()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	secret := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	err := notify.Send(context.Background(), plainHTTPClient(t), notify.WebhookConfig{
		URL:           srv.URL,
		SigningSecret: secret,
	}, []byte(`{"test":true}`))
	require.NoError(t, err)

	// Signature headers MUST be present when secret is non-empty.
	assert.NotEmpty(t, capturedHeaders.Get("X-CVErtOps-Signature"), "signature header should be present with non-empty secret")
	assert.NotEmpty(t, capturedHeaders.Get("X-CVErt-Timestamp"), "timestamp header should be present with non-empty secret")
	assert.True(t, strings.HasPrefix(capturedHeaders.Get("X-CVErtOps-Signature"), "sha256="), "signature must have sha256= prefix")
}

func TestBuildSafeClient_BlocksPrivateIPs(t *testing.T) {
	// Start a local httptest server (binds to 127.0.0.1).
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	client, err := notify.BuildSafeClient(notify.PrivateDestinations{})
	require.NoError(t, err)
	require.NotNil(t, client)

	// safeurl must block requests to 127.0.0.1 (private IP).
	sendErr := notify.Send(context.Background(), client, notify.WebhookConfig{
		URL: srv.URL, SigningSecret: "x",
	}, []byte(`[]`))
	require.Error(t, sendErr, "safeurl client must block requests to private IPs")
}

func TestBuildSafeClient_ReturnsValidClient(t *testing.T) {
	client, err := notify.BuildSafeClient(notify.PrivateDestinations{})
	require.NoError(t, err)
	require.NotNil(t, client)
	assert.Equal(t, 10*time.Second, client.Timeout)

	// Redirect policy must reject redirects (returns ErrUseLastResponse).
	require.NotNil(t, client.CheckRedirect, "redirect policy must be set")
	redirectErr := client.CheckRedirect(nil, nil)
	assert.Equal(t, http.ErrUseLastResponse, redirectErr, "redirect policy must return ErrUseLastResponse")

	// MaxConnsPerHost must be capped at 50 to prevent ephemeral port exhaustion.
	transport, ok := client.Transport.(*http.Transport)
	require.Truef(t, ok, "client transport is %T, want *http.Transport", client.Transport)
	assert.Equal(t, 50, transport.MaxConnsPerHost, "MaxConnsPerHost must be 50")
}

func TestSend_RedirectRejected(t *testing.T) {
	inner := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer inner.Close()

	outer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, inner.URL, http.StatusFound)
	}))
	defer outer.Close()

	client := &http.Client{
		Timeout: 2 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	err := notify.Send(context.Background(), client, notify.WebhookConfig{
		URL: outer.URL, SigningSecret: "x",
	}, []byte(`[]`))
	// Non-2xx (302) → error
	require.Error(t, err)
	assert.Contains(t, err.Error(), "302")
}

func TestChannelWebhookConfig_CustomHeadersReachReceiver(t *testing.T) {
	// Receiver behaves like ntfy with token auth: 401 without the bearer token.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tk_test" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	channel := func(config string) *store.NotificationChannelForDeliveryRow {
		return deliveryRow(t, config)
	}

	withCustomHeaders := channel(`{"url":"` + srv.URL + `","custom_headers":{"Authorization":"Bearer tk_test"}}`)
	cfg, err := notify.ChannelWebhookConfig(withCustomHeaders, notify.SecretKeys, discardLog)
	require.NoError(t, err)
	err = notify.Send(context.Background(), plainHTTPClient(t), cfg, []byte(`[]`))
	require.NoError(t, err, "header set in custom_headers must reach the receiver")

	// Only custom_headers is applied to deliveries; a config with any other key is refused.
	withOtherKey := channel(`{"url":"` + srv.URL + `","headers":{"Authorization":"Bearer tk_test"}}`)
	_, err = notify.ChannelWebhookConfig(withOtherKey, notify.SecretKeys, discardLog)
	require.Error(t, err)
	semErr, ok := errors.AsType[*jsonv2.SemanticError](err)
	require.True(t, ok, "error %v must wrap *jsonv2.SemanticError", err)
	assert.ErrorIs(t, semErr.Err, jsonv2.ErrUnknownName)
	assert.Equal(t, jsontext.Pointer("/headers"), semErr.JSONPointer)
}

// TestChannelWebhookConfig_RefusesWhatDeliveryCannotSend checks that delivery
// reads stored webhook config through CheckWebhookSettings.
func TestChannelWebhookConfig_RefusesWhatDeliveryCannotSend(t *testing.T) {
	t.Parallel()
	channel := func(config string) *store.NotificationChannelForDeliveryRow {
		return deliveryRow(t, config)
	}

	_, err := notify.ChannelWebhookConfig(channel(`{"url":"  "}`), notify.SecretKeys, discardLog)
	assert.ErrorIs(t, err, notify.ErrWebhookNoURL)
	assert.ErrorContains(t, err, "parse webhook config: ", "a config error names what failed")

	_, err = notify.ChannelWebhookConfig(channel(`{"url":"https://h.example/x","custom_headers":{"Host":"evil.example"}}`), notify.SecretKeys, discardLog)
	headerErr, ok := errors.AsType[*notify.HeaderError](err)
	require.True(t, ok, "error %v must be a *notify.HeaderError", err)
	assert.Equal(t, "Host", headerErr.Name)

	_, err = notify.ChannelWebhookConfig(channel(`{"url":"https://h.example/x","format":"discord"}`), notify.SecretKeys, discardLog)
	assert.ErrorIs(t, err, notify.ErrWebhookFormat)
}

// TestChannelWebhookConfig_Format checks the format delivery uses: a stored
// config with no format is sent as json.
func TestChannelWebhookConfig_Format(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		config string
		want   string
	}{
		{name: "no format", config: `{"url":"https://hooks.slack.com/services/T/B/x"}`, want: notify.WebhookFormatJSON},
		{name: "json", config: `{"url":"https://h.example/x","format":"json"}`, want: notify.WebhookFormatJSON},
		{name: "slack", config: `{"url":"https://h.example/x","format":"slack"}`, want: notify.WebhookFormatSlack},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg, err := notify.ChannelWebhookConfig(deliveryRow(t, tc.config), notify.SecretKeys, discardLog)
			require.NoError(t, err)
			assert.Equal(t, tc.want, cfg.Format)
		})
	}
}
