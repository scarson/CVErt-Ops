// ABOUTME: Tests of the issuer that Google names in the answer to a sign-in (RFC 9207).
// ABOUTME: Covers answers from another issuer or none, and an answer in the form Google documents.
package api

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/time/rate"

	"github.com/scarson/cvert-ops/internal/testutil"
)

// startGoogleSignIn starts a sign-in and has the mock use its nonce.
func startGoogleSignIn(t *testing.T, client *http.Client, base string, mock *testutil.MockOIDC) startedFlow {
	t.Helper()
	answer := getWith(t, client, base+"/api/v1/auth/oauth/google")
	mock.SetNonce(answer.cookie("oidc_nonce"))
	return flowOf(t, answer.header.Get("Location"), answer.cookies())
}

// TestGoogleCallback_ResponseIssuer covers the iss parameter of Google's answer, for metadata that
// announces it, as Google's does, and metadata that does not. Not parallel: it replaces the
// default logger to check the records.
func TestGoogleCallback_ResponseIssuer(t *testing.T) {
	logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)
	const announced = "authorization_response_iss_parameter_supported"
	refused := 0
	for name, metadata := range map[string]map[string]any{"announced": {announced: true}, "not mentioned": nil} {
		t.Run(name, func(t *testing.T) {
			mock := testutil.NewMockGoogle(t, testutil.WithMetadata(metadata))
			_, tokenCalls := countTokenCalls(t, mock)
			srv, ts := newGoogleTestServerAt(t, testutil.NewTestDB(t), mock.Server.URL)
			srv.rateLimiter = newIPRateLimiter(rate.Inf, 1, time.Minute)
			client := ts.Client()
			client.CheckRedirect = noRedirect
			issuer := mock.Server.URL
			for _, c := range []struct {
				name     string
				iss      []string
				accepted bool
			}{
				{"absent", nil, metadata == nil},
				{"Google", []string{issuer}, true},
				{"another issuer", []string{"https://idp.example.com"}, false},
				{"another issuer second", []string{issuer, "https://idp.example.com"}, false},
				{"a trailing slash", []string{issuer + "/"}, false},
				{"empty", []string{""}, false},
			} {
				t.Run(c.name, func(t *testing.T) {
					before := tokenCalls.Load()
					flow := startGoogleSignIn(t, client, ts.URL, mock)
					answer := getWith(t, client, ts.URL+googleCallback+callbackQuery(flow.state, url.Values{"iss": c.iss}), flow.cookies...)
					if c.accepted {
						requireSignedIn(t, answer)
						return
					}
					refused++
					requireNotSignedIn(t, answer, http.StatusBadRequest)
					if !strings.Contains(string(answer.body), "the answer does not come from Google: sign in again") {
						t.Errorf("answer = %s, want that it does not come from Google", answer.body)
					}
					if n := tokenCalls.Load() - before; n != 0 {
						t.Errorf("a refused answer led to %d token requests, want none", n)
					}
				})
			}
		})
	}
	if n := len(logs.JSONRecords(t, "msg", "google oidc: issuer of the answer")); n != refused {
		t.Errorf("%d log records, want one for each of the %d refused answers", n, refused)
	}
}

// TestGoogleCallback_IssuerSupportUnreadable covers metadata that does not say whether the
// provider names itself: the sign-in stops before the code is used. Not parallel: it replaces the
// default logger to check the record.
func TestGoogleCallback_IssuerSupportUnreadable(t *testing.T) {
	logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)
	mock := testutil.NewMockGoogle(t, testutil.WithMetadata(map[string]any{"authorization_response_iss_parameter_supported": "yes"}))
	_, ts := newGoogleTestServerAt(t, testutil.NewTestDB(t), mock.Server.URL)
	client := ts.Client()
	client.CheckRedirect = noRedirect
	flow := startGoogleSignIn(t, client, ts.URL, mock)
	requireNotSignedIn(t, getWith(t, client, ts.URL+googleCallback+callbackQuery(flow.state, nil), flow.cookies...), http.StatusInternalServerError)
	requireFailureLogged(t, logs, "google oidc: read provider metadata", "authorization_response_iss_parameter_supported")
}

// googleMetadata is the part of https://accounts.google.com/.well-known/openid-configuration that
// the check reads, as Google served it on 2026-12-25.
const googleMetadata = `{
 "issuer": "https://accounts.google.com",
 "authorization_endpoint": "https://accounts.google.com/o/oauth2/v2/auth",
 "token_endpoint": "https://oauth2.googleapis.com/token",
 "jwks_uri": "https://www.googleapis.com/oauth2/v3/certs",
 "authorization_response_iss_parameter_supported": true
}`

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// TestAnswerMetadata_GoogleDocumentedForm covers answers with the parameters that Google's
// OpenID Connect reference lists: https://developers.google.com/identity/openid-connect/reference.
func TestAnswerMetadata_GoogleDocumentedForm(t *testing.T) {
	t.Parallel()
	google := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(googleMetadata)), Request: r}, nil
	})}
	provider, err := oidc.NewProvider(oidc.ClientContext(context.Background(), google), "https://accounts.google.com")
	if err != nil {
		t.Fatalf("NewProvider: %v", err)
	}
	metadata, err := readAnswerMetadata(provider)
	if err != nil {
		t.Fatalf("readAnswerMetadata: %v", err)
	}
	const rest = "&code=4%2F0AVMBsJ&scope=email+profile+openid+https%3A%2F%2Fwww.googleapis.com%2Fauth%2Fuserinfo.email&authuser=0&hd=example.com&prompt=consent"
	for query, accepted := range map[string]bool{
		"state=s_google&iss=https%3A%2F%2Faccounts.google.com" + rest:              true,
		"state=s_google&iss=https://accounts.google.com" + rest:                    true,
		"error=access_denied&state=s_google&iss=https%3A%2F%2Faccounts.google.com": true,
		"state=s_google" + rest:                                                   false,
		"state=s_google&iss=accounts.google.com" + rest:                           false,
		"state=s_google&iss=https%3A%2F%2Faccounts.google.com.example.com" + rest: false,
	} {
		values, err := url.ParseQuery(query)
		if err != nil {
			t.Fatalf("ParseQuery(%q): %v", query, err)
		}
		if err := metadata.checkIssuer(values["iss"]); (err == nil) != accepted {
			t.Errorf("checkIssuer(%q) = %v, want accepted: %v", query, err, accepted)
		}
	}
}
