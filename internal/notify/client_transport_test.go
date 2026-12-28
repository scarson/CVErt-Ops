// ABOUTME: In-package test of the webhook client built with private destinations listed.
// ABOUTME: Both inner transports, public and private, must cap connections per host.
package notify

import (
	"net/http"
	"testing"
	"time"
)

// TestBuildSafeClient_PrivateDestinationsKeepClientLimits checks the client built when
// private destinations are listed: its timeout and redirect policy, and that each inner
// safeurl transport is an *http.Transport capped at 50 connections per host.
func TestBuildSafeClient_PrivateDestinationsKeepClientLimits(t *testing.T) {
	t.Parallel()
	dests, err := ParsePrivateDestinations("hooks.example.test", "10.0.0.0/8", "8443")
	if err != nil {
		t.Fatalf("ParsePrivateDestinations: %v", err)
	}
	client, err := BuildSafeClient(dests)
	if err != nil {
		t.Fatalf("BuildSafeClient: %v", err)
	}
	if client.Timeout != 10*time.Second {
		t.Errorf("Timeout = %v, want 10s", client.Timeout)
	}
	if client.CheckRedirect == nil || client.CheckRedirect(nil, nil) != http.ErrUseLastResponse {
		t.Error("redirect policy must return http.ErrUseLastResponse")
	}
	dt, ok := client.Transport.(*destinationTransport)
	if !ok {
		t.Fatalf("client transport is %T, want *destinationTransport", client.Transport)
	}
	for name, rt := range map[string]http.RoundTripper{"public": dt.public, "private": dt.private} {
		tr, ok := rt.(*http.Transport)
		if !ok {
			t.Errorf("%s transport is %T, want *http.Transport", name, rt)
			continue
		}
		if tr.MaxConnsPerHost != 50 {
			t.Errorf("%s transport MaxConnsPerHost = %d, want 50", name, tr.MaxConnsPerHost)
		}
	}
}
