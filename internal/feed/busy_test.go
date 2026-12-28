// ABOUTME: Tests how a feed request is repeated while its source answers that it is busy.
// ABOUTME: Runs on synctest's clock with a transport that plays back answers, so no test waits.
package feed

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/scarson/cvert-ops/internal/testutil/defaultlog"
)

// answer is one response of a playback: a status and header lines "Name: value".
type answer struct {
	status  int
	headers []string
}

// playback answers the nth request with the nth answer, and with 200 after the last one.
type playback struct {
	answers []answer
	at      []time.Time // when each request arrived
	open    int         // response bodies not closed
}

type trackedBody struct {
	io.Reader
	p *playback
}

func (b trackedBody) Close() error { b.p.open--; return nil }

func (p *playback) RoundTrip(*http.Request) (*http.Response, error) {
	next := answer{status: http.StatusOK}
	if len(p.at) < len(p.answers) {
		next = p.answers[len(p.at)]
	}
	p.at = append(p.at, time.Now())
	header := http.Header{}
	for _, line := range next.headers {
		name, value, _ := strings.Cut(line, ": ")
		header.Set(name, value)
	}
	p.open++
	return &http.Response{StatusCode: next.status, Header: header, Body: trackedBody{strings.NewReader("body"), p}}, nil
}

// waits returns the time between one request and the next.
func (p *playback) waits() []time.Duration {
	var waits []time.Duration
	for i := 1; i < len(p.at); i++ {
		waits = append(waits, p.at[i].Sub(p.at[i-1]))
	}
	return waits
}

func busyTimes(n int, a answer) []answer { return slices.Repeat([]answer{a}, n) }

func TestDo_RepeatsWhileTheSourceIsBusy(t *testing.T) {
	defaultlog.Replace(t, slog.DiscardHandler)
	const s, m = time.Second, time.Minute
	for _, tt := range []struct {
		name           string
		answers        []answer
		timeLeft       time.Duration // until the context's deadline, none when zero
		want           []time.Duration
		wantStatus     int           // of the response, when there is no error
		wantBusy       int           // the status of the BusyError
		wantRetryAfter time.Duration // of the BusyError
	}{
		{name: "not busy", wantStatus: 200},
		{name: "429 once", answers: busyTimes(1, answer{429, nil}), want: []time.Duration{10 * s}, wantStatus: 200},
		{name: "502, 503 and 504", answers: []answer{{502, nil}, {503, nil}, {504, nil}}, want: []time.Duration{10 * s, 30 * s, m}, wantStatus: 200},
		{name: "429 every time", answers: busyTimes(9, answer{429, nil}), want: []time.Duration{10 * s, 30 * s, m}, wantBusy: 429},
		{name: "Retry-After in seconds", answers: []answer{{429, []string{"Retry-After: 45"}}}, want: []time.Duration{45 * s}, wantStatus: 200},
		{name: "Retry-After as a date", answers: []answer{{503, []string{"Retry-After: Sat, 01 Jan 2000 00:01:15 GMT"}}}, want: []time.Duration{75 * s}, wantStatus: 200},
		{name: "Retry-After in the past", answers: []answer{{503, []string{"Retry-After: Fri, 31 Dec 1999 00:00:00 GMT"}}}, want: []time.Duration{s}, wantStatus: 200},
		{name: "Retry-After zero", answers: busyTimes(9, answer{429, []string{"Retry-After: 0"}}), want: []time.Duration{s, s, s}, wantBusy: 429, wantRetryAfter: s},
		{name: "unreadable Retry-After", answers: []answer{{429, []string{"Retry-After: soon"}}}, want: []time.Duration{10 * s}, wantStatus: 200},
		{name: "negative Retry-After", answers: []answer{{429, []string{"Retry-After: -5"}}}, want: []time.Duration{10 * s}, wantStatus: 200},
		{name: "Retry-After of the longest wait", answers: []answer{{429, []string{"Retry-After: 120"}}}, want: []time.Duration{2 * m}, wantStatus: 200},
		{name: "Retry-After over the longest wait", answers: []answer{{429, []string{"Retry-After: 121"}}}, wantBusy: 429, wantRetryAfter: 121 * s},
		{name: "waits together over the longest", answers: busyTimes(9, answer{429, []string{"Retry-After: 50"}}), want: []time.Duration{50 * s, 50 * s}, wantBusy: 429, wantRetryAfter: 50 * s},
		{name: "Retry-After that overflows", answers: []answer{{429, []string{"Retry-After: 9223372036854775807"}}}, wantBusy: 429, wantRetryAfter: maxRetryAfter},
		{name: "GitHub's rate limit", answers: []answer{{403, []string{"X-RateLimit-Remaining: 0", "X-RateLimit-Reset: 946686600"}}}, wantBusy: 403, wantRetryAfter: 30 * m},
		{name: "GitHub's rate limit about to end", answers: []answer{{403, []string{"X-RateLimit-Remaining: 0", "X-RateLimit-Reset: 946684820"}}}, want: []time.Duration{20 * s}, wantStatus: 200},
		{name: "GitHub's secondary limit", answers: []answer{{403, []string{"X-RateLimit-Remaining: 40", "X-RateLimit-Reset: 946686600", "Retry-After: 60"}}}, want: []time.Duration{m}, wantStatus: 200},
		{name: "403", answers: busyTimes(1, answer{403, []string{"X-RateLimit-Remaining: 40", "X-RateLimit-Reset: 946686600"}}), wantStatus: 403},
		{name: "500", answers: busyTimes(1, answer{500, nil}), wantStatus: 500},
		{name: "404", answers: busyTimes(1, answer{404, nil}), wantStatus: 404},
		{name: "a job with time left", answers: busyTimes(1, answer{429, nil}), timeLeft: 71 * s, want: []time.Duration{10 * s}, wantStatus: 200},
		{name: "a job about to end", answers: busyTimes(1, answer{429, nil}), timeLeft: 69 * s, wantBusy: 429},
	} {
		t.Run(tt.name, func(t *testing.T) {
			// The bubble's clock starts at 2000-01-01T00:00:00Z.
			synctest.Test(t, func(t *testing.T) {
				ctx := t.Context()
				if tt.timeLeft > 0 {
					var cancel context.CancelFunc
					ctx, cancel = context.WithTimeout(ctx, tt.timeLeft)
					defer cancel()
				}
				source := &playback{answers: tt.answers}
				req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://example.com/feed", nil)
				if err != nil {
					t.Fatal(err)
				}
				resp, err := Do(&http.Client{Transport: source}, req)
				if !slices.Equal(source.waits(), tt.want) {
					t.Errorf("waited %v, want %v", source.waits(), tt.want)
				}
				if tt.wantBusy != 0 {
					busy, ok := errors.AsType[*BusyError](err)
					if !ok || busy.StatusCode != tt.wantBusy || busy.RetryAfter != tt.wantRetryAfter {
						t.Errorf("error = %#v, want a BusyError of %d and %v", err, tt.wantBusy, tt.wantRetryAfter)
					}
					if source.open != 0 {
						t.Errorf("%d response bodies left open", source.open)
					}
					return
				}
				if err != nil || resp.StatusCode != tt.wantStatus {
					t.Fatalf("Do = %v, %v; want status %d", resp, err, tt.wantStatus)
				}
				defer resp.Body.Close() //nolint:errcheck
				if source.open != 1 {
					t.Errorf("%d response bodies open, want only the one returned", source.open)
				}
			})
		})
	}
}

func TestDo_StopsWaitingWhenTheContextEnds(t *testing.T) {
	defaultlog.Replace(t, slog.DiscardHandler)
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		time.AfterFunc(3*time.Second, cancel)
		source := &playback{answers: busyTimes(9, answer{429, nil})}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://example.com/feed", nil)
		if err != nil {
			t.Fatal(err)
		}
		started := time.Now()
		resp, err := Do(&http.Client{Transport: source}, req)
		if err == nil {
			_ = resp.Body.Close()
		}
		if !errors.Is(err, context.Canceled) {
			t.Errorf("Do error = %v, want the context's", err)
		}
		if waited := time.Since(started); waited != 3*time.Second || len(source.at) != 1 {
			t.Errorf("ended after %v and %d requests, want 3s and 1", waited, len(source.at))
		}
	})
}

func TestBusyError_SaysWhatTheSourceAnswered(t *testing.T) {
	t.Parallel()
	for want, err := range map[string]error{
		"the source is busy: HTTP 503":                                      &BusyError{StatusCode: 503},
		"the source is busy: HTTP 429, and asks for no request for 1h30m0s": &BusyError{StatusCode: 429, RetryAfter: 90 * time.Minute},
	} {
		if err.Error() != want {
			t.Errorf("message = %q, want %q", err, want)
		}
	}
}
