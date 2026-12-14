// ABOUTME: Tests of check's pacing from whoami's rate: the pacer's own rules, and the start of every request of a real
// ABOUTME: CLI invocation against a scripted server, read from an injected clock that records waits and never sleeps.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/scarson/cvert-ops/internal/apiclient/gen"
)

func TestOrgPacing(t *testing.T) {
	t0 := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	at := func(d time.Duration) time.Time { return t0.Add(d) }
	rate := func(perMinute, burst int64) gen.CallerRateLimit {
		return gen.CallerRateLimit{RequestsPerMinute: perMinute, Burst: burst, Scope: "org"}
	}
	// delaysAfter records n instantaneous sends at t0, asking for the delay
	// before each, and returns the delays.
	delaysAfter := func(p *orgPacer, n int) []time.Duration {
		var out []time.Duration
		for range n {
			d := p.Delay(t0)
			out = append(out, d)
			p.Sent(t0.Add(d))
		}
		return out
	}

	t.Run("even burst: the threshold is half", func(t *testing.T) {
		p := &orgPacer{}
		p.configure(rate(60, 10))
		got := delaysAfter(p, 6)
		want := []time.Duration{0, 0, 0, 0, 0, 2 * time.Second}
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Errorf("delays %v, want %v", got, want)
		}
	})
	t.Run("odd burst: the threshold is rounded up, and the interval to the nanosecond", func(t *testing.T) {
		p := &orgPacer{}
		p.configure(rate(43, 7))
		got := delaysAfter(p, 5)
		want := []time.Duration{0, 0, 0, 0, 2790697675 * time.Nanosecond}
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Errorf("delays %v, want %v", got, want)
		}
	})
	t.Run("burst 1: pacing starts after the first send", func(t *testing.T) {
		p := &orgPacer{}
		p.configure(rate(6, 1))
		if got := delaysAfter(p, 2); fmt.Sprint(got) != fmt.Sprint([]time.Duration{0, 20 * time.Second}) {
			t.Errorf("delays %v, want [0s 20s]", got)
		}
	})
	t.Run("a non-positive rate: no delay", func(t *testing.T) {
		for _, perMinute := range []int64{0, -5} {
			p := &orgPacer{}
			p.configure(rate(perMinute, 1))
			for i, d := range delaysAfter(p, 4) {
				if d != 0 {
					t.Errorf("rate %d: delay %v before send %d, want none", perMinute, d, i)
				}
			}
		}
	})
	t.Run("unconfigured: counts and never delays", func(t *testing.T) {
		p := &orgPacer{}
		if got := delaysAfter(p, 3); fmt.Sprint(got) != fmt.Sprint([]time.Duration{0, 0, 0}) {
			t.Errorf("delays %v, want none before the rate is known", got)
		}
		p.configure(rate(24, 4)) // threshold 2, 5 s apart: the three sends count
		if d := p.Delay(t0); d != 5*time.Second {
			t.Errorf("delay %v after configuring, want 5s: the sends before it count", d)
		}
	})
	t.Run("elapsed request time counts", func(t *testing.T) {
		p := &orgPacer{}
		p.configure(rate(60, 1))
		p.Sent(t0)
		if d := p.Delay(at(1500 * time.Millisecond)); d != 500*time.Millisecond {
			t.Errorf("delay %v 1.5s after the last send, want the 0.5s still outstanding", d)
		}
	})
	t.Run("no accumulated credit", func(t *testing.T) {
		p := &orgPacer{}
		p.configure(rate(60, 1))
		p.Sent(t0)
		if d := p.Delay(at(time.Minute)); d != 0 {
			t.Errorf("delay %v after a minute idle, want none", d)
		}
		p.Sent(at(time.Minute))
		if d := p.Delay(at(time.Minute)); d != 2*time.Second {
			t.Errorf("delay %v right after the next send, want the whole 2s: idle time gives no credit", d)
		}
	})
}

// testClock is a clock for one invocation that records every wait and moves
// its time forward by it instead of sleeping. A scripted server reads it to
// stamp each request and can move it forward to model a slow answer.
type testClock struct {
	mu    sync.Mutex
	start time.Time
	now   time.Time
	waits []time.Duration
}

func newTestClock() *testClock {
	t0 := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	return &testClock{start: t0, now: t0}
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *testClock) Sleep(ctx context.Context, d time.Duration) error {
	c.mu.Lock()
	c.waits = append(c.waits, d)
	c.now = c.now.Add(d)
	c.mu.Unlock()
	return ctx.Err()
}

func (c *testClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// since is the clock's time since its start.
func (c *testClock) since() time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now.Sub(c.start)
}

func (c *testClock) recordedWaits() []time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]time.Duration(nil), c.waits...)
}

// runPaced runs one invocation, as run does, with clock installed on its
// execution.
func runPaced(t *testing.T, serverURL, stdin string, clock *testClock, args ...string) cliResult {
	t.Helper()
	inv := newInvocation([]string{"CVERT_URL=" + serverURL, "CVERT_API_KEY=" + testKey}, strings.NewReader(stdin))
	inv.clock = clock
	code := inv.execute(args)
	var stdout, stderr strings.Builder
	code = inv.flush(&stdout, &stderr, code)
	res := cliResult{code: code, stdout: stdout.String(), stderr: stderr.String()}
	assertNoKey(t, testKey, res)
	return res
}

// whoamiWithRate is whoamiBody with the org's rate limit replaced.
func whoamiWithRate(perMinute, burst int) string {
	return strings.Replace(whoamiBody, `"rate_limit": {"requests_per_minute": 60, "burst": 10, "scope": "org"}`,
		fmt.Sprintf(`"rate_limit": {"requests_per_minute": %d, "burst": %d, "scope": "org"}`, perMinute, burst), 1)
}

// pacedServer stamps each request with the clock's time since its start and
// answers the n-th whoami with whoami(n) and the n-th check with check(n, req);
// a nil function answers success. Starts lists every request's stamp in order.
type pacedServer struct {
	*apiServer
	mu     sync.Mutex
	starts []time.Duration
}

func newPacedServer(t *testing.T, clock *testClock, whoami func(n int, w http.ResponseWriter) bool,
	check func(n int, w http.ResponseWriter) bool) *pacedServer {
	t.Helper()
	ps := &pacedServer{}
	var whoamis, checks int
	ps.apiServer = newAPIServer(t, func(w http.ResponseWriter, r *http.Request, body string) {
		ps.mu.Lock()
		ps.starts = append(ps.starts, clock.since())
		ps.mu.Unlock()
		switch {
		case r.URL.Path == "/api/v1/whoami":
			n := whoamis
			whoamis++
			if whoami == nil || !whoami(n, w) {
				writeJSON(w, 200, whoamiBody)
			}
		case r.URL.Path == checkPath:
			n := checks
			checks++
			if check != nil && check(n, w) {
				return
			}
			var req gen.CheckRequest
			if err := json.Unmarshal([]byte(body), &req); err != nil {
				t.Errorf("check body: %v", err)
			}
			writeJSON(w, 200, checkAnswer(req, byPurl))
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
			w.WriteHeader(http.StatusTeapot)
		}
	})
	return ps
}

func (ps *pacedServer) startTimes() []time.Duration {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	return append([]time.Duration(nil), ps.starts...)
}

// rateLimited answers a typed 429 with Retry-After seconds.
func rateLimited(w http.ResponseWriter, seconds int) {
	w.Header().Set("Retry-After", fmt.Sprint(seconds))
	writeProblem(w, 429, "urn:cvert:error:rate_limited", "Too Many Requests", "rate limit exceeded")
}

// manyPurls is an input of n distinct purls.
func manyPurls(n int) string {
	var b strings.Builder
	for i := range n {
		fmt.Fprintf(&b, "pkg:npm/paced-%d@1\n", i)
	}
	return b.String()
}

func seconds(s ...float64) []time.Duration {
	out := make([]time.Duration, len(s))
	for i, v := range s {
		out[i] = time.Duration(v * float64(time.Second))
	}
	return out
}

func TestCheckPacing(t *testing.T) {
	cases := []struct {
		name   string
		stdin  string
		args   []string
		whoami func(n int, w http.ResponseWriter) bool
		check  func(n int, w http.ResponseWriter) bool
		// slowWhoami is how long the scripted whoami takes to answer.
		slowWhoami time.Duration
		code       int
		starts     []time.Duration
		waits      []time.Duration
	}{
		{
			name:  "free tier: whoami and five batches",
			stdin: manyPurls(2001), code: exitOK,
			starts: seconds(0, 0, 0, 0, 0, 2), waits: seconds(2),
		},
		{
			name: "free tier: a refusal's retry waits one second of budget and one of pacing",
			// The fourth check is the fifth send; its retry and the next refusal follow.
			stdin: manyPurls(2001), args: []string{"--max-wait", "1s"},
			check: func(n int, w http.ResponseWriter) bool {
				if n == 3 || n == 5 {
					rateLimited(w, 1)
					return true
				}
				return false
			},
			code:   exitRateLimited,
			starts: seconds(0, 0, 0, 0, 0, 2, 4), waits: seconds(1, 1, 2),
		},
		{
			name:  "burst 1: the first check waits the interval, and a refusal exits at once under --max-wait 0",
			stdin: manyPurls(1), args: []string{"--max-wait", "0"},
			whoami: func(_ int, w http.ResponseWriter) bool { writeJSON(w, 200, whoamiWithRate(6, 1)); return true },
			check:  func(_ int, w http.ResponseWriter) bool { rateLimited(w, 1); return true },
			code:   exitRateLimited,
			starts: seconds(0, 20), waits: seconds(20),
		},
		{
			name:  "burst 1: a slow whoami counts toward the interval",
			stdin: manyPurls(1),
			whoami: func(_ int, w http.ResponseWriter) bool {
				writeJSON(w, 200, whoamiWithRate(6, 1))
				return true
			},
			slowWhoami: 15 * time.Second,
			code:       exitOK,
			starts:     seconds(0, 20), waits: seconds(5),
		},
		{
			name:  "an identity that needed a retry: both whoami sends count",
			stdin: manyPurls(1),
			whoami: func(n int, w http.ResponseWriter) bool {
				if n == 0 {
					rateLimited(w, 1)
					return true
				}
				writeJSON(w, 200, whoamiWithRate(24, 4))
				return true
			},
			code:   exitOK,
			starts: seconds(0, 1, 6), waits: seconds(1, 5),
		},
		{
			name:   "a non-positive rate: no proactive wait, refusal retries still bounded",
			stdin:  manyPurls(1),
			whoami: func(_ int, w http.ResponseWriter) bool { writeJSON(w, 200, whoamiWithRate(0, 1)); return true },
			check:  func(_ int, w http.ResponseWriter) bool { rateLimited(w, 60); return true },
			code:   exitRateLimited,
			starts: seconds(0, 0, 60, 120), waits: seconds(60, 60),
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clock := newTestClock()
			whoami := tc.whoami
			if tc.slowWhoami > 0 {
				inner := whoami
				whoami = func(n int, w http.ResponseWriter) bool {
					clock.advance(tc.slowWhoami)
					return inner(n, w)
				}
			}
			srv := newPacedServer(t, clock, whoami, tc.check)
			res := runPaced(t, srv.URL, tc.stdin, clock, append([]string{"check"}, tc.args...)...)
			if res.code != tc.code {
				t.Errorf("exit %d, want %d; stderr:\n%s", res.code, tc.code, res.stderr)
			}
			starts := srv.startTimes()
			t.Logf("request starts: %v", starts)
			if fmt.Sprint(starts) != fmt.Sprint(tc.starts) {
				t.Errorf("request starts %v, want %v", starts, tc.starts)
			}
			if waits := clock.recordedWaits(); fmt.Sprint(waits) != fmt.Sprint(tc.waits) {
				t.Errorf("waits %v, want %v", waits, tc.waits)
			}
		})
	}
}
