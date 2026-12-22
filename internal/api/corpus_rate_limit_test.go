// ABOUTME: The rate limit of the global CVE routes: a bucket per org for API keys and per user for sessions,
// ABOUTME: separate from the org's bucket, with the clock held still so no bucket refills on its own.
package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/auth"
	"github.com/scarson/cvert-ops/internal/config"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// corpusRoutes is every route of the global CVE corpus. The CVE does not exist, so a request
// the limit admits answers 200 or 404.
var corpusRoutes = []string{
	"/api/v1/cves",
	"/api/v1/cves/CVE-2026-0001",
	"/api/v1/cves/CVE-2026-0001/sources",
	"/api/v1/cves/CVE-2026-0001/fix-status",
}

// corpusLimitFixture is a server whose rate limit clock moves only when a test moves it.
type corpusLimitFixture struct {
	db    *testutil.TestDB
	ts    *httptest.Server
	nanos atomic.Int64
}

func newCorpusLimitFixture(t *testing.T) *corpusLimitFixture {
	t.Helper()
	f := &corpusLimitFixture{db: testutil.NewTestDB(t)}
	f.nanos.Store(time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC).UnixNano())
	srv, err := NewServer(f.db.Store, &config.Config{JWTSecret: testJWTSecret}, //nolint:exhaustruct // test: only the JWT secret is needed
		ServerDeps{OrgRateLimitClock: func() time.Time { return time.Unix(0, f.nanos.Load()) }})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	t.Cleanup(srv.Close)
	f.ts = httptest.NewServer(srv.Handler())
	t.Cleanup(f.ts.Close)
	return f
}

// newOrg creates a free-tier org with one owner, with an API rate override when it is not zero.
func (f *corpusLimitFixture) newOrg(t *testing.T, override int) (orgID, userID uuid.UUID) {
	t.Helper()
	ctx := t.Context()
	org, err := f.db.CreateOrg(ctx, "Corpus "+uuid.NewString())
	if err != nil {
		t.Fatalf("create org: %v", err)
	}
	user := f.db.MustCreateUser(t, ctx, uuid.NewString()+"@example.com", "Corpus", "fakehash", 1)
	if err := f.db.CreateOrgMember(ctx, org.ID, user.ID, "owner"); err != nil {
		t.Fatalf("add member: %v", err)
	}
	if override != 0 {
		if _, err := f.db.DB().ExecContext(ctx,
			`UPDATE organizations SET tier_overrides = jsonb_build_object('api_rate_limit', $1::int) WHERE id = $2`, override, org.ID); err != nil {
			t.Fatalf("set override: %v", err)
		}
	}
	return org.ID, user.ID
}

// newKey creates a viewer key and returns it as an Authorization header value.
func (f *corpusLimitFixture) newKey(t *testing.T, orgID, userID uuid.UUID) string {
	t.Helper()
	raw, hash, err := auth.GenerateAPIKey()
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	if _, err := f.db.CreateAPIKey(t.Context(), orgID, userID, hash, "corpus", "viewer", "full", sql.NullTime{}); err != nil {
		t.Fatalf("create key: %v", err)
	}
	return "Bearer " + raw
}

func (f *corpusLimitFixture) newSession(t *testing.T, userID uuid.UUID) string {
	t.Helper()
	token, err := auth.IssueAccessToken([]byte(testJWTSecret), userID, 1, uuid.Nil, 15*time.Minute)
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}
	return token
}

// corpusCaller sets one caller's credential on a request.
type corpusCaller func(*http.Request)

func keyCaller(authorization string) corpusCaller {
	return func(r *http.Request) { r.Header.Set("Authorization", authorization) }
}

func sessionCaller(token string) corpusCaller {
	return func(r *http.Request) { r.AddCookie(requestCookie("access_token", token)) }
}

// get returns the status of a GET, and for a 429 checks that it is the rate_limited problem
// with the wanted Retry-After.
func (f *corpusLimitFixture) get(t *testing.T, path string, caller corpusCaller, wantRetryAfter string) int {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, f.ts.URL+path, nil)
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	caller(req)
	resp, err := f.ts.Client().Do(req) //nolint:gosec // G704 false positive: the test server's URL
	if err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	defer resp.Body.Close() //nolint:errcheck // test
	if resp.StatusCode == http.StatusTooManyRequests {
		var problem struct {
			Type string `json:"type"`
		}
		err := json.NewDecoder(resp.Body).Decode(&problem)
		if err != nil || problem.Type != problemTypeRateLimited || resp.Header.Get("Retry-After") != wantRetryAfter {
			t.Errorf("GET %s: 429 with type %q, Retry-After %q (decode error %v); want %s and %q",
				path, problem.Type, resp.Header.Get("Retry-After"), err, problemTypeRateLimited, wantRetryAfter)
		}
	}
	return resp.StatusCode
}

// spend sends n requests over the corpus routes in turn and fails if the limit refuses one.
func (f *corpusLimitFixture) spend(t *testing.T, caller corpusCaller, n int) {
	t.Helper()
	for i := range n {
		path := corpusRoutes[i%len(corpusRoutes)]
		if status := f.get(t, path, caller, ""); status != http.StatusOK && status != http.StatusNotFound {
			t.Fatalf("request %d, GET %s: status %d, want 200 or 404", i+1, path, status)
		}
	}
}

// expectRefused checks that the limit refuses the caller on every corpus route.
func (f *corpusLimitFixture) expectRefused(t *testing.T, caller corpusCaller, wantRetryAfter string) {
	t.Helper()
	for _, path := range corpusRoutes {
		if status := f.get(t, path, caller, wantRetryAfter); status != http.StatusTooManyRequests {
			t.Errorf("GET %s: status %d, want 429", path, status)
		}
	}
}

func TestCorpusRateLimit(t *testing.T) {
	t.Parallel()

	t.Run("an org's keys share a bucket of the tier's size, apart from the org's own", func(t *testing.T) {
		t.Parallel()
		f := newCorpusLimitFixture(t)
		orgID, userID := f.newOrg(t, 0)
		first, second := keyCaller(f.newKey(t, orgID, userID)), keyCaller(f.newKey(t, orgID, userID))
		otherOrg, otherUser := f.newOrg(t, 0)

		// The free tier: 60 a minute with a burst of 10.
		f.spend(t, first, 6)
		f.spend(t, second, 4)
		f.expectRefused(t, first, "1")
		f.expectRefused(t, second, "1")

		f.spend(t, keyCaller(f.newKey(t, otherOrg, otherUser)), 1)
		f.spend(t, sessionCaller(f.newSession(t, userID)), 1)
		// whoami spends from the org's bucket, which the corpus reads left full.
		for i := range 10 {
			if status := f.get(t, "/api/v1/whoami", first, ""); status != http.StatusOK {
				t.Fatalf("whoami %d: status %d, want 200", i+1, status)
			}
		}
		if status := f.get(t, "/api/v1/whoami", first, "1"); status != http.StatusTooManyRequests {
			t.Errorf("whoami 11: status %d, want 429", status)
		}

		f.nanos.Add(int64(time.Second))
		f.spend(t, first, 1)
		f.expectRefused(t, first, "1")
	})

	t.Run("each user's sessions have a bucket of a fixed size", func(t *testing.T) {
		t.Parallel()
		f := newCorpusLimitFixture(t)
		// The org's rate does not matter: a session names no org on these routes.
		_, userID := f.newOrg(t, 6)
		_, otherUser := f.newOrg(t, 0)
		first, second := sessionCaller(f.newSession(t, userID)), sessionCaller(f.newSession(t, userID))

		f.spend(t, first, 30)
		f.spend(t, second, 20)
		f.expectRefused(t, first, "1")
		f.expectRefused(t, second, "1")
		f.spend(t, sessionCaller(f.newSession(t, otherUser)), 1)
	})

	t.Run("a tier change by a site admin applies to the next request", func(t *testing.T) {
		t.Parallel()
		f := newCorpusLimitFixture(t)
		orgID, userID := f.newOrg(t, 0)
		key := keyCaller(f.newKey(t, orgID, userID))
		f.spend(t, key, 10)
		f.expectRefused(t, key, "1")

		if err := f.db.SetFirstSiteAdmin(t.Context(), userID); err != nil {
			t.Fatalf("set site admin: %v", err)
		}
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPatch,
			f.ts.URL+"/api/v1/admin/orgs/"+orgID.String(), strings.NewReader(`{"tier":"pro"}`))
		if err != nil {
			t.Fatalf("build request: %v", err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Requested-By", "CVErt-Ops")
		sessionCaller(f.newSession(t, userID))(req)
		resp, err := f.ts.Client().Do(req) //nolint:gosec // G704 false positive: the test server's URL
		if err != nil {
			t.Fatalf("change tier: %v", err)
		}
		resp.Body.Close() //nolint:errcheck,gosec // test
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("change tier: status %d, want 200", resp.StatusCode)
		}

		// The pro tier: 300 a minute with a burst of 50.
		f.spend(t, key, 50)
		f.expectRefused(t, key, "1")
	})

	t.Run("an override sets the key bucket, and -1 removes it", func(t *testing.T) {
		t.Parallel()
		f := newCorpusLimitFixture(t)
		slowOrg, slowUser := f.newOrg(t, 6)
		slow := keyCaller(f.newKey(t, slowOrg, slowUser))
		f.spend(t, slow, 1)
		f.expectRefused(t, slow, "10")

		openOrg, openUser := f.newOrg(t, -1)
		f.spend(t, keyCaller(f.newKey(t, openOrg, openUser)), 60)
	})
}
