// ABOUTME: Tests for the per-user limits of the routes outside an org: creating an org, and whoami.
// ABOUTME: The rate limit clock moves only when a test moves it.
package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"
)

// createOrg sends POST /orgs and returns the status; a 429 must be the rate_limited problem
// with the wanted Retry-After.
func (f *corpusLimitFixture) createOrg(t *testing.T, caller corpusCaller, body, wantRetryAfter string) int {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, f.ts.URL+"/api/v1/orgs", bytes.NewBufferString(body))
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Requested-By", "CVErt-Ops")
	caller(req)
	resp, err := f.ts.Client().Do(req) //nolint:gosec // G704 false positive: the test server's URL
	if err != nil {
		t.Fatalf("POST /orgs: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck // test
	if resp.StatusCode == http.StatusTooManyRequests {
		var problem struct {
			Type string `json:"type"`
		}
		err := json.NewDecoder(resp.Body).Decode(&problem)
		if err != nil || problem.Type != problemTypeRateLimited || resp.Header.Get("Retry-After") != wantRetryAfter {
			t.Errorf("429 with type %q, Retry-After %q (decode error %v); want %s and %q",
				problem.Type, resp.Header.Get("Retry-After"), err, problemTypeRateLimited, wantRetryAfter)
		}
	}
	return resp.StatusCode
}

func TestCreateOrg_LimitedPerUser(t *testing.T) {
	t.Parallel()
	f := newCorpusLimitFixture(t)
	orgID, userID := f.newOrg(t, 0)
	_, otherID := f.newOrg(t, 0)
	session, other := sessionCaller(f.newSession(t, userID)), sessionCaller(f.newSession(t, otherID))
	const valid = `{"name":"Another"}`

	if got := f.createOrg(t, session, `{"name":" "}`, ""); got != http.StatusUnprocessableEntity {
		t.Fatalf("invalid create = %d, want 422", got)
	}
	// The refused body took nothing from the bucket of five.
	for i := range 5 {
		if got := f.createOrg(t, session, valid, ""); got != http.StatusCreated {
			t.Fatalf("create %d = %d, want 201", i+1, got)
		}
	}
	if got := f.createOrg(t, session, valid, "180"); got != http.StatusTooManyRequests {
		t.Errorf("sixth create = %d, want 429", got)
	}
	if got := f.createOrg(t, other, valid, ""); got != http.StatusCreated {
		t.Errorf("another user's create = %d, want 201", got)
	}
	if got := f.get(t, "/api/v1/orgs/"+orgID.String(), session, ""); got != http.StatusOK {
		t.Errorf("another request of the limited user = %d, want 200", got)
	}
	f.nanos.Add(int64(3 * time.Minute))
	if got := f.createOrg(t, session, valid, ""); got != http.StatusCreated {
		t.Errorf("create after the wait = %d, want 201", got)
	}
}

// TestWhoami_SessionLimitedPerUser spends a session's bucket of the /cves routes on whoami.
func TestWhoami_SessionLimitedPerUser(t *testing.T) {
	t.Parallel()
	f := newCorpusLimitFixture(t)
	orgID, userID := f.newOrg(t, 0)
	_, otherID := f.newOrg(t, 0)
	session, other := sessionCaller(f.newSession(t, userID)), sessionCaller(f.newSession(t, otherID))
	const whoami = "/api/v1/whoami"

	for i := range orgRateLimitFromPerMinute(corpusSessionRequestsPerMinute).burst {
		if got := f.get(t, whoami, session, ""); got != http.StatusOK {
			t.Fatalf("whoami %d = %d, want 200", i+1, got)
		}
	}
	for _, path := range []string{whoami, "/api/v1/cves"} {
		if got := f.get(t, path, session, "1"); got != http.StatusTooManyRequests {
			t.Errorf("GET %s past the burst = %d, want 429", path, got)
		}
	}
	if got := f.get(t, whoami, other, ""); got != http.StatusOK {
		t.Errorf("another user's whoami = %d, want 200", got)
	}
	if got := f.get(t, "/api/v1/orgs/"+orgID.String(), session, ""); got != http.StatusOK {
		t.Errorf("the user's org request = %d, want 200", got)
	}
}
