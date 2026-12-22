// ABOUTME: Test fixture that serves the API for one enterprise org with its owner signed in.
// ABOUTME: Sends requests under the org's path and returns their status and body.
package api

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"golang.org/x/time/rate"

	"github.com/scarson/cvert-ops/internal/testutil"
)

// orgAPI is a server with an enterprise org and its owner signed in.
type orgAPI struct {
	srv   *Server
	ts    *httptest.Server
	db    *testutil.TestDB
	orgID string
	owner string // the owner's access token
}

func newOrgAPI(t *testing.T) *orgAPI {
	t.Helper()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newSSOServer(t, db)
	// Tests that sign in several users make more authentication calls than the limiter allows.
	srv.rateLimiter.Stop()
	srv.rateLimiter = newIPRateLimiter(rate.Limit(100), 100, time.Minute)

	reg := doRegister(t, ctx, ts, "owner@example.com", "test-password-1234")
	if err := db.UpdateOrgTier(ctx, mustParseUUID(t, reg.OrgID), "enterprise"); err != nil {
		t.Fatalf("set tier: %v", err)
	}
	login := doLogin(t, ctx, ts, "owner@example.com", "test-password-1234")
	defer login.Body.Close() //nolint:errcheck,gosec // G104
	return &orgAPI{srv: srv, ts: ts, db: db, orgID: reg.OrgID, owner: cookieValue(login, "access_token")}
}

// call sends a request under the org with the given access token ("" body sends none)
// and returns the status and the response body.
func (o *orgAPI) call(t *testing.T, token, method, path, body string) (int, []byte) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, o.ts.URL+"/api/v1/orgs/"+o.orgID+path, bytes.NewBufferString(body))
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Cookie", "access_token="+token)
	req.Header.Set("X-Requested-By", "CVErt-Ops")
	resp, err := o.ts.Client().Do(req) //nolint:gosec // G704: httptest server URL
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close() //nolint:errcheck
	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read %s %s: %v", method, path, err)
	}
	return resp.StatusCode, respBody
}

// must is call as the owner that fails the test unless the status is want.
func (o *orgAPI) must(t *testing.T, method, path, body string, want int) []byte {
	t.Helper()
	status, respBody := o.call(t, o.owner, method, path, body)
	if status != want {
		t.Fatalf("%s %s %s: got %d, want %d (body %s)", method, path, body, status, want, respBody)
	}
	return respBody
}
