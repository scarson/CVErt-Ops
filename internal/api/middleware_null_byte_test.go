// ABOUTME: Tests that a null byte in the request path or in a query key or value is refused with
// ABOUTME: a 400 problem before any handler runs, and that requests without one pass through.
package api

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/scarson/cvert-ops/internal/testutil"
)

// nullByteDetail is the detail of the problem rejectNullBytes writes.
const nullByteDetail = "the request path or query holds a null byte"

// assertNullByteProblem checks that status, contentType and body are the 400
// problem rejectNullBytes writes.
func assertNullByteProblem(t *testing.T, status int, contentType string, body []byte) {
	t.Helper()
	if status != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400; body: %s", status, body)
	}
	if contentType != "application/problem+json" {
		t.Errorf("Content-Type = %q, want application/problem+json", contentType)
	}
	var problem map[string]any
	if err := json.Unmarshal(body, &problem); err != nil {
		t.Fatalf("decode problem %q: %v", body, err)
	}
	if problem["status"] != float64(http.StatusBadRequest) || problem["title"] != "Bad Request" || problem["detail"] != nullByteDetail {
		t.Errorf("problem = %v, want status 400, title Bad Request, detail %q", problem, nullByteDetail)
	}
}

func TestRejectNullBytes(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		target  string
		refused bool
	}{
		{"null byte in the path", "/api/v1/cves/CVE-2021-44228%00injected", true},
		{"null byte in a query value", "/api/v1/cves?q=a%00b", true},
		{"null byte in a query key", "/api/v1/cves?a%00b=1", true},
		{"null byte in a repeated value after a clean one", "/api/v1/cves?q=clean&q=a%00b", true},
		{"clean path", "/api/v1/cves/CVE-2021-44228", false},
		{"clean query", "/api/v1/cves?q=log4j&a=1", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			reached := false
			h := rejectNullBytes(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				reached = true
				w.WriteHeader(http.StatusNoContent)
			}))
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, tc.target, nil))

			if !tc.refused {
				if !reached || rec.Code != http.StatusNoContent {
					t.Errorf("reached = %v, status = %d; want the request passed to the next handler", reached, rec.Code)
				}
				return
			}
			if reached {
				t.Error("the next handler ran")
			}
			assertNullByteProblem(t, rec.Code, rec.Header().Get("Content-Type"), rec.Body.Bytes())
		})
	}
}

// TestNullByteRefusal_CVERoutes sends null bytes to the CVE routes of a server
// whose database holds the CVE, so a request that got through would reach the
// store.
func TestNullByteRefusal_CVERoutes(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ts, token := newCVETestServer(t, db)
	db.SeedTestCVE(t, "CVE-2021-44228", "CRITICAL", nil)

	get := func(t *testing.T, path string) (int, string, []byte) {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, ts.URL+path, nil)
		if err != nil {
			t.Fatalf("new request: %v", err)
		}
		req.Header.Set("Cookie", "access_token="+token)
		resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive: ts.URL is httptest.Server, not user input
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		defer resp.Body.Close() //nolint:errcheck
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("read body: %v", err)
		}
		return resp.StatusCode, resp.Header.Get("Content-Type"), body
	}

	t.Run("the CVE without a null byte", func(t *testing.T) {
		status, _, body := get(t, "/api/v1/cves/CVE-2021-44228")
		if status != http.StatusOK {
			t.Fatalf("status = %d, want 200; body: %s", status, body)
		}
		var detail struct {
			CVEID string `json:"cve_id"`
		}
		if err := json.Unmarshal(body, &detail); err != nil || detail.CVEID != "CVE-2021-44228" {
			t.Errorf("cve_id = %q (decode error %v), want CVE-2021-44228", detail.CVEID, err)
		}
	})
	for name, path := range map[string]string{
		"a null byte in the path":      "/api/v1/cves/CVE-2021-44228%00injected",
		"a null byte in a query value": "/api/v1/cves?q=log4j%00x",
		"a null byte in a query key":   "/api/v1/cves?q%00=log4j",
	} {
		t.Run(name, func(t *testing.T) {
			status, contentType, body := get(t, path)
			assertNullByteProblem(t, status, contentType, body)
		})
	}
}
