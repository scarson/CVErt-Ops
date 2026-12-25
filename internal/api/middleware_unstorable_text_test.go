// ABOUTME: Tests that a null byte or invalid UTF-8 in the request path or in a query key or value is refused
// ABOUTME: with a 400 problem before any handler runs, and that requests without either pass through.
package api

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/scarson/cvert-ops/internal/testutil"
)

// The details of the problems rejectUnstorableText writes.
const (
	nullByteDetail    = "the request path or query holds a null byte"
	invalidUTF8Detail = "the request path or query holds text that is not valid UTF-8"
)

// assertUnstorableProblem checks that status, contentType and body are the 400
// problem with detail that rejectUnstorableText writes.
func assertUnstorableProblem(t *testing.T, status int, contentType string, body []byte, detail string) {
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
	if problem["status"] != float64(http.StatusBadRequest) || problem["title"] != "Bad Request" || problem["detail"] != detail {
		t.Errorf("problem = %v, want status 400, title Bad Request, detail %q", problem, detail)
	}
}

func TestRejectUnstorableText(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		target  string
		refused string
	}{
		{"null byte in the path", "/api/v1/cves/CVE-2021-44228%00injected", nullByteDetail},
		{"null byte in a query value", "/api/v1/cves?q=a%00b", nullByteDetail},
		{"null byte in a query key", "/api/v1/cves?a%00b=1", nullByteDetail},
		{"null byte in a repeated value after a clean one", "/api/v1/cves?q=clean&q=a%00b", nullByteDetail},
		{"invalid UTF-8 in the path", "/api/v1/cves/CVE-2021-44228%ff", invalidUTF8Detail},
		{"invalid UTF-8 in a query value", "/api/v1/cves?q=a%ffb", invalidUTF8Detail},
		{"half a surrogate pair in a query value", "/api/v1/cves?q=%ed%a0%80", invalidUTF8Detail},
		{"invalid UTF-8 in a query key", "/api/v1/cves?a%c3=1", invalidUTF8Detail},
		{"both", "/api/v1/cves/%ff?q=%00", nullByteDetail},
		{"text of many bytes", "/api/v1/cves/%C3%A9?q=%F0%9F%98%80&%C3%A9=1", ""},
		{"clean path", "/api/v1/cves/CVE-2021-44228", ""},
		{"clean query", "/api/v1/cves?q=log4j&a=1", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			reached := false
			h := rejectUnstorableText(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				reached = true
				w.WriteHeader(http.StatusNoContent)
			}))
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, tc.target, nil))

			if tc.refused == "" {
				if !reached || rec.Code != http.StatusNoContent {
					t.Errorf("reached = %v, status = %d; want the request passed to the next handler", reached, rec.Code)
				}
				return
			}
			if reached {
				t.Error("the next handler ran")
			}
			assertUnstorableProblem(t, rec.Code, rec.Header().Get("Content-Type"), rec.Body.Bytes(), tc.refused)
		})
	}
}

// TestUnstorableTextRefusal_CVERoutes sends null bytes and invalid UTF-8 to the CVE routes of a server
// whose database holds the CVE, so a request that got through would reach the
// store.
func TestUnstorableTextRefusal_CVERoutes(t *testing.T) {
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
	for name, tc := range map[string]struct{ path, detail string }{
		"a null byte in the path":            {"/api/v1/cves/CVE-2021-44228%00injected", nullByteDetail},
		"a null byte in a query value":       {"/api/v1/cves?q=log4j%00x", nullByteDetail},
		"a null byte in a query key":         {"/api/v1/cves?q%00=log4j", nullByteDetail},
		"invalid UTF-8 in the path":          {"/api/v1/cves/CVE-2021-44228%ff/sources", invalidUTF8Detail},
		"invalid UTF-8 in a query value":     {"/api/v1/cves?q=log4j%ff", invalidUTF8Detail},
		"invalid UTF-8 in a repeated filter": {"/api/v1/cves?severity=high&severity=%ff", invalidUTF8Detail},
	} {
		t.Run(name, func(t *testing.T) {
			status, contentType, body := get(t, tc.path)
			assertUnstorableProblem(t, status, contentType, body, tc.detail)
		})
	}
}
