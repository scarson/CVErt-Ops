// ABOUTME: Tests that a GHSA page whose body ends early is an error, not a complete page.
// ABOUTME: A server sends the short body once, and the retry must return every advisory.
package ghsa

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/scarson/cvert-ops/internal/testutil/reroute"
)

func TestFetch_IncompletePageIsRetried(t *testing.T) {
	t.Parallel()
	const (
		first  = `{"ghsa_id":"GHSA-good-0001-aaaa","cve_id":"CVE-2025-40001","summary":"ok"}`
		second = `{"ghsa_id":"GHSA-good-0002-bbbb","cve_id":"CVE-2025-40002","summary":"ok"}`
	)
	tests := []struct{ name, body string }{
		{"no body", ``},
		{"ends after the opening bracket", `[`},
		{"ends after a record", `[` + first},
		{"ends after a comma", `[` + first + `,`},
		{"ends before the closing bracket", `[` + first + `,` + second},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			requests := 0
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				requests++
				body := tt.body
				if requests > 1 {
					body = `[` + first + `,` + second + `]`
				}
				_, _ = w.Write([]byte(body))
			}))
			defer ts.Close()
			adapter := New(&http.Client{Transport: reroute.To(ts.URL)})
			cursor := json.RawMessage(`{"since":"2025-01-01T00:00:00Z"}`)

			if res, err := adapter.Fetch(context.Background(), cursor); err == nil {
				t.Fatalf("short body returned %d patches and cursor %s, want an error", len(res.Patches), res.NextCursor)
			}
			res, err := adapter.Fetch(context.Background(), cursor)
			if err != nil {
				t.Fatalf("retry: %v", err)
			}
			if len(res.Patches) != 2 {
				t.Errorf("retry returned %d patches, want 2", len(res.Patches))
			}
		})
	}
}
