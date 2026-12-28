// ABOUTME: Tests that an NVD page without a complete body is an error, not a complete page.
// ABOUTME: A server sends the short body once, and the retry must return every record.
package nvd

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"golang.org/x/time/rate"

	"github.com/scarson/cvert-ops/internal/testutil/reroute"
)

func TestFetch_IncompletePageIsRetried(t *testing.T) {
	t.Parallel()
	const (
		head     = `{"totalResults":2,"timestamp":"2024-06-01T12:00:00.000",`
		first    = `{"cve":{"id":"CVE-2024-0001","vulnStatus":"Analyzed"}}`
		second   = `{"cve":{"id":"CVE-2024-0002","vulnStatus":"Analyzed"}}`
		complete = head + `"vulnerabilities":[` + first + `,` + second + `]}`
	)
	tests := []struct{ name, body string }{
		{"no body", ``},
		{"not an object", `[]`},
		{"ends after the metadata", head},
		{"no vulnerabilities array", `{"totalResults":2,"timestamp":"2024-06-01T12:00:00.000"}`},
		{"null vulnerabilities", head + `"vulnerabilities":null}`},
		{"vulnerabilities is an object", head + `"vulnerabilities":{}}`},
		{"no result count", `{"vulnerabilities":[` + first + `,` + second + `]}`},
		{"null result count", `{"totalResults":null,"vulnerabilities":[` + first + `,` + second + `]}`},
		{"ends after the opening bracket", head + `"vulnerabilities":[`},
		{"ends after a record", head + `"vulnerabilities":[` + first},
		{"ends after a comma", head + `"vulnerabilities":[` + first + `,`},
		{"ends before the closing brace", head + `"vulnerabilities":[` + first + `,` + second + `]`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			requests := 0
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				requests++
				body := tt.body
				if requests > 1 {
					body = complete
				}
				_, _ = w.Write([]byte(body))
			}))
			defer ts.Close()
			adapter := &Adapter{
				client:      &http.Client{Transport: reroute.To(ts.URL)},
				rateLimiter: rate.NewLimiter(rate.Inf, 1),
			}

			var cursor json.RawMessage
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
