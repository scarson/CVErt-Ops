// ABOUTME: Tests that a generic JSON page whose body ends early is an error, not a complete page.
// ABOUTME: Cuts a page at every byte, for both parsers, with the next-page cursor after the records.
package generic

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestAdapter_IncompletePageIsAnError(t *testing.T) {
	t.Parallel()
	tests := []struct{ name, root, body string }{
		{"streamed", "items", `{"total":2,"items":[{"cve":"CVE-2024-0001"},{"cve":"CVE-2024-0002"}],"next":"p2"}`},
		{"buffered", "data.items", `{"data":{"items":[{"cve":"CVE-2024-0001"},{"cve":"CVE-2024-0002"}]},"next":"p2"}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var body string
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(body))
			}))
			defer ts.Close()
			adapter := NewAdapter(&Config{
				Name: "cut-feed", URL: ts.URL, Format: "json", RateLimit: 1e6,
				Mapping:    MappingConfig{Root: tt.root, Fields: map[string]string{"cve_id": "cve"}},
				Pagination: PaginationConfig{Type: "cursor", CursorPath: "next", CursorParam: "after"},
			}, ts.Client())

			for cut := range len(tt.body) {
				body = tt.body[:cut]
				if result, err := adapter.Fetch(context.Background(), nil); err == nil {
					t.Errorf("body %q returned %d patches, last page %v, want an error", body, len(result.Patches), result.LastPage)
				}
			}
			body = tt.body
			result, err := adapter.Fetch(context.Background(), nil)
			if err != nil || len(result.Patches) != 2 || result.LastPage {
				t.Errorf("complete body: result %+v, error %v, want 2 patches and another page", result, err)
			}
		})
	}
}
