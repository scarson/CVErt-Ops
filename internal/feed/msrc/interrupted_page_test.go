// ABOUTME: Tests that a page of CSAF documents keeps what it read when a document cannot be fetched.
// ABOUTME: Covers the cursor of the shorter page, the page after it, and the end of a page at its time budget.
package msrc

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"golang.org/x/time/rate"

	"github.com/scarson/cvert-ops/internal/feed"
	"github.com/scarson/cvert-ops/internal/testutil/reroute"
)

func TestFetch_KeepsTheDocumentsBeforeOneThatFails(t *testing.T) {
	t.Parallel()
	paths := []string{"2026/a.json", "2026/b.json", "2026/c.json"}
	for name, fail := range map[string]func(http.ResponseWriter){
		"an error status":    func(w http.ResponseWriter) { w.WriteHeader(http.StatusInternalServerError) },
		"another document":   func(w http.ResponseWriter) { _, _ = w.Write([]byte(`<html>`)) },
		"a connection cut":   func(http.ResponseWriter) { panic(http.ErrAbortHandler) },
		"a source too busy":  func(w http.ResponseWriter) { w.Header().Set("Retry-After", "7200"); w.WriteHeader(429) },
		"an answer too long": func(w http.ResponseWriter) { _, _ = w.Write(make([]byte, maxCSAFDocSize+1)) },
	} {
		for failing := range paths {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				var repaired atomic.Bool
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					switch {
					case strings.HasSuffix(r.URL.Path, "changes.csv"):
						for _, path := range paths {
							_, _ = w.Write([]byte(`"` + path + `","2026-01-01T00:00:00Z"` + "\n"))
						}
					case !repaired.Load() && strings.HasSuffix(r.URL.Path, paths[failing]):
						fail(w)
					default:
						_, _ = w.Write([]byte(minimalCSAFDoc))
					}
				}))
				defer srv.Close()
				a := New(&http.Client{Transport: reroute.To(srv.URL)})
				a.rateLimiter = rate.NewLimiter(rate.Inf, 1)

				result, err := a.Fetch(t.Context(), nil)
				var cursor json.RawMessage
				if failing == 0 {
					if err == nil || !strings.Contains(err.Error(), paths[0]) {
						t.Errorf("Fetch = %+v, %v; want an error that names the first document", result, err)
					}
				} else {
					if err != nil {
						t.Fatal(err)
					}
					if len(result.Patches) != failing || result.LastPage || result.Interrupted == nil || !strings.Contains(result.Interrupted.Error(), paths[failing]) {
						t.Errorf("%d patches, last page %v, interrupted by %v; want %d, false and %s", len(result.Patches), result.LastPage, result.Interrupted, failing, paths[failing])
					}
					want := Cursor{LastUpdated: "2026-01-01T00:00:00Z", LastPath: paths[failing-1]}
					var got Cursor
					if err := json.Unmarshal(result.NextCursor, &got); err != nil || got != want {
						t.Errorf("cursor = %+v, %v; want %+v", got, err, want)
					}
					cursor = result.NextCursor
				}

				repaired.Store(true)
				result, err = a.Fetch(t.Context(), cursor)
				if err != nil {
					t.Fatal(err)
				}
				if len(result.Patches) != len(paths)-failing || !result.LastPage || result.Interrupted != nil {
					t.Errorf("next page: %d patches, last page %v, interrupted by %v; want the other %d", len(result.Patches), result.LastPage, result.Interrupted, len(paths)-failing)
				}
			})
		}
	}
}

// A page ends after its time, with at least one document, and says that it is not the last.
func TestFetch_PageEndsAtItsTimeBudget(t *testing.T) {
	t.Parallel()
	s, a := newListingServer(t, map[string]string{"2026/a.json": "2026-01-01T00:00:00Z", "2026/b.json": "2026-01-02T00:00:00Z"})
	if a.pageBudget != feed.PageBudget {
		t.Errorf("page budget = %v, want %v", a.pageBudget, feed.PageBudget)
	}
	a.pageBudget = 0
	result, err := a.Fetch(t.Context(), nil)
	if err != nil || len(result.Patches) != 1 || result.LastPage || result.Interrupted != nil {
		t.Fatalf("Fetch = %+v, %v; want one patch and more pages", result, err)
	}
	result, err = a.Fetch(t.Context(), result.NextCursor)
	if err != nil || len(result.Patches) != 1 || !result.LastPage {
		t.Errorf("second Fetch = %+v, %v; want the last patch", result, err)
	}
	if want := []string{"2026/a.json", "2026/b.json"}; !slices.Equal(s.downloaded, want) {
		t.Errorf("downloaded %v, want %v", s.downloaded, want)
	}
}
