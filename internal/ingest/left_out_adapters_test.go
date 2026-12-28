// ABOUTME: Tests runs over the limit of records left out with the real feed adapters, one for each kind of cursor.
// ABOUTME: Checks that the run after the repair merges every record, and that no run before it counts as a success.
package ingest_test

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/scarson/cvert-ops/internal/feed"
	"github.com/scarson/cvert-ops/internal/feed/generic"
	"github.com/scarson/cvert-ops/internal/feed/ghsa"
	"github.com/scarson/cvert-ops/internal/feed/mitre"
	"github.com/scarson/cvert-ops/internal/feed/osv"
	"github.com/scarson/cvert-ops/internal/ingest"
	"github.com/scarson/cvert-ops/internal/merge"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// zipOf builds an archive with one entry for each CVE ID.
func zipOf(t *testing.T, ids []string, entry func(id string) (name, content string)) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, id := range ids {
		name, content := entry(id)
		w, err := zw.Create(name)
		if err != nil {
			t.Fatalf("create %s: %v", name, err)
		}
		if _, err := io.WriteString(w, content); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("close archive: %v", err)
	}
	return buf.Bytes()
}

// A run over the limit fails with each kind of cursor, a page number, a position in an
// archive or a link to the next page, and so does the run after it. Once the cause is
// repaired, a run reads every refused record and all that the failed ones did not reach.
func TestFeedHandler_LimitWithEveryKindOfCursor(t *testing.T) {
	testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)
	for _, tc := range []struct {
		name     string
		pageSize int
		base     string // the address the adapter requests
		serve    func(ids []string) http.HandlerFunc
		adapter  func(client *http.Client) feed.Adapter
	}{
		{
			name: "page number", pageSize: 20, base: "https://feed.example.com",
			serve: func(ids []string) http.HandlerFunc {
				return func(w http.ResponseWriter, r *http.Request) {
					page, _ := strconv.Atoi(r.URL.Query().Get("page"))
					items := make([]map[string]string, 0, 20)
					for _, id := range ids[min((page-1)*20, len(ids)):min(page*20, len(ids))] {
						items = append(items, map[string]string{"cve": id})
					}
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]any{"items": items})
				}
			},
			adapter: func(client *http.Client) feed.Adapter {
				return generic.NewAdapter(&generic.Config{
					Name: "test-feed", URL: "https://feed.example.com/list", Format: "json", RateLimit: 1000,
					Pagination: generic.PaginationConfig{Type: "offset", PageParam: "page", PageSize: 20},
					Mapping:    generic.MappingConfig{Root: "items", Fields: map[string]string{"cve_id": "cve"}},
				}, client)
			},
		},
		{
			name: "archive of one walk", pageSize: feed.ArchivePageSize, base: "https://github.com",
			serve: func(ids []string) http.HandlerFunc {
				body := zipOf(t, ids, func(id string) (string, string) {
					return "cvelistV5-main/cves/2026/0xxx/" + id + ".json",
						`{"cveMetadata":{"cveId":"` + id + `","state":"PUBLISHED","dateUpdated":"2026-01-01T00:00:00Z"}}`
				})
				return func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(body) }
			},
			adapter: func(client *http.Client) feed.Adapter { return mitre.New(client) },
		},
		{
			name: "archive of a backfill", pageSize: feed.ArchivePageSize, base: "https://osv-vulnerabilities.storage.googleapis.com",
			serve: func(ids []string) http.HandlerFunc {
				body := zipOf(t, ids, func(id string) (string, string) {
					return id + ".json", `{"id":"` + id + `","modified":"2026-01-01T00:00:00Z","summary":"s"}`
				})
				return func(w http.ResponseWriter, r *http.Request) {
					switch r.URL.Path {
					case "/modified_id.csv":
						_, _ = io.WriteString(w, "2026-01-01T00:00:00Z,Go/"+ids[0]+"\n")
						return
					case "/ecosystems.txt":
						_, _ = io.WriteString(w, "Go\n")
						return
					}
					_, _ = w.Write(body)
				}
			},
			adapter: func(client *http.Client) feed.Adapter { return osv.New(client) },
		},
		{
			name: "link in a time window", pageSize: 20, base: "https://api.github.com",
			serve: func(ids []string) http.HandlerFunc {
				return func(w http.ResponseWriter, r *http.Request) {
					start, _ := strconv.Atoi(r.URL.Query().Get("after"))
					items := make([]map[string]string, 0, 20)
					for _, id := range ids[start:min(start+20, len(ids))] {
						items = append(items, map[string]string{"ghsa_id": "GHSA-" + id, "cve_id": id, "updated_at": "2026-01-01T00:00:00Z"})
					}
					if start+20 < len(ids) {
						w.Header().Set("Link", fmt.Sprintf(`<https://api.github.com/advisories?after=%d>; rel="next"`, start+20))
					}
					_ = json.NewEncoder(w).Encode(items)
				}
			},
			adapter: func(client *http.Client) feed.Adapter { return ghsa.New(client) },
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var ids []string
			for i := range 2*tc.pageSize + 15 {
				ids = append(ids, fmt.Sprintf("CVE-2026-%05d", 10000+i))
			}
			srv := httptest.NewServer(tc.serve(ids))
			t.Cleanup(srv.Close)
			db := testutil.NewTestDB(t)

			// Six refused records on the second page and five on the third.
			refused := slices.Concat(ids[tc.pageSize+3:tc.pageSize+9], ids[2*tc.pageSize:2*tc.pageSize+5])
			repaired := false
			var merged []string
			mergeFn := func(ctx context.Context, _ merge.Store, patch feed.CanonicalPatch, source string) error {
				if !repaired && slices.Contains(refused, patch.CVEID) {
					// Refused for its length before the merge uses its store.
					return merge.Ingest(ctx, nil, feed.CanonicalPatch{CVEID: strings.Repeat("a", 1000)}, source)
				}
				merged = append(merged, patch.CVEID)
				return nil
			}
			factory := func(string, *http.Client) (feed.Adapter, error) {
				return tc.adapter(testutil.NewFixtureClient(tc.base, srv)), nil
			}
			handler := ingest.HandlerWithFactory(db.Store, nil, mergeFn, factory)
			job := json.RawMessage(`{"feed_name":"test-feed"}`)

			for run := 1; run <= 2; run++ {
				if err := handler(t.Context(), job); err == nil || !strings.Contains(err.Error(), "11 records cannot be stored") {
					t.Fatalf("run %d: error %v, want one about 11 records", run, err)
				}
				state, err := db.GetFeedSyncState(t.Context(), "test-feed")
				if err != nil {
					t.Fatalf("GetFeedSyncState: %v", err)
				}
				if state.LastSuccessAt != nil || state.ConsecutiveFailures != int32(run) || state.CursorJSON == nil {
					t.Errorf("run %d: last success %v, %d failures, cursor %s; want a failure at the second page", run, state.LastSuccessAt, state.ConsecutiveFailures, state.CursorJSON)
				}
			}
			if slices.Contains(merged, ids[len(ids)-1]) {
				t.Error("a run went on after the eleventh refused record")
			}
			beforeRepair := len(merged)
			repaired = true
			if err := handler(t.Context(), job); err != nil {
				t.Fatalf("run after the repair: %v", err)
			}
			if again := merged[beforeRepair:]; slices.Contains(again, ids[0]) || !slices.Contains(again, ids[tc.pageSize]) {
				t.Error("the run after the repair did not start at the second page")
			}
			slices.Sort(merged)
			if got := slices.Compact(merged); !slices.Equal(got, ids) {
				t.Errorf("%d records merged, want all %d", len(got), len(ids))
			}
		})
	}
}
