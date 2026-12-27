// ABOUTME: Tests what a custom feed reports when its records, its CVE IDs or its whole layout are not what the config expects.
// ABOUTME: Covers JSON feeds, read as a stream and from a buffer, and CSAF documents and indexes.
package generic

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/scarson/cvert-ops/internal/feed"
	"github.com/scarson/cvert-ops/internal/testutil"
	"github.com/scarson/cvert-ops/internal/testutil/defaultlog"
)

// jsonFeed returns an adapter for a JSON feed that answers every request with body.
func jsonFeed(t *testing.T, root, idPath, body string) *Adapter {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)
	return NewAdapter(&Config{
		Name: "custom", URL: srv.URL, Format: "json", RateLimit: 1000, Timeout: "5s",
		Pagination: PaginationConfig{Type: "offset", PageParam: "page"},
		Mapping:    MappingConfig{Root: root, Fields: map[string]string{"cve_id": idPath}},
	}, srv.Client())
}

// An element without fields is unreadable, unless it is itself the CVE ID that the mapping
// names. An object without an ID is an advisory about no CVE.
func TestAdapter_CountsUnreadableRecords(t *testing.T) {
	defaultlog.Replace(t, slog.DiscardHandler)
	for _, tc := range []struct {
		name, idPath, records         string
		want                          []string
		wantUnreadable, wantMalformed int
	}{
		{"other elements", "cve", `[{"cve":"CVE-2026-0001"},"text",7,null,true,{"cve":"CVE-2026-0002"}]`, []string{"CVE-2026-0001", "CVE-2026-0002"}, 4, 0},
		{"advisories about no CVE", "cve", `[{},{"cve":""},{"cve":null},[],{"cve":"X1"}]`, []string{}, 0, 1},
		{"a list of IDs", "@this", `["CVE-2026-0001","X1","CVE-2026-0002"]`, []string{"CVE-2026-0001", "CVE-2026-0002"}, 0, 1},
	} {
		for root, body := range map[string]string{"items": `{"items":%s}`, "data.items": `{"data":{"items":%s}}`} {
			result, err := jsonFeed(t, root, tc.idPath, fmt.Sprintf(body, tc.records)).Fetch(context.Background(), nil)
			require.NoError(t, err, "%s at %s", tc.name, root)
			assert.Equal(t, tc.want, cveIDs(result.Patches), "%s at %s", tc.name, root)
			assert.Equal(t, tc.wantUnreadable, result.Unreadable.Count, "%s at %s", tc.name, root)
			assert.Equal(t, tc.wantMalformed, result.MalformedIDs, "%s at %s", tc.name, root)
		}
	}
}

// A first page without the array of records is a changed layout when the records are at
// another place, or when something else is at the root path.
func TestAdapter_FirstPageWithTheRecordsElsewhereFails(t *testing.T) {
	t.Parallel()
	for _, root := range []string{"items", "data.items"} {
		for _, body := range []string{
			`{"entries":[{"cve":"CVE-2026-0001"}]}`,
			`{"result":{"entries":[{"cve":"CVE-2026-0001"}]},"total":1}`,
			`{"items":{"cve":"CVE-2026-0001"},"data":{"items":{"cve":"CVE-2026-0001"}}}`,
			`{"items":"CVE-2026-0001","data":{"items":"CVE-2026-0001"}}`,
		} {
			_, err := jsonFeed(t, root, "cve", body).Fetch(context.Background(), nil)
			if assert.Error(t, err, "%s of %s", root, body) {
				assert.NotContains(t, err.Error(), "CVE-2026-0001")
			}
		}
	}
}

// Past the last record, a page without the array ends the feed whatever else it holds.
func TestAdapter_LaterPageWithoutTheRootArrayEndsTheFeed(t *testing.T) {
	t.Parallel()
	for _, root := range []string{"items", "data.items"} {
		result, err := jsonFeed(t, root, "cve", `{"message":"nothing after CVE-2026-0001"}`).Fetch(context.Background(), []byte(`{"page":2}`))
		require.NoError(t, err)
		assert.True(t, result.LastPage)
		assert.JSONEq(t, `{}`, string(result.NextCursor))
	}
}

// Both ways to read a page end the feed at null, whatever the page says of a next one.
func TestAdapter_NullInPlaceOfTheArrayEndsTheFeed(t *testing.T) {
	t.Parallel()
	for _, root := range []string{"items", "data.items"} {
		a := jsonFeed(t, root, "cve", `{"items":null,"data":{"items":null},"next":"p2"}`)
		a.cfg.Pagination = PaginationConfig{Type: "cursor", CursorPath: "next", CursorParam: "after"}
		result, err := a.Fetch(context.Background(), nil)
		require.NoError(t, err)
		assert.True(t, result.LastPage)
		assert.JSONEq(t, `{}`, string(result.NextCursor))
	}
}

func TestAdapter_ResponseOverTheSizeLimitSaysSo(t *testing.T) {
	t.Parallel()
	const body = `{"items":[{"cve":"CVE-2026-0001"}],"data":{"items":[{"cve":"CVE-2026-0001"}]}}`
	for _, root := range []string{"items", "data.items"} {
		a := jsonFeed(t, root, "cve", body)
		a.maxBody = int64(len(body))
		_, err := a.Fetch(context.Background(), nil)
		require.NoError(t, err)
		a.maxBody--
		_, err = a.Fetch(context.Background(), nil)
		assert.ErrorIs(t, err, feed.ErrBodyTooLarge)
	}
}

// Sources say in several ways that they have no records: an empty array, null, as Go
// encodes an empty slice, no array at all, or 204 No Content.
func TestAdapter_AnswerWithoutRecordsIsAnEmptyFeed(t *testing.T) {
	defaultlog.Replace(t, slog.DiscardHandler)
	for _, root := range []string{"items", "data.items"} {
		for _, body := range []string{
			`{"items":[],"data":{"items":[]}}`,
			`{"total":0,"items":null,"data":{"items":null}}`,
			`{"data":null,"total":0,"kinds":["cve"],"others":[]}`,
			`{}`,
			"", // 204
		} {
			for _, cursor := range []string{``, `{"page":2}`} {
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					if body == "" {
						w.WriteHeader(http.StatusNoContent)
						return
					}
					w.Header().Set("Content-Type", "application/json")
					_, _ = io.WriteString(w, body)
				}))
				a := jsonFeed(t, root, "cve", "")
				a.cfg.URL = srv.URL
				result, err := a.Fetch(context.Background(), []byte(cursor))
				srv.Close()
				if assert.NoError(t, err, "%s of %q after %q", root, body, cursor) {
					assert.Empty(t, result.Patches)
					assert.Zero(t, result.Unreadable.Count)
					assert.True(t, result.LastPage)
					assert.JSONEq(t, `{}`, string(result.NextCursor), "the next run reads the feed from its first page")
				}
			}
		}
	}
}

// A CSAF document can name another ID in place of a CVE ID. It is left out and reported, once
// for each document that names it, and the document's summary, which describes that flaw
// too, does not become the description of the CVE.
func TestDocumentPatches_MalformedCVEIDs(t *testing.T) {
	t.Parallel()
	d, err := documentPatches([]byte(`{
		"document": {"tracking": {"id": "A"}, "notes": [{"category": "summary", "text": "two flaws"}]},
		"vulnerabilities": [
			{"cve": "CVE-2026-0001", "title": "The CVE's flaw"},
			{"cve": "CVE-2026-X1"}, {"cve": "CVE-2026-X1"}, {"cve": "cve-2026-0002"}]
	}`), testDocURL)
	require.NoError(t, err)
	assert.Equal(t, []string{"CVE-2026-0001"}, cveIDs(d.patches))
	assert.Equal(t, "The CVE's flaw", *d.patches[0].DescriptionPrimary)
	assert.Equal(t, 2, d.malformed.count)

	draft, err := documentPatches([]byte(`{"document": {"tracking": {"id": "A", "status": "draft"}}, "vulnerabilities": [{"cve": "X"}]}`), testDocURL)
	require.NoError(t, err)
	assert.Zero(t, draft.malformed.count, "a draft is passed over whole")
}

// An index feed reports a document's malformed IDs with the page that first reads the
// document, not again for its later pages or while it is unchanged.
func TestCSAFWalk_ReportsMalformedCVEIDsOnce(t *testing.T) {
	logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, &slog.HandlerOptions{Level: slog.LevelWarn})
	site := newVendorSite(t)
	site.set("a.json,2026-12-01T00:00:00Z\nb.json,2026-12-02T00:00:00Z\n", map[string]string{
		"/csaf/a.json": csafDoc("A", "CVE-2026-0001", "X1", "CVE-2026-0002", "CVE-2026-0003"),
		"/csaf/b.json": csafDoc("B", "X1", "X2"),
	})
	a := site.adapter(csafIndexChangesCSV, func(c *CSAFConfig) { c.PatchesPerPage = 2 })

	var cursor []byte
	run := func() (malformed []int) {
		for {
			res, err := a.Fetch(context.Background(), cursor)
			require.NoError(t, err)
			cursor = res.NextCursor
			malformed = append(malformed, res.MalformedIDs)
			if res.LastPage {
				return malformed
			}
		}
	}
	assert.Equal(t, []int{1, 2}, run())
	assert.Len(t, logs.JSONRecords(t, "msg", "generic feed: records with a malformed CVE ID left out"), 2)

	site.set("a.json,2026-12-03T00:00:00Z\nb.json,2026-12-04T00:00:00Z\n", nil)
	assert.Equal(t, []int{0}, run(), "the documents are listed as changed and are not")
}

func TestAdapter_SingleCSAFDocumentReportsMalformedCVEIDs(t *testing.T) {
	defaultlog.Replace(t, slog.DiscardHandler)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, csafDoc("A", "CVE-2026-0001", "X1"))
	}))
	defer srv.Close()
	result, err := NewAdapter(&Config{Name: "custom", URL: srv.URL, Format: "csaf", RateLimit: 1000}, srv.Client()).Fetch(context.Background(), nil)
	require.NoError(t, err)
	assert.Equal(t, []string{"CVE-2026-0001"}, cveIDs(result.Patches))
	assert.Equal(t, 1, result.MalformedIDs)
}

// An index none of whose entries can be used fails the run; one with some reads those.
func TestCSAFWalk_IndexWithoutAUsableEntryFails(t *testing.T) {
	defaultlog.Replace(t, slog.DiscardHandler)
	site := newVendorSite(t)
	docs := map[string]string{"/csaf/a.json": csafDoc("A", "CVE-2026-0001")}
	const elsewhere, noTime = "https://other.example.com/a.json,2026-12-01T00:00:00Z\n", "a.json,yesterday\n"
	for index, wantError := range map[string]bool{
		"":                 false,
		elsewhere:          true,
		noTime:             true,
		elsewhere + noTime: true,
		elsewhere + noTime + "a.json,2026-12-01T00:00:00Z\n": false,
	} {
		site.set(index, docs)
		_, err := site.adapter(csafIndexChangesCSV, nil).Fetch(context.Background(), nil)
		assert.Equal(t, wantError, err != nil, "index %q: %v", index, err)
	}
}
