// ABOUTME: Tests for walking a CSAF index (changes.csv, ROLIE, RSS) page by page in the generic adapter.
// ABOUTME: Covers the document ledger, re-stamps, late entries, split documents, RSS passes, URL rules and caps.
package generic

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/scarson/cvert-ops/internal/feed"
)

// vendorSite serves a CSAF index and documents over TLS and records requests.
type vendorSite struct {
	t   *testing.T
	srv *httptest.Server

	mu       sync.Mutex
	index    string            // body served at /csaf/index
	docs     map[string]string // path -> body
	etags    map[string]string // path -> ETag
	requests []string          // paths requested, in order
	headers  []http.Header     // request headers, in order
}

func newVendorSite(t *testing.T) *vendorSite {
	t.Helper()
	s := &vendorSite{t: t, docs: map[string]string{}, etags: map[string]string{}}
	s.srv = httptest.NewTLSServer(http.HandlerFunc(s.serve))
	t.Cleanup(s.srv.Close)
	return s
}

func (s *vendorSite) serve(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.requests = append(s.requests, r.URL.Path)
	s.headers = append(s.headers, r.Header.Clone())
	if r.URL.Path == "/csaf/index" {
		fmt.Fprint(w, s.index)
		return
	}
	body, ok := s.docs[r.URL.Path]
	if !ok {
		http.NotFound(w, r)
		return
	}
	if etag := s.etags[r.URL.Path]; etag != "" {
		if r.Header.Get("If-None-Match") == etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", etag)
	}
	w.Header().Set("Content-Type", "application/json")
	fmt.Fprint(w, body)
}

func (s *vendorSite) set(index string, docs map[string]string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.index = index
	for k, v := range docs {
		s.docs[k] = v
	}
}

func (s *vendorSite) docRequests() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for _, p := range s.requests {
		if p != "/csaf/index" {
			out = append(out, p)
		}
	}
	return out
}

func (s *vendorSite) resetRequests() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.requests, s.headers = nil, nil
}

func (s *vendorSite) adapter(index string, mutate func(*CSAFConfig)) *Adapter {
	cfg := &Config{
		Name: "vendor", URL: s.srv.URL + "/csaf/index", Format: "csaf", RateLimit: 1000, Timeout: "5s",
		CSAF: CSAFConfig{Index: index, DocumentsPerPage: 100, PatchesPerPage: 500},
	}
	if index == csafIndexRSS {
		cfg.CSAF.LinkElement = "link"
	}
	if mutate != nil {
		mutate(&cfg.CSAF)
	}
	require.NoError(s.t, cfg.Validate())
	return NewAdapter(cfg, s.srv.Client())
}

// csafDoc builds a CSAF document naming the given CVEs.
func csafDoc(trackingID string, cves ...string) string {
	vulns := make([]string, 0, len(cves))
	for _, c := range cves {
		vulns = append(vulns, fmt.Sprintf(`{"cve": %q, "notes": [{"category": "description", "text": "about %s"}]}`, c, c))
	}
	return fmt.Sprintf(`{"document": {"category": "csaf_security_advisory", "tracking": {"id": %q, "status": "final"}}, "vulnerabilities": [%s]}`,
		trackingID, strings.Join(vulns, ","))
}

func cveIDs(patches []feed.CanonicalPatch) []string {
	ids := make([]string, 0, len(patches))
	for _, p := range patches {
		ids = append(ids, p.CVEID)
	}
	return ids
}

// fetchAll pages through one run the way the ingest handler does and returns
// each page's CVE IDs and the final cursor.
func fetchAll(t *testing.T, a *Adapter, cursor json.RawMessage) ([][]string, json.RawMessage) {
	t.Helper()
	var pages [][]string
	for i := 0; i < 50; i++ {
		res, err := a.Fetch(context.Background(), cursor)
		require.NoError(t, err)
		require.NotNil(t, res.NextCursor, "a page must always carry a cursor")
		pages = append(pages, cveIDs(res.Patches))
		cursor = res.NextCursor
		if res.LastPage {
			return pages, cursor
		}
	}
	require.FailNow(t, "run did not reach its last page")
	return nil, nil
}

func TestCSAFWalk_ChangesCSVBackfillPagesOldestFirst(t *testing.T) {
	t.Parallel()
	site := newVendorSite(t)
	site.set(`"2026/b.json","2026-12-02T00:00:00Z"
2026/a.json,2026-12-01T00:00:00.000Z
2026/c.json,2026-12-03T00:00:00Z
`, map[string]string{
		"/csaf/2026/a.json": csafDoc("A", "CVE-2026-0001"),
		"/csaf/2026/b.json": csafDoc("B", "CVE-2026-0002"),
		"/csaf/2026/c.json": csafDoc("C", "CVE-2026-0003"),
	})
	a := site.adapter(csafIndexChangesCSV, func(c *CSAFConfig) { c.DocumentsPerPage = 2 })

	pages, cursor := fetchAll(t, a, nil)
	assert.Equal(t, [][]string{{"CVE-2026-0001", "CVE-2026-0002"}, {"CVE-2026-0003"}}, pages)

	// A later run with an unchanged index fetches no document.
	site.resetRequests()
	pages, _ = fetchAll(t, a, cursor)
	assert.Equal(t, [][]string{{}}, pages)
	assert.Empty(t, site.docRequests())
}

func TestCSAFWalk_RestampWithoutChangeEmitsNothing(t *testing.T) {
	t.Parallel()
	site := newVendorSite(t)
	site.set("2026/a.json,2026-12-01T00:00:00Z\n", map[string]string{"/csaf/2026/a.json": csafDoc("A", "CVE-2026-0001")})
	a := site.adapter(csafIndexChangesCSV, nil)
	_, cursor := fetchAll(t, a, nil)

	// The vendor regenerates its files: new index time, same content.
	site.set("2026/a.json,2026-12-08T00:00:00Z\n", nil)
	site.resetRequests()
	pages, cursor := fetchAll(t, a, cursor)
	assert.Equal(t, [][]string{{}}, pages)
	assert.Equal(t, []string{"/csaf/2026/a.json"}, site.docRequests(), "a re-stamped document is checked")

	// A revision with new content is merged.
	site.set("2026/a.json,2026-12-09T00:00:00Z\n", map[string]string{"/csaf/2026/a.json": csafDoc("A", "CVE-2026-0001", "CVE-2026-0009")})
	pages, _ = fetchAll(t, a, cursor)
	assert.Equal(t, [][]string{{"CVE-2026-0001", "CVE-2026-0009"}}, pages)
}

func TestCSAFWalk_SummaryRevisionEmitsOnlyWhereTheSummaryIsADescription(t *testing.T) {
	t.Parallel()
	// cisco.json's CVE has no description note, so the summary is its
	// description; own.json's CVE has its own.
	doc := func(trackingID, cve, summary, vulnNotes string) string {
		return fmt.Sprintf(`{"document": {"tracking": {"id": %q, "status": "final"}, "notes": [{"category": "summary", "text": %q}]},
			"vulnerabilities": [{"cve": %q, "notes": [%s]}]}`, trackingID, summary, cve, vulnNotes)
	}
	const own = `{"category": "description", "text": "own text"}`
	site := newVendorSite(t)
	site.set("2026/cisco.json,2026-12-01T00:00:00Z\n2026/own.json,2026-12-01T00:00:00Z\n", map[string]string{
		"/csaf/2026/cisco.json": doc("C", "CVE-2026-0001", "first", ""),
		"/csaf/2026/own.json":   doc("O", "CVE-2026-0002", "first", own),
	})
	a := site.adapter(csafIndexChangesCSV, nil)
	pages, cursor := fetchAll(t, a, nil)
	assert.Equal(t, [][]string{{"CVE-2026-0001", "CVE-2026-0002"}}, pages)

	// Both summaries are revised and both documents re-stamped.
	site.set("2026/cisco.json,2026-12-08T00:00:00Z\n2026/own.json,2026-12-08T00:00:00Z\n", map[string]string{
		"/csaf/2026/cisco.json": doc("C", "CVE-2026-0001", "revised", ""),
		"/csaf/2026/own.json":   doc("O", "CVE-2026-0002", "revised", own),
	})
	res, err := a.Fetch(context.Background(), cursor)
	require.NoError(t, err)
	require.True(t, res.LastPage)
	require.Len(t, res.Patches, 1, "only the document whose summary is a description has new content")
	assert.Equal(t, "CVE-2026-0001", res.Patches[0].CVEID)
	require.NotNil(t, res.Patches[0].DescriptionPrimary)
	assert.Equal(t, "revised", *res.Patches[0].DescriptionPrimary)
}

func TestCSAFWalk_UnchangedDocumentsDoNotEndAPageEarly(t *testing.T) {
	t.Parallel()
	// The ingest handler ends a run on an empty page, so a page that is not
	// the last must hold a patch: unchanged documents do not count against
	// documents_per_page while the page is empty.
	site := newVendorSite(t)
	site.set("a.json,2026-12-01T00:00:00Z\nb.json,2026-12-02T00:00:00Z\nc.json,2026-12-03T00:00:00Z\n", map[string]string{
		"/csaf/a.json": csafDoc("A", "CVE-2026-0001"),
		"/csaf/b.json": csafDoc("B", "CVE-2026-0002"),
		"/csaf/c.json": csafDoc("C", "CVE-2026-0003"),
	})
	a := site.adapter(csafIndexChangesCSV, func(c *CSAFConfig) { c.DocumentsPerPage = 1 })
	_, cursor := fetchAll(t, a, nil)

	// Re-stamp all three; only c changes.
	site.set("a.json,2026-12-08T00:00:00Z\nb.json,2026-12-08T00:00:01Z\nc.json,2026-12-08T00:00:02Z\n",
		map[string]string{"/csaf/c.json": csafDoc("C", "CVE-2026-0003", "CVE-2026-0004")})
	res, err := a.Fetch(context.Background(), cursor)
	require.NoError(t, err)
	assert.Equal(t, []string{"CVE-2026-0003", "CVE-2026-0004"}, cveIDs(res.Patches))
	assert.True(t, res.LastPage)
}

func TestCSAFWalk_EmptyStretchPastBudgetEndsTheRunAndResumes(t *testing.T) {
	t.Parallel()
	site := newVendorSite(t)
	site.set("a.json,2026-12-01T00:00:00Z\nb.json,2026-12-02T00:00:00Z\n", map[string]string{
		"/csaf/a.json": csafDoc("A", "CVE-2026-0001"),
		"/csaf/b.json": csafDoc("B", "CVE-2026-0002"),
	})
	a := site.adapter(csafIndexChangesCSV, nil)
	_, cursor := fetchAll(t, a, nil)

	// Both re-stamped without change, and no time left for an empty page: it
	// ends after one visit, and the next page goes on from there.
	site.set("a.json,2026-12-08T00:00:00Z\nb.json,2026-12-08T00:00:01Z\n", nil)
	a.pageBudget = 0
	site.resetRequests()
	res, err := a.Fetch(context.Background(), cursor)
	require.NoError(t, err)
	assert.Empty(t, res.Patches)
	assert.True(t, res.PassedEmpty)
	assert.False(t, res.LastPage, "b is left")
	assert.Equal(t, []string{"/csaf/a.json"}, site.docRequests())

	site.resetRequests()
	res, err = a.Fetch(context.Background(), res.NextCursor)
	require.NoError(t, err)
	assert.True(t, res.LastPage)
	assert.False(t, res.PassedEmpty)
	assert.Equal(t, []string{"/csaf/b.json"}, site.docRequests(), "the visit to a was kept")
}

func TestCSAFWalk_KeepsTheDocumentsBeforeOneThatFails(t *testing.T) {
	t.Parallel()
	site := newVendorSite(t)
	site.set("a.json,2026-12-01T00:00:00Z\nb.json,2026-12-02T00:00:00Z\nc.json,2026-12-03T00:00:00Z\n", map[string]string{
		"/csaf/a.json": csafDoc("A", "CVE-2026-0001"),
		"/csaf/c.json": csafDoc("C", "CVE-2026-0003"),
	})
	a := site.adapter(csafIndexChangesCSV, nil)
	res, err := a.Fetch(context.Background(), nil)
	require.NoError(t, err)
	assert.Equal(t, []string{"CVE-2026-0001"}, cveIDs(res.Patches))
	assert.ErrorContains(t, res.Interrupted, "/csaf/b.json")
	assert.False(t, res.LastPage)

	_, err = a.Fetch(context.Background(), res.NextCursor)
	require.ErrorContains(t, err, "/csaf/b.json", "b is the first document left, and still fails")

	site.set("a.json,2026-12-01T00:00:00Z\nb.json,2026-12-02T00:00:00Z\nc.json,2026-12-03T00:00:00Z\n", map[string]string{
		"/csaf/b.json": csafDoc("B", "CVE-2026-0002"),
	})
	site.resetRequests()
	res, err = a.Fetch(context.Background(), res.NextCursor)
	require.NoError(t, err)
	assert.Equal(t, []string{"CVE-2026-0002", "CVE-2026-0003"}, cveIDs(res.Patches))
	assert.NoError(t, res.Interrupted)
	assert.True(t, res.LastPage)
	assert.Equal(t, []string{"/csaf/b.json", "/csaf/c.json"}, site.docRequests())
}

func TestCSAFWalk_DraftPublishedLaterIsMerged(t *testing.T) {
	t.Parallel()
	draft := strings.Replace(csafDoc("A", "CVE-2026-0001"), `"status": "final"`, `"status": "draft"`, 1)
	site := newVendorSite(t)
	site.set("a.json,2026-12-01T00:00:00Z\n", map[string]string{"/csaf/a.json": draft})
	a := site.adapter(csafIndexChangesCSV, nil)
	pages, cursor := fetchAll(t, a, nil)
	assert.Equal(t, [][]string{{}}, pages, "a draft is not merged")

	// Published with the same vulnerabilities: only the status changed.
	site.set("a.json,2026-12-02T00:00:00Z\n", map[string]string{"/csaf/a.json": csafDoc("A", "CVE-2026-0001")})
	pages, _ = fetchAll(t, a, cursor)
	assert.Equal(t, [][]string{{"CVE-2026-0001"}}, pages)
}

func TestCSAFWalk_RestampsEveryRunStillReachTheTail(t *testing.T) {
	t.Parallel()
	// A vendor that re-stamps its whole index before every run must not keep
	// the same leading documents in front of a changed one at the end.
	site := newVendorSite(t)
	docs := map[string]string{}
	for _, n := range []string{"a", "b", "c", "d"} {
		docs["/csaf/"+n+".json"] = csafDoc(strings.ToUpper(n), "CVE-2026-000"+map[string]string{"a": "1", "b": "2", "c": "3", "d": "4"}[n])
	}
	index := func(day int) string {
		return fmt.Sprintf("a.json,2026-12-%02dT00:00:00Z\nb.json,2026-12-%02dT00:00:01Z\nc.json,2026-12-%02dT00:00:02Z\nd.json,2026-12-%02dT00:00:03Z\n", day, day, day, day)
	}
	site.set(index(1), docs)
	a := site.adapter(csafIndexChangesCSV, nil)
	_, cursor := fetchAll(t, a, nil)

	// d changes; then every run re-stamps everything and has time for one
	// visit to an unchanged document.
	site.set(index(2), map[string]string{"/csaf/d.json": csafDoc("D", "CVE-2026-0004", "CVE-2026-0005")})
	a.pageBudget = 0
	var merged []string
	for run := 0; run < 4 && len(merged) == 0; run++ {
		site.set(index(3+run), nil)
		res, err := a.Fetch(context.Background(), cursor)
		require.NoError(t, err)
		merged = cveIDs(res.Patches)
		cursor = res.NextCursor
	}
	assert.Equal(t, []string{"CVE-2026-0004", "CVE-2026-0005"}, merged, "the changed document is reached within one pass")
}

func TestCSAFWalk_DocumentRedirectMustStayUnderPrefix(t *testing.T) {
	t.Parallel()
	site := newVendorSite(t)
	site.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/vendor/csaf/index":
			fmt.Fprint(w, "a.json,2026-12-01T00:00:00Z\n")
		case "/vendor/csaf/a.json":
			// Same origin, another publisher's path on a shared host.
			http.Redirect(w, r, "/other-tenant/a.json", http.StatusFound)
		default:
			fmt.Fprint(w, csafDoc("X", "CVE-2026-0001"))
		}
	})
	cfg := &Config{
		Name: "vendor", URL: site.srv.URL + "/vendor/csaf/index", Format: "csaf", RateLimit: 1000, Timeout: "5s",
		CSAF: CSAFConfig{Index: csafIndexChangesCSV, DocumentPrefix: site.srv.URL + "/vendor/"},
	}
	require.NoError(t, cfg.Validate())
	_, err := NewAdapter(cfg, site.srv.Client()).Fetch(context.Background(), nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "redirect")
}

func TestCSAFWalk_LateEntryWithOlderTimeIsRead(t *testing.T) {
	t.Parallel()
	site := newVendorSite(t)
	site.set("2026/m.json,2026-12-05T00:00:00Z\n", map[string]string{
		"/csaf/2026/m.json": csafDoc("M", "CVE-2026-0005"),
		"/csaf/2026/a.json": csafDoc("A", "CVE-2026-0001"),
	})
	a := site.adapter(csafIndexChangesCSV, nil)
	_, cursor := fetchAll(t, a, nil)

	// An entry appears with a time and URL before the newest one already read.
	site.set("2026/m.json,2026-12-05T00:00:00Z\n2026/a.json,2026-12-05T00:00:00Z\n", nil)
	pages, _ := fetchAll(t, a, cursor)
	assert.Equal(t, [][]string{{"CVE-2026-0001"}}, pages)
}

func TestCSAFWalk_LargeDocumentSplitAcrossPages(t *testing.T) {
	t.Parallel()
	site := newVendorSite(t)
	site.set("big.json,2026-12-01T00:00:00Z\nsmall.json,2026-12-02T00:00:00Z\n", map[string]string{
		"/csaf/big.json":   csafDoc("CPU", "CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003", "CVE-2026-0004", "CVE-2026-0005"),
		"/csaf/small.json": csafDoc("S", "CVE-2026-0006"),
	})
	a := site.adapter(csafIndexChangesCSV, func(c *CSAFConfig) { c.PatchesPerPage = 2 })

	pages, cursor := fetchAll(t, a, nil)
	assert.Equal(t, [][]string{
		{"CVE-2026-0001", "CVE-2026-0002"},
		{"CVE-2026-0003", "CVE-2026-0004"},
		{"CVE-2026-0005", "CVE-2026-0006"},
	}, pages)

	pages, _ = fetchAll(t, a, cursor)
	assert.Equal(t, [][]string{{}}, pages, "a finished document is in the ledger")
}

func TestCSAFWalk_SplitDocumentRestartsWhenRevisedMidway(t *testing.T) {
	t.Parallel()
	site := newVendorSite(t)
	site.set("big.json,2026-12-01T00:00:00Z\n", map[string]string{
		"/csaf/big.json": csafDoc("CPU", "CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003"),
	})
	a := site.adapter(csafIndexChangesCSV, func(c *CSAFConfig) { c.PatchesPerPage = 2 })

	res, err := a.Fetch(context.Background(), nil)
	require.NoError(t, err)
	assert.False(t, res.LastPage)
	assert.Equal(t, []string{"CVE-2026-0001", "CVE-2026-0002"}, cveIDs(res.Patches))

	site.set("big.json,2026-12-02T00:00:00Z\n", map[string]string{
		"/csaf/big.json": csafDoc("CPU", "CVE-2026-0007", "CVE-2026-0001", "CVE-2026-0002"),
	})
	pages, _ := fetchAll(t, a, res.NextCursor)
	assert.Equal(t, [][]string{{"CVE-2026-0007", "CVE-2026-0001"}, {"CVE-2026-0002"}}, pages)
}

func TestCSAFWalk_RSSRevisitsEveryDocumentEachRun(t *testing.T) {
	t.Parallel()
	// RSS pubDate does not change when a document is revised, so each run
	// checks every listed document, conditionally.
	site := newVendorSite(t)
	rss := `<rss version="2.0"><channel>
<item><link>%s/csaf/a.json</link><pubDate>Tue, 17 Nov 2026 13:00:00 -0700</pubDate></item>
<item><link>%s/csaf/b.json</link><pubDate>Wed, 12 Aug 2026 00:00:00 -0700</pubDate></item>
</channel></rss>`
	site.set(fmt.Sprintf(rss, site.srv.URL, site.srv.URL), map[string]string{
		"/csaf/a.json": csafDoc("A", "CVE-2026-0001"),
		"/csaf/b.json": csafDoc("B", "CVE-2026-0002"),
	})
	site.etags["/csaf/a.json"] = `"a1"`
	site.etags["/csaf/b.json"] = `"b1"`
	a := site.adapter(csafIndexRSS, func(c *CSAFConfig) { c.DocumentsPerPage = 1 })

	pages, cursor := fetchAll(t, a, nil)
	assert.Equal(t, [][]string{{"CVE-2026-0002"}, {"CVE-2026-0001"}}, pages, "oldest pubDate first")

	// Second run: b was revised without a new pubDate; a is unchanged (304).
	site.set("", nil)
	site.set(fmt.Sprintf(rss, site.srv.URL, site.srv.URL), map[string]string{"/csaf/b.json": csafDoc("B", "CVE-2026-0002", "CVE-2026-0003")})
	site.etags["/csaf/b.json"] = `"b2"`
	site.resetRequests()
	pages, _ = fetchAll(t, a, cursor)
	assert.Equal(t, [][]string{{"CVE-2026-0002", "CVE-2026-0003"}, {}}, pages)
	assert.Equal(t, []string{"/csaf/b.json", "/csaf/a.json"}, site.docRequests())
	site.mu.Lock()
	defer site.mu.Unlock()
	var conditional []string
	for _, h := range site.headers {
		conditional = append(conditional, h.Get("If-None-Match"))
	}
	assert.Contains(t, conditional, `"b1"`)
	assert.Contains(t, conditional, `"a1"`)
}

func TestCSAFWalk_ROLIEFeed(t *testing.T) {
	t.Parallel()
	site := newVendorSite(t)
	site.set(fmt.Sprintf(`{"feed": {"entry": [
		{"link": [{"rel": "self", "href": "%s/csaf/ssa-1.json"}], "updated": "2026-12-08T00:00:00Z"},
		{"content": {"src": "%s/csaf/icsa-2.json"}, "updated": "2026-12-01T00:00:00.000000Z"}
	]}}`, site.srv.URL, site.srv.URL), map[string]string{
		"/csaf/ssa-1.json":  csafDoc("SSA-1", "CVE-2026-0001"),
		"/csaf/icsa-2.json": csafDoc("ICSA-2", "CVE-2026-0002"),
	})
	pages, _ := fetchAll(t, site.adapter(csafIndexROLIE, nil), nil)
	assert.Equal(t, [][]string{{"CVE-2026-0002", "CVE-2026-0001"}}, pages)
}

func TestCSAFWalk_DocumentURLRules(t *testing.T) {
	t.Parallel()
	site := newVendorSite(t)
	host := strings.TrimPrefix(site.srv.URL, "https://")
	site.set(fmt.Sprintf(`ok.json,2026-12-01T00:00:00Z
http://%s/csaf/plain.json,2026-12-01T00:00:00Z
https://elsewhere.test/csaf/x.json,2026-12-01T00:00:00Z
https://user@%s/csaf/cred.json,2026-12-01T00:00:00Z
../outside.json,2026-12-01T00:00:00Z
%%2e%%2e/encoded-dots.json,2026-12-01T00:00:00Z
sub%%2F..%%2F..%%2Fencoded-slash.json,2026-12-01T00:00:00Z
sub%%5C..%%5C..%%5Cencoded-backslash.json,2026-12-01T00:00:00Z
`, host, host), map[string]string{
		"/csaf/ok.json":    csafDoc("OK", "CVE-2026-0001"),
		"/csaf/plain.json": csafDoc("P", "CVE-2026-0002"),
		"/csaf/cred.json":  csafDoc("U", "CVE-2026-0003"),
		"/outside.json":    csafDoc("O", "CVE-2026-0004"),
	})
	a := site.adapter(csafIndexChangesCSV, func(c *CSAFConfig) { c.DocumentPrefix = site.srv.URL + "/csaf/" })
	pages, _ := fetchAll(t, a, nil)
	assert.Equal(t, [][]string{{"CVE-2026-0001"}}, pages)
	assert.Equal(t, []string{"/csaf/ok.json"}, site.docRequests())
}

func TestCSAFWalk_DocumentRedirectWithEncodedTraversalRefused(t *testing.T) {
	t.Parallel()
	// The escaped form starts with the prefix; a server that decodes %2e%2e
	// would serve the path above it.
	site := newVendorSite(t)
	site.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/vendor/csaf/index":
			fmt.Fprint(w, "a.json,2026-12-01T00:00:00Z\n")
		case "/vendor/csaf/a.json":
			http.Redirect(w, r, "/vendor/csaf/%2e%2e/%2e%2e/other-tenant/a.json", http.StatusFound)
		default:
			fmt.Fprint(w, csafDoc("X", "CVE-2026-0001"))
		}
	})
	cfg := &Config{
		Name: "vendor", URL: site.srv.URL + "/vendor/csaf/index", Format: "csaf", RateLimit: 1000, Timeout: "5s",
		CSAF: CSAFConfig{Index: csafIndexChangesCSV, DocumentPrefix: site.srv.URL + "/vendor/"},
	}
	require.NoError(t, cfg.Validate())
	_, err := NewAdapter(cfg, site.srv.Client()).Fetch(context.Background(), nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "redirect")
}

func TestCSAFWalk_SplitDocumentFinishesWhenIndexTimeRollsBack(t *testing.T) {
	t.Parallel()
	site := newVendorSite(t)
	site.set("big.json,2026-12-01T00:00:00Z\n", map[string]string{
		"/csaf/big.json": csafDoc("CPU", "CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003"),
	})
	a := site.adapter(csafIndexChangesCSV, func(c *CSAFConfig) { c.PatchesPerPage = 2 })
	_, cursor := fetchAll(t, a, nil)

	// Revision B starts splitting across pages...
	site.set("big.json,2026-12-02T00:00:00Z\n", map[string]string{
		"/csaf/big.json": csafDoc("CPU", "CVE-2026-0004", "CVE-2026-0005", "CVE-2026-0006"),
	})
	res, err := a.Fetch(context.Background(), cursor)
	require.NoError(t, err)
	assert.Equal(t, []string{"CVE-2026-0004", "CVE-2026-0005"}, cveIDs(res.Patches))

	// ...and the index goes back to the time the ledger holds for revision A.
	site.set("big.json,2026-12-01T00:00:00Z\n", nil)
	pages, _ := fetchAll(t, a, res.NextCursor)
	assert.Equal(t, [][]string{{"CVE-2026-0006"}}, pages, "the split document is finished")
}

func TestCSAFWalk_PageWithPatchesStopsAtTheTimeBudget(t *testing.T) {
	t.Parallel()
	// A slow rate limit must not let one page outlast the job: past the time
	// budget, a page returns what it has and the next page continues.
	site := newVendorSite(t)
	site.set("a.json,2026-12-01T00:00:00Z\nb.json,2026-12-02T00:00:00Z\nc.json,2026-12-03T00:00:00Z\n", map[string]string{
		"/csaf/a.json": csafDoc("A", "CVE-2026-0001"),
		"/csaf/b.json": csafDoc("B", "CVE-2026-0002"),
		"/csaf/c.json": csafDoc("C", "CVE-2026-0003"),
	})
	a := site.adapter(csafIndexChangesCSV, nil)
	a.pageBudget = 0
	pages, _ := fetchAll(t, a, nil)
	assert.Equal(t, [][]string{{"CVE-2026-0001"}, {"CVE-2026-0002"}, {"CVE-2026-0003"}}, pages)
}

func TestCSAFWalk_MissingDocumentFailsThePage(t *testing.T) {
	t.Parallel()
	site := newVendorSite(t)
	site.set("gone.json,2026-12-01T00:00:00Z\n", nil)
	_, err := site.adapter(csafIndexChangesCSV, nil).Fetch(context.Background(), nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "404")
}

func TestCSAFWalk_InvalidDocumentFailsThePage(t *testing.T) {
	t.Parallel()
	site := newVendorSite(t)
	site.set("a.json,2026-12-01T00:00:00Z\n", map[string]string{"/csaf/a.json": `{}`})
	_, err := site.adapter(csafIndexChangesCSV, nil).Fetch(context.Background(), nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "tracking.id")
}

func TestCSAFWalk_CursorForAnotherIndexIsDiscarded(t *testing.T) {
	t.Parallel()
	site := newVendorSite(t)
	site.set("a.json,2026-12-01T00:00:00Z\n", map[string]string{"/csaf/a.json": csafDoc("A", "CVE-2026-0001")})
	stale := json.RawMessage(fmt.Sprintf(`{"index": "rolie %s/other", "docs": {"%s/csaf/a.json": {"t": "2026-12-01T00:00:00Z", "h": "x"}}}`, site.srv.URL, site.srv.URL))
	pages, _ := fetchAll(t, site.adapter(csafIndexChangesCSV, nil), stale)
	assert.Equal(t, [][]string{{"CVE-2026-0001"}}, pages)
}

func TestCSAFWalk_LedgerDropsDocumentsNoLongerListed(t *testing.T) {
	t.Parallel()
	site := newVendorSite(t)
	site.set("a.json,2026-12-01T00:00:00Z\nb.json,2026-12-01T00:00:00Z\n", map[string]string{
		"/csaf/a.json": csafDoc("A", "CVE-2026-0001"),
		"/csaf/b.json": csafDoc("B", "CVE-2026-0002"),
	})
	a := site.adapter(csafIndexChangesCSV, nil)
	_, cursor := fetchAll(t, a, nil)

	site.set("b.json,2026-12-01T00:00:00Z\n", nil)
	_, cursor = fetchAll(t, a, cursor)
	var cur csafCursor
	require.NoError(t, json.Unmarshal(cursor, &cur))
	assert.Len(t, cur.Docs, 1)
	assert.Contains(t, cur.Docs, site.srv.URL+"/csaf/b.json")
}

func TestCSAFWalk_IndexOverCapIsAnError(t *testing.T) {
	t.Parallel()
	site := newVendorSite(t)
	site.set(strings.Repeat("a.json,2026-12-01T00:00:00Z\n", 20), map[string]string{"/csaf/a.json": csafDoc("A", "CVE-2026-0001")})
	a := site.adapter(csafIndexChangesCSV, nil)
	a.maxBody = 100
	_, err := a.Fetch(context.Background(), nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "exceeds")
}

func TestCSAFWalk_RedirectToAnotherHostRefused(t *testing.T) {
	t.Parallel()
	other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, csafDoc("X", "CVE-2026-0001"))
	}))
	t.Cleanup(other.Close)
	site := newVendorSite(t)
	site.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/csaf/index" {
			fmt.Fprint(w, "a.json,2026-12-01T00:00:00Z\n")
			return
		}
		http.Redirect(w, r, other.URL+"/a.json", http.StatusFound)
	})
	_, err := site.adapter(csafIndexChangesCSV, nil).Fetch(context.Background(), nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "redirect")
}

func TestCSAFWalk_SendsProjectUserAgent(t *testing.T) {
	t.Parallel()
	site := newVendorSite(t)
	site.set("a.json,2026-12-01T00:00:00Z\n", map[string]string{"/csaf/a.json": csafDoc("A", "CVE-2026-0001")})
	fetchAll(t, site.adapter(csafIndexChangesCSV, nil), nil)
	site.mu.Lock()
	defer site.mu.Unlock()
	require.NotEmpty(t, site.headers)
	for _, h := range site.headers {
		assert.Equal(t, feed.DefaultUserAgent, h.Get("User-Agent"))
	}
}
