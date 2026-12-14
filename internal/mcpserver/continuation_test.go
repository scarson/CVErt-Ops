// ABOUTME: Tests of results that continue or stop partway: search pages refetched smaller from the same
// ABOUTME: cursor, the cursor of the page shown, one oversized entry, and check runs left partial.
package mcpserver

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/scarson/cvert-ops/internal/apiclient/gen"
)

// fakeCorpus serves GET /cves over entries, a page of limit from the position its cursor
// names, and records each request's query.
type fakeCorpus struct {
	entries []gen.CVEItem

	mu      sync.Mutex
	queries []url.Values
}

func (f *fakeCorpus) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f.mu.Lock()
	f.queries = append(f.queries, q)
	f.mu.Unlock()
	start := 0
	if c := q.Get("cursor"); c != "" {
		start, _ = strconv.Atoi(strings.TrimPrefix(c, "at-"))
	}
	limit, _ := strconv.Atoi(q.Get("limit"))
	end := min(start+limit, len(f.entries))
	body := gen.ListCVEsBody{Items: f.entries[start:end]}
	if end < len(f.entries) {
		next := "at-" + strconv.Itoa(end)
		body.NextCursor = &next
	}
	b, _ := json.Marshal(body)
	jsonResponse(http.StatusOK, string(b)).ServeHTTP(w, r)
}

// take returns the queries recorded since the last take.
func (f *fakeCorpus) take() []url.Values {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := f.queries
	f.queries = nil
	return out
}

// corpusEntry is a CVE whose description escapes to six characters each, so that a full
// summary is 1,800 characters.
func corpusEntry(id string) gen.CVEItem {
	desc := strings.Repeat("<", 400)
	return gen.CVEItem{CveId: id, DescriptionPrimary: &desc, DateModified: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}
}

func TestResultContinuation(t *testing.T) {
	t.Parallel()

	t.Run("smaller pages from the same cursor, its cursor, the last page, no skipped entry", func(t *testing.T) {
		t.Parallel()
		corpus := &fakeCorpus{}
		for i := range 60 {
			corpus.entries = append(corpus.entries, corpusEntry(fmt.Sprintf("CVE-2026-%05d", i)))
		}
		c, _ := newTestCatalog(t)
		session := connect(t, c, dataCall(t, corpus))
		args := map[string]any{"query": "q-text", "severity": []any{"critical", "high"}, "in_cisa_kev": false, "min_cvss": 0, "limit": 50}
		var seen []string
		var cursor any
		for page := 0; ; page++ {
			if page > 10 {
				t.Fatal("pagination did not end")
			}
			if cursor != nil {
				args["cursor"] = cursor
			}
			res := callToolArgs(t, session, ToolSearchAdvisories, args)
			text := resultText(t, res)
			if res.IsError || utf16Len(text) > ResultBudget {
				t.Fatalf("page %d: error %v, %d characters: %.300s", page, res.IsError, utf16Len(text), text)
			}
			got := decodeObject(t, text)
			items := got["items"].([]any)
			for _, e := range items {
				seen = append(seen, e.(map[string]any)["id"].(string))
			}
			queries := corpus.take()
			// Every fetch of one call sends the same filters and cursor; only the limit halves.
			var limits []string
			for _, q := range queries {
				limits = append(limits, q.Get("limit"))
				if q.Get("q") != "q-text" || q.Get("severity") != "critical,high" || q.Get("in_cisa_kev") != "false" ||
					q.Get("cvss_min") != "0" || q.Get("cursor") != fmt.Sprint(valueOr(cursor, "")) {
					t.Errorf("page %d: query %v, want the filters, an explicit false and zero, and cursor %v", page, q, cursor)
				}
			}
			if page == 0 && !slices.Equal(limits, []string{"50", "25", "12"}) {
				t.Errorf("first page fetched with limits %v, want 50, 25, 12", limits)
			}
			// The cursor returned is the one of the page shown.
			next, hasNext := got["next_cursor"]
			lastShown := len(seen)
			if hasNext && next != "at-"+strconv.Itoa(lastShown) {
				t.Errorf("page %d: next_cursor %v, want the cursor after the %d entries shown", page, next, lastShown)
			}
			if !hasNext {
				break
			}
			cursor = next
		}
		var want []string
		for _, e := range corpus.entries {
			want = append(want, e.CveId)
		}
		if !slices.Equal(seen, want) {
			t.Errorf("paging returned %d entries, want all %d in order once each", len(seen), len(want))
		}
	})

	t.Run("one oversized entry", func(t *testing.T) {
		t.Parallel()
		c, _ := newTestCatalog(t)
		// The ID is shown twice, as the ID and in the URL.
		cut := &fakeCorpus{entries: []gen.CVEItem{corpusEntry(strings.Repeat("A", 23_500))}}
		res := callToolArgs(t, connect(t, c, dataCall(t, cut)), ToolSearchAdvisories, map[string]any{"limit": 1})
		got := decodeObject(t, resultText(t, res))
		entry := got["items"].([]any)[0].(map[string]any)
		summary, _ := entry["summary"].(string)
		if res.IsError || entry["summary_truncated"] != true || len(summary) == 0 || len(summary) >= 300 {
			t.Errorf("error %v, summary_truncated %v, summary %d characters; want the summary cut further", res.IsError, entry["summary_truncated"], len(summary))
		}
		if n := utf16Len(resultText(t, res)); n > ResultBudget {
			t.Errorf("result is %d characters", n)
		}
		tooLarge := &fakeCorpus{entries: []gen.CVEItem{corpusEntry(strings.Repeat("A", 25_000))}}
		res = callToolArgs(t, connect(t, c, dataCall(t, tooLarge)), ToolSearchAdvisories, nil)
		if got := decodeObject(t, resultText(t, res)); !res.IsError || got["kind"] != kindResultTooLarge {
			t.Errorf("result %v, want a result_too_large error", got)
		}
	})

	t.Run("a short page that does not fit is halved from what it held", func(t *testing.T) {
		t.Parallel()
		// Three entries, each shown twice with a long ID, do not fit together; one does.
		corpus := &fakeCorpus{}
		for i := range 3 {
			corpus.entries = append(corpus.entries, corpusEntry(fmt.Sprintf("CVE-2026-%05d-%s", i, strings.Repeat("A", 10_000))))
		}
		c, _ := newTestCatalog(t)
		res := callToolArgs(t, connect(t, c, dataCall(t, corpus)), ToolSearchAdvisories, map[string]any{"limit": 50})
		var limits []string
		for _, q := range corpus.take() {
			limits = append(limits, q.Get("limit"))
		}
		if got := decodeObject(t, resultText(t, res)); res.IsError || len(got["items"].([]any)) != 1 || !slices.Equal(limits, []string{"50", "1"}) {
			t.Errorf("error %v, limits %v; want one entry after fetches of 50 and 1", res.IsError, limits)
		}
	})

	t.Run("a response over the client's byte limit stays the size error", func(t *testing.T) {
		t.Parallel()
		c, _ := newTestCatalog(t)
		huge := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(strings.Repeat(" ", 16<<20+1)))
		})
		res := callToolArgs(t, connect(t, c, dataCall(t, huge)), ToolSearchAdvisories, nil)
		if got := decodeObject(t, resultText(t, res)); !res.IsError || got["kind"] != kindBodyTooLarge {
			t.Errorf("result %v, want body_too_large", got)
		}
	})

	t.Run("partial check results", func(t *testing.T) {
		t.Parallel()
		testCheckPartialRuns(t)
	})

	t.Run("alert event feed and watchlist item pages", func(t *testing.T) {
		t.Parallel()
		testEventContinuation(t)
	})
}

func valueOr(v, fallback any) any {
	if v == nil {
		return fallback
	}
	return v
}
