// ABOUTME: Tests for the config-driven generic feed adapter.
// ABOUTME: Covers JSON mapping, pagination, auth, rate limiting, error handling, and CSAF format.
package generic

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/scarson/cvert-ops/internal/testutil/defaultlog"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/scarson/cvert-ops/internal/feed"
)

// --- Task 4: Core JSON Mapping (Design doc test cases #1, #2, #3, #12, #13) ---

func TestAdapter_SimpleFlatArray(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"items": [
			{"cve": "CVE-2026-0001", "summary": "Test vuln", "cvss_score": 8.1, "risk": "HIGH", "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"}
		]}`)
	}))
	defer srv.Close()

	cfg := &Config{
		Name: "test-feed", URL: srv.URL, Format: "json",
		RateLimit: 100, // fast for tests
		Timeout:   "5s",
		Mapping: MappingConfig{
			Root: "items",
			Fields: map[string]string{
				"cve_id":         "cve",
				"description":    "summary",
				"cvss_v3_score":  "cvss_score",
				"severity":       "risk",
				"cvss_v3_vector": "vector",
			},
		},
	}
	adapter := NewAdapter(cfg, srv.Client())
	result, err := adapter.Fetch(context.Background(), nil)
	require.NoError(t, err)
	require.Len(t, result.Patches, 1)

	p := result.Patches[0]
	assert.Equal(t, "CVE-2026-0001", p.CVEID)
	assert.Equal(t, "Test vuln", *p.DescriptionPrimary)
	assert.Equal(t, 8.1, *p.CVSSv3Score)
	assert.Equal(t, "HIGH", *p.Severity)
	assert.Equal(t, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", *p.CVSSv3Vector)
	assert.Equal(t, "test-feed", result.SourceMeta.SourceName)
	assert.True(t, result.LastPage, "single-page fetch should set LastPage")
}

func TestAdapter_NestedEnvelope(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"data": {"results": [
			{"id": "CVE-2026-0002", "text": "Nested vuln", "scoring": {"cvss": 7.5}}
		]}}`)
	}))
	defer srv.Close()

	cfg := &Config{
		Name: "nested-feed", URL: srv.URL, Format: "json",
		RateLimit: 100, Timeout: "5s",
		Mapping: MappingConfig{
			Root: "data.results",
			Fields: map[string]string{
				"cve_id":        "id",
				"description":   "text",
				"cvss_v3_score": "scoring.cvss",
			},
		},
	}
	adapter := NewAdapter(cfg, srv.Client())
	result, err := adapter.Fetch(context.Background(), nil)
	require.NoError(t, err)
	require.Len(t, result.Patches, 1)
	assert.Equal(t, "CVE-2026-0002", result.Patches[0].CVEID)
	assert.Equal(t, "Nested vuln", *result.Patches[0].DescriptionPrimary)
	assert.Equal(t, 7.5, *result.Patches[0].CVSSv3Score)
}

func TestAdapter_SparseFields(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"vulns": [{"cve": "CVE-2026-0003", "desc": "Sparse"}]}`)
	}))
	defer srv.Close()

	cfg := &Config{
		Name: "sparse-feed", URL: srv.URL, Format: "json",
		RateLimit: 100, Timeout: "5s",
		Mapping: MappingConfig{
			Root: "vulns",
			Fields: map[string]string{
				"cve_id":      "cve",
				"description": "desc",
			},
		},
	}
	adapter := NewAdapter(cfg, srv.Client())
	result, err := adapter.Fetch(context.Background(), nil)
	require.NoError(t, err)
	require.Len(t, result.Patches, 1)

	p := result.Patches[0]
	assert.Equal(t, "CVE-2026-0003", p.CVEID)
	assert.Equal(t, "Sparse", *p.DescriptionPrimary)
	assert.Nil(t, p.CVSSv3Score, "unmapped fields must be nil")
	assert.Nil(t, p.CVSSv3Vector)
	assert.Nil(t, p.Severity)
}

func TestAdapter_CVSS00Preserved(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"items": [{"cve": "CVE-2026-0004", "score": 0.0}]}`)
	}))
	defer srv.Close()

	cfg := &Config{
		Name: "zero-cvss-feed", URL: srv.URL, Format: "json",
		RateLimit: 100, Timeout: "5s",
		Mapping: MappingConfig{
			Root: "items",
			Fields: map[string]string{
				"cve_id":        "cve",
				"cvss_v3_score": "score",
			},
		},
	}
	adapter := NewAdapter(cfg, srv.Client())
	result, err := adapter.Fetch(context.Background(), nil)
	require.NoError(t, err)
	require.Len(t, result.Patches, 1)
	require.NotNil(t, result.Patches[0].CVSSv3Score, "CVSS 0.0 must not be nil")
	assert.Equal(t, 0.0, *result.Patches[0].CVSSv3Score)
}

func TestAdapter_NonFiniteCVSSScoresDropped(t *testing.T) {
	// No t.Parallel() — replaces the global slog logger to capture the warnings.
	var logBuf bytes.Buffer
	defaultlog.Replace(t, slog.NewTextHandler(&logBuf, nil))

	// gjson's Float() parses a string value with strconv.ParseFloat, which
	// accepts NaN and infinity spellings, and turns a number too large for
	// float64 into +Inf. A non-finite score cannot be marshaled to JSON, so
	// merge.Ingest would fail on the patch.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"items": [
			{"cve": "CVE-2026-0010", "v3": "NaN", "v4": "Infinity"},
			{"cve": "CVE-2026-0011", "v3": 1e400, "v4": "-Inf"},
			{"cve": "CVE-2026-0012", "v3": 7.5, "v4": "9.3"}
		]}`)
	}))
	defer srv.Close()

	cfg := &Config{
		Name: "nonfinite-feed", URL: srv.URL, Format: "json",
		RateLimit: 100, Timeout: "5s",
		Mapping: MappingConfig{
			Root: "items",
			Fields: map[string]string{
				"cve_id":        "cve",
				"cvss_v3_score": "v3",
				"cvss_v4_score": "v4",
			},
		},
	}
	adapter := NewAdapter(cfg, srv.Client())
	result, err := adapter.Fetch(context.Background(), nil)
	require.NoError(t, err)
	require.Len(t, result.Patches, 3, "records with a non-finite score are kept without that score")

	for _, p := range result.Patches[:2] {
		assert.Nil(t, p.CVSSv3Score, "%s: non-finite v3 score must be dropped", p.CVEID)
		assert.Nil(t, p.CVSSv4Score, "%s: non-finite v4 score must be dropped", p.CVEID)
	}
	finite := result.Patches[2]
	require.NotNil(t, finite.CVSSv3Score)
	assert.Equal(t, 7.5, *finite.CVSSv3Score)
	require.NotNil(t, finite.CVSSv4Score)
	assert.Equal(t, 9.3, *finite.CVSSv4Score)

	// merge.Ingest marshals each patch before anything else.
	for _, p := range result.Patches {
		_, err := json.Marshal(p)
		assert.NoError(t, err, "%s: patch must marshal", p.CVEID)
	}

	logOutput := logBuf.String()
	assert.Equal(t, 4, strings.Count(logOutput, "generic feed: dropping non-finite CVSS score"),
		"one warning per dropped score, got %q", logOutput)
	for _, want := range []string{"CVE-2026-0010", "CVE-2026-0011", "cvss_v3_score", "cvss_v4_score", "nonfinite-feed"} {
		assert.Contains(t, logOutput, want)
	}
	assert.NotContains(t, logOutput, "CVE-2026-0012", "a finite score must not be logged")
}

func TestAdapter_NullByteSanitized(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		// Embed a literal null byte in the description.
		fmt.Fprint(w, "{\"items\": [{\"cve\": \"CVE-2026-0005\", \"desc\": \"has\\u0000null\"}]}")
	}))
	defer srv.Close()

	cfg := &Config{
		Name: "nullbyte-feed", URL: srv.URL, Format: "json",
		RateLimit: 100, Timeout: "5s",
		Mapping: MappingConfig{
			Root: "items",
			Fields: map[string]string{
				"cve_id":      "cve",
				"description": "desc",
			},
		},
	}
	adapter := NewAdapter(cfg, srv.Client())
	result, err := adapter.Fetch(context.Background(), nil)
	require.NoError(t, err)
	require.Len(t, result.Patches, 1)
	assert.NotContains(t, *result.Patches[0].DescriptionPrimary, "\x00",
		"null bytes must be stripped")
	assert.Equal(t, "hasnull", *result.Patches[0].DescriptionPrimary)
}

// TestAdapter_SkipsRecordsWithoutACVEID verifies that a record whose mapped
// cve_id, with surrounding whitespace trimmed, is not a CVE ID is skipped. A CVE ID holding invalid UTF-8 would fail
// the merge's lookups (SQLSTATE 22021) and cost the feed the record.
func TestAdapter_SkipsRecordsWithoutACVEID(t *testing.T) {
	t.Parallel()

	invalidUTF8 := string([]byte{0xff})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"items": [{"cve": "CVE-2026-0001"}, {"cve": "CVE-2026-0002`+invalidUTF8+`"}, {"cve": "not-a-cve"}, {"cve": " CVE-2026-0003"}]}`)
	}))
	defer srv.Close()

	cfg := &Config{
		Name: "cve-id-feed", URL: srv.URL, Format: "json",
		RateLimit: 100, Timeout: "5s",
		Mapping: MappingConfig{Root: "items", Fields: map[string]string{"cve_id": "cve"}},
	}
	result, err := NewAdapter(cfg, srv.Client()).Fetch(context.Background(), nil)
	require.NoError(t, err)
	require.Len(t, result.Patches, 2)
	assert.Equal(t, "CVE-2026-0001", result.Patches[0].CVEID)
	assert.Equal(t, "CVE-2026-0003", result.Patches[1].CVEID, "surrounding whitespace is trimmed")
}

func TestAdapter_DateFields(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"items": [{"cve": "CVE-2026-0006", "pub": "2026-01-15T00:00:00Z", "mod": "2026-03-01T12:30:00Z"}]}`)
	}))
	defer srv.Close()

	cfg := &Config{
		Name: "date-feed", URL: srv.URL, Format: "json",
		RateLimit: 100, Timeout: "5s",
		Mapping: MappingConfig{
			Root: "items",
			Fields: map[string]string{
				"cve_id":         "cve",
				"date_published": "pub",
				"date_modified":  "mod",
			},
		},
	}
	adapter := NewAdapter(cfg, srv.Client())
	result, err := adapter.Fetch(context.Background(), nil)
	require.NoError(t, err)
	require.Len(t, result.Patches, 1)

	p := result.Patches[0]
	require.NotNil(t, p.DatePublished)
	assert.Equal(t, 2026, p.DatePublished.Year())
	assert.Equal(t, time.January, p.DatePublished.Month())
	assert.Equal(t, 15, p.DatePublished.Day())
	require.NotNil(t, p.DateModified)
}

func TestAdapter_ReferencesArray(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"items": [{"cve": "CVE-2026-0007", "links": [{"url": "https://a.com"}, {"url": "https://b.com"}]}]}`)
	}))
	defer srv.Close()

	cfg := &Config{
		Name: "ref-feed", URL: srv.URL, Format: "json",
		RateLimit: 100, Timeout: "5s",
		Mapping: MappingConfig{
			Root: "items",
			Fields: map[string]string{
				"cve_id":     "cve",
				"references": "links.#.url",
			},
		},
	}
	adapter := NewAdapter(cfg, srv.Client())
	result, err := adapter.Fetch(context.Background(), nil)
	require.NoError(t, err)
	require.Len(t, result.Patches, 1)
	assert.Len(t, result.Patches[0].References, 2)
	assert.Equal(t, "https://a.com", result.Patches[0].References[0].URL)
	assert.Equal(t, "https://b.com", result.Patches[0].References[1].URL)
}

func TestAdapter_RawPayload(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"items": [{"cve": "CVE-2026-0008", "extra": "data"}]}`)
	}))
	defer srv.Close()

	cfg := &Config{
		Name: "raw-feed", URL: srv.URL, Format: "json",
		RateLimit: 100, Timeout: "5s",
		Mapping: MappingConfig{
			Root: "items",
			Fields: map[string]string{
				"cve_id":      "cve",
				"raw_payload": "@this",
			},
		},
	}
	adapter := NewAdapter(cfg, srv.Client())
	result, err := adapter.Fetch(context.Background(), nil)
	require.NoError(t, err)
	require.Len(t, result.Patches, 1)
	assert.NotNil(t, result.Patches[0].RawPayload)
	assert.Contains(t, string(result.Patches[0].RawPayload), "CVE-2026-0008")
}

// --- Task 8: CSAF Format (Design doc test case #4) ---

func TestAdapter_CSAFFormat(t *testing.T) {
	t.Parallel()

	csafDoc := `{
		"document": {
			"title": "Test Advisory",
			"type": "csaf_security_advisory",
			"tracking": {
				"id": "ADV-2026-001",
				"initial_release_date": "2026-01-10T00:00:00Z",
				"current_release_date": "2026-03-05T12:00:00Z"
			}
		},
		"vulnerabilities": [
			{
				"cve": "CVE-2026-9001",
				"notes": [{"type": "description", "text": "CSAF test vuln"}],
				"scores": [{
					"cvss_v3": {
						"version": "3.1",
						"baseScore": 7.8,
						"vectorString": "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H"
					}
				}],
				"references": [
					{"url": "https://example.com/advisory/1", "summary": "Advisory"}
				]
			},
			{
				"cve": "CVE-2026-9002",
				"notes": [{"type": "summary", "text": "Second vuln"}],
				"scores": []
			}
		]
	}`

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, csafDoc)
	}))
	defer srv.Close()

	cfg := &Config{
		Name:      "csaf-feed",
		URL:       srv.URL,
		Format:    "csaf",
		RateLimit: 100,
		Timeout:   "5s",
	}
	adapter := NewAdapter(cfg, srv.Client())
	result, err := adapter.Fetch(context.Background(), nil)
	require.NoError(t, err)
	require.Len(t, result.Patches, 2)
	assert.True(t, result.LastPage, "CSAF is always single-document")
	assert.Equal(t, "csaf-feed", result.SourceMeta.SourceName)

	// First vulnerability: full fields.
	p1 := result.Patches[0]
	assert.Equal(t, "CVE-2026-9001", p1.CVEID)
	require.NotNil(t, p1.DescriptionPrimary)
	assert.Equal(t, "CSAF test vuln", *p1.DescriptionPrimary)
	require.NotNil(t, p1.CVSSv3Score)
	assert.Equal(t, 7.8, *p1.CVSSv3Score)
	require.NotNil(t, p1.CVSSv3Vector)
	assert.Equal(t, "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H", *p1.CVSSv3Vector)
	assert.Len(t, p1.References, 1)
	assert.Equal(t, "https://example.com/advisory/1", p1.References[0].URL)
	require.NotNil(t, p1.DatePublished)
	assert.Equal(t, 2026, p1.DatePublished.Year())
	require.NotNil(t, p1.DateModified)
	assert.NotNil(t, p1.RawPayload, "CSAF vulns should have raw payload")

	// Second vulnerability: sparse — no CVSS, description from "summary" note type.
	p2 := result.Patches[1]
	assert.Equal(t, "CVE-2026-9002", p2.CVEID)
	require.NotNil(t, p2.DescriptionPrimary)
	assert.Equal(t, "Second vuln", *p2.DescriptionPrimary)
	assert.Nil(t, p2.CVSSv3Score, "no scores → nil CVSS")
	assert.Nil(t, p2.CVSSv3Vector)
}

func TestAdapter_EmptyCVEIDSkipped(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"items": [{"cve": "", "desc": "no id"}, {"cve": "CVE-2026-0009", "desc": "has id"}]}`)
	}))
	defer srv.Close()

	cfg := &Config{
		Name: "skip-empty-feed", URL: srv.URL, Format: "json",
		RateLimit: 100, Timeout: "5s",
		Mapping: MappingConfig{
			Root: "items",
			Fields: map[string]string{
				"cve_id":      "cve",
				"description": "desc",
			},
		},
	}
	adapter := NewAdapter(cfg, srv.Client())
	result, err := adapter.Fetch(context.Background(), nil)
	require.NoError(t, err)
	require.Len(t, result.Patches, 1, "records with empty CVE ID should be filtered out")
	assert.Equal(t, "CVE-2026-0009", result.Patches[0].CVEID)
}

// --- Task 5: Pagination (Design doc test cases #5, #6, #15) ---

func TestAdapter_OffsetPagination(t *testing.T) {
	t.Parallel()

	callCount := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		callCount++
		page := r.URL.Query().Get("page")
		perPage := r.URL.Query().Get("per_page")
		assert.Equal(t, "5", perPage, "size param should be sent")

		var items []map[string]any
		switch page {
		case "", "1":
			for i := 0; i < 5; i++ {
				items = append(items, map[string]any{"cve": fmt.Sprintf("CVE-2026-1%03d", i)})
			}
		case "2":
			for i := 0; i < 5; i++ {
				items = append(items, map[string]any{"cve": fmt.Sprintf("CVE-2026-2%03d", i)})
			}
		case "3":
			// Last page — fewer than page_size items.
			for i := 0; i < 3; i++ {
				items = append(items, map[string]any{"cve": fmt.Sprintf("CVE-2026-3%03d", i)})
			}
		default:
			t.Errorf("unexpected page: %s", page)
			http.Error(w, "unexpected page", http.StatusInternalServerError)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"items": items}) //nolint:gosec // G104: test helper
	}))
	defer srv.Close()

	cfg := &Config{
		Name: "offset-feed", URL: srv.URL, Format: "json",
		RateLimit: 100, Timeout: "5s",
		Pagination: PaginationConfig{
			Type:      "offset",
			PageParam: "page",
			SizeParam: "per_page",
			PageSize:  5,
		},
		Mapping: MappingConfig{
			Root:   "items",
			Fields: map[string]string{"cve_id": "cve"},
		},
	}
	adapter := NewAdapter(cfg, srv.Client())
	ctx := context.Background()

	// Page 1
	r1, err := adapter.Fetch(ctx, nil)
	require.NoError(t, err)
	assert.Len(t, r1.Patches, 5)
	assert.False(t, r1.LastPage)

	// Page 2
	r2, err := adapter.Fetch(ctx, r1.NextCursor)
	require.NoError(t, err)
	assert.Len(t, r2.Patches, 5)
	assert.False(t, r2.LastPage)

	// Page 3 (last — fewer than page_size)
	r3, err := adapter.Fetch(ctx, r2.NextCursor)
	require.NoError(t, err)
	assert.Len(t, r3.Patches, 3)
	assert.True(t, r3.LastPage)

	assert.Equal(t, 3, callCount)
}

func TestAdapter_OffsetPaginationWithoutPageSize_EmptyPageIsLast(t *testing.T) {
	t.Parallel()

	// With no page_size the adapter cannot tell a short page; an empty page
	// past the end must end the walk, or the ingest handler keeps paging.
	for _, root := range []string{"items", "data.items"} { // streaming and buffered paths
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			items := `[]`
			if r.URL.Query().Get("page") == "1" {
				items = `[{"cve": "CVE-2026-0001"}]`
			}
			w.Header().Set("Content-Type", "application/json")
			if root == "items" {
				fmt.Fprintf(w, `{"items": %s}`, items)
			} else {
				fmt.Fprintf(w, `{"data": {"items": %s}}`, items)
			}
		}))

		cfg := &Config{
			Name: "offset-feed", URL: srv.URL, Format: "json", RateLimit: 100, Timeout: "5s",
			Pagination: PaginationConfig{Type: "offset", PageParam: "page"},
			Mapping:    MappingConfig{Root: root, Fields: map[string]string{"cve_id": "cve"}},
		}
		adapter := NewAdapter(cfg, srv.Client())
		r1, err := adapter.Fetch(context.Background(), nil)
		require.NoError(t, err, root)
		assert.Len(t, r1.Patches, 1, root)
		assert.False(t, r1.LastPage, root)

		r2, err := adapter.Fetch(context.Background(), r1.NextCursor)
		require.NoError(t, err, root)
		assert.Empty(t, r2.Patches, root)
		assert.True(t, r2.LastPage, root)
		srv.Close()
	}
}

// Every run reads the whole feed from its first page: the last page of one run
// leaves no position for the next, whichever way the feed marks its end.
func TestAdapter_PaginationRestartsAfterTheLastPage(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		pagination PaginationConfig
		// pastEnd is the body of a page after the last record.
		pastEnd string
	}{
		{"short page", PaginationConfig{Type: "offset", PageParam: "page", PageSize: 2}, `{"items": [], "data": {"items": []}}`},
		{"empty page", PaginationConfig{Type: "offset", PageParam: "page"}, `{"items": [], "data": {"items": []}}`},
		{"page without the root array", PaginationConfig{Type: "offset", PageParam: "page"}, `{"message": "no such page"}`},
		{"cursor to a page without the root array", PaginationConfig{Type: "cursor", CursorParam: "page", CursorPath: "next"}, `{"message": "no such page"}`},
	}
	pages := map[string]string{
		"1": `{"cve": "CVE-2026-0001"}, {"cve": "CVE-2026-0002"}`,
		"2": `{"cve": "CVE-2026-0003"}`,
	}
	for _, tt := range tests {
		for _, root := range []string{"items", "data.items"} { // streaming and buffered paths
			t.Run(tt.name+" "+root, func(t *testing.T) {
				t.Parallel()
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Type", "application/json")
					page := r.URL.Query().Get("page")
					if page == "" {
						page = "1"
					}
					items, ok := pages[page]
					if !ok {
						fmt.Fprint(w, tt.pastEnd)
						return
					}
					n, err := strconv.Atoi(page)
					if err != nil {
						t.Errorf("page = %q", page)
					}
					fmt.Fprintf(w, `{"next": "%d", "items": [%s], "data": {"items": [%s]}}`, n+1, items, items)
				}))
				defer srv.Close()
				adapter := NewAdapter(&Config{
					Name: "restart-feed", URL: srv.URL, Format: "json", RateLimit: 1000, Timeout: "5s",
					Pagination: tt.pagination,
					Mapping:    MappingConfig{Root: root, Fields: map[string]string{"cve_id": "cve"}},
				}, srv.Client())

				var cursor json.RawMessage
				for run := 1; run <= 2; run++ {
					var got []string
					for page := 1; ; page++ {
						require.LessOrEqual(t, page, 3, "run %d does not end", run)
						result, err := adapter.Fetch(context.Background(), cursor)
						require.NoError(t, err)
						for _, p := range result.Patches {
							got = append(got, p.CVEID)
						}
						cursor = result.NextCursor
						if result.LastPage {
							break
						}
					}
					assert.Equal(t, []string{"CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003"}, got, "run %d", run)
				}
			})
		}
	}
}

func TestAdapter_OffsetPagination_FilteredRecordsDontAffectLastPage(t *testing.T) {
	t.Parallel()

	// Page 1 returns PageSize records but some have empty CVE IDs.
	// The adapter must NOT treat the filtered count as the raw count for
	// last-page detection — otherwise it stops paginating prematurely.
	callCount := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		callCount++
		w.Header().Set("Content-Type", "application/json")
		switch callCount {
		case 1:
			// 4 records, PageSize=4, but 1 has empty CVE ID → 3 patches.
			fmt.Fprint(w, `{"items": [
				{"cve": "CVE-2026-0001"},
				{"cve": "CVE-2026-0002"},
				{"cve": ""},
				{"cve": "CVE-2026-0003"}
			]}`)
		case 2:
			// Page 2: fewer than PageSize → truly the last page.
			fmt.Fprint(w, `{"items": [
				{"cve": "CVE-2026-0004"}
			]}`)
		default:
			t.Errorf("unexpected call %d", callCount)
			http.Error(w, "unexpected call", http.StatusInternalServerError)
			return
		}
	}))
	defer srv.Close()

	cfg := &Config{
		Name: "filter-feed", URL: srv.URL, Format: "json",
		RateLimit: 100, Timeout: "5s",
		Pagination: PaginationConfig{
			Type:      "offset",
			PageParam: "page",
			SizeParam: "per_page",
			PageSize:  4,
		},
		Mapping: MappingConfig{
			Root:   "items",
			Fields: map[string]string{"cve_id": "cve"},
		},
	}
	adapter := NewAdapter(cfg, srv.Client())
	ctx := context.Background()

	r1, err := adapter.Fetch(ctx, nil)
	require.NoError(t, err)
	assert.Len(t, r1.Patches, 3, "3 valid CVEs after filtering empty ID")
	assert.False(t, r1.LastPage, "must NOT be last page — raw count equals PageSize")

	r2, err := adapter.Fetch(ctx, r1.NextCursor)
	require.NoError(t, err)
	assert.Len(t, r2.Patches, 1)
	assert.True(t, r2.LastPage, "truly the last page — raw count < PageSize")

	assert.Equal(t, 2, callCount)
}

func TestAdapter_CursorPagination(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		after := r.URL.Query().Get("after")
		w.Header().Set("Content-Type", "application/json")
		switch after {
		case "":
			fmt.Fprint(w, `{"items": [{"cve": "CVE-2026-4001"}], "meta": {"next": "cursor-abc"}}`)
		case "cursor-abc":
			fmt.Fprint(w, `{"items": [{"cve": "CVE-2026-4002"}], "meta": {"next": ""}}`)
		default:
			t.Errorf("unexpected cursor: %s", after)
			http.Error(w, "unexpected cursor", http.StatusInternalServerError)
			return
		}
	}))
	defer srv.Close()

	cfg := &Config{
		Name: "cursor-feed", URL: srv.URL, Format: "json",
		RateLimit: 100, Timeout: "5s",
		Pagination: PaginationConfig{
			Type:        "cursor",
			CursorParam: "after",
			CursorPath:  "meta.next",
		},
		Mapping: MappingConfig{
			Root:   "items",
			Fields: map[string]string{"cve_id": "cve"},
		},
	}
	adapter := NewAdapter(cfg, srv.Client())
	ctx := context.Background()

	r1, err := adapter.Fetch(ctx, nil)
	require.NoError(t, err)
	assert.Len(t, r1.Patches, 1)
	assert.False(t, r1.LastPage)

	r2, err := adapter.Fetch(ctx, r1.NextCursor)
	require.NoError(t, err)
	assert.Len(t, r2.Patches, 1)
	assert.True(t, r2.LastPage, "empty cursor path value means last page")
}

func TestAdapter_LinkHeaderPagination(t *testing.T) {
	t.Parallel()

	var srvURL string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		path := r.URL.Path
		if strings.HasSuffix(path, "/page2") {
			// No Link header on last page.
			fmt.Fprint(w, `{"items": [{"cve": "CVE-2026-5002"}]}`)
			return
		}
		// First page — include Link header with next.
		w.Header().Set("Link", fmt.Sprintf(`<%s/page2>; rel="next"`, srvURL))
		fmt.Fprint(w, `{"items": [{"cve": "CVE-2026-5001"}]}`)
	}))
	srvURL = srv.URL
	defer srv.Close()

	cfg := &Config{
		Name: "link-feed", URL: srv.URL, Format: "json",
		RateLimit: 100, Timeout: "5s",
		Pagination: PaginationConfig{Type: "link-header"},
		Mapping: MappingConfig{
			Root:   "items",
			Fields: map[string]string{"cve_id": "cve"},
		},
	}
	adapter := NewAdapter(cfg, srv.Client())
	ctx := context.Background()

	r1, err := adapter.Fetch(ctx, nil)
	require.NoError(t, err)
	assert.Len(t, r1.Patches, 1)
	assert.Equal(t, "CVE-2026-5001", r1.Patches[0].CVEID)
	assert.False(t, r1.LastPage)

	r2, err := adapter.Fetch(ctx, r1.NextCursor)
	require.NoError(t, err)
	assert.Len(t, r2.Patches, 1)
	assert.Equal(t, "CVE-2026-5002", r2.Patches[0].CVEID)
	assert.True(t, r2.LastPage, "no Link rel=next means last page")
}

// TestAdapter_CredentialStaysOnOrigin has a feed lead to another origin by its next link or by a
// redirect. Go's client drops the Authorization header on such a redirect, but not one that the
// operator named.
func TestAdapter_CredentialStaysOnOrigin(t *testing.T) {
	t.Setenv("TEST_FEED_SECRET", "feed-secret")
	bearer := AuthConfig{Type: "bearer", TokenEnv: "TEST_FEED_SECRET"}
	header := AuthConfig{Type: "header", HeaderName: "X-Api-Key", HeaderValueEnv: "TEST_FEED_SECRET"}
	basic := AuthConfig{Type: "basic", UsernameEnv: "TEST_FEED_SECRET", PasswordEnv: "TEST_FEED_SECRET"}

	for name, tc := range map[string]struct {
		auth     AuthConfig
		redirect bool // the feed redirects, instead of linking to a next page
		sameHost bool
		refused  bool
	}{
		"next link, bearer":                  {auth: bearer, refused: true},
		"next link, header":                  {auth: header, refused: true},
		"next link, basic":                   {auth: basic, refused: true},
		"next link, no credential":           {},
		"next link on the origin, header":    {auth: header, sameHost: true},
		"redirect, bearer":                   {auth: bearer, redirect: true, refused: true},
		"redirect, header":                   {auth: header, redirect: true, refused: true},
		"redirect, no credential":            {redirect: true},
		"redirect within the origin, header": {auth: header, redirect: true, sameHost: true},
	} {
		t.Run(name, func(t *testing.T) {
			page := func(w http.ResponseWriter) {
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprint(w, `{"items": [{"cve": "CVE-2026-5001"}]}`)
			}
			var elsewhere []http.Header
			other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				elsewhere = append(elsewhere, r.Header.Clone())
				page(w)
			}))
			defer other.Close()
			var srv *httptest.Server
			srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				target := other.URL + "/page2"
				if tc.sameHost {
					target = srv.URL + "/page2"
				}
				switch {
				case r.URL.Path == "/page2":
				case tc.redirect:
					http.Redirect(w, r, target, http.StatusFound)
					return
				default:
					w.Header().Set("Link", `<`+target+`>; rel="next"`)
				}
				page(w)
			}))
			defer srv.Close()

			adapter := NewAdapter(&Config{
				Name: "origin-feed", URL: srv.URL + "/feed", Format: "json", RateLimit: 100, Timeout: "5s",
				Auth: tc.auth, Pagination: PaginationConfig{Type: "link-header"},
				Mapping: MappingConfig{Root: "items", Fields: map[string]string{"cve_id": "cve"}},
			}, &http.Client{})
			var err error
			var res *feed.FetchResult
			for cur := json.RawMessage(nil); ; cur = res.NextCursor {
				if res, err = adapter.Fetch(t.Context(), cur); err != nil || res.LastPage {
					break
				}
			}
			if tc.refused {
				require.ErrorContains(t, err, "leaves the origin")
				assert.NotContains(t, err.Error(), "feed-secret")
				assert.Empty(t, elsewhere, "requests to the other origin")
				return
			}
			require.NoError(t, err)
			if !tc.sameHost {
				assert.Len(t, elsewhere, 1)
			}
		})
	}
}

// TestAdapter_StoredPageOnOtherOrigin resumes from a page address that does not fit the feed's
// configuration, such as one stored before the operator changed the URL.
func TestAdapter_StoredPageOnOtherOrigin(t *testing.T) {
	t.Setenv("TEST_FEED_SECRET", "feed-secret")
	var elsewhere, asked int
	page := func(n *int) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			*n++
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"items": [{"cve": "CVE-2026-5001"}]}`)
		}
	}
	other := httptest.NewServer(page(&elsewhere))
	defer other.Close()
	srv := httptest.NewServer(page(&asked))
	defer srv.Close()
	stored, err := json.Marshal(cursor{NextURL: other.URL + "/page2"})
	require.NoError(t, err)

	cfg := Config{
		Name: "stored-feed", URL: srv.URL, Format: "json", RateLimit: 100, Timeout: "5s",
		Auth:       AuthConfig{Type: "header", HeaderName: "X-Api-Key", HeaderValueEnv: "TEST_FEED_SECRET"},
		Pagination: PaginationConfig{Type: "link-header"},
		Mapping:    MappingConfig{Root: "items", Fields: map[string]string{"cve_id": "cve"}},
	}
	res, err := NewAdapter(&cfg, srv.Client()).Fetch(t.Context(), stored)
	require.NoError(t, err)
	assert.Len(t, res.Patches, 1)
	assert.Equal(t, 1, asked, "requests for the feed's first page")
	assert.Zero(t, elsewhere, "requests to the other origin")

	cfg.Auth = AuthConfig{}
	_, err = NewAdapter(&cfg, srv.Client()).Fetch(t.Context(), stored)
	require.NoError(t, err)
	assert.Equal(t, 1, elsewhere, "a feed without a credential goes on where it stopped")
}

// TestAdapter_ErrorsNameAddressSafely: an error is stored and logged, and a page address can hold
// a password or be as long as its server likes.
func TestAdapter_ErrorsNameAddressSafely(t *testing.T) {
	t.Setenv("TEST_FEED_SECRET", "feed-secret")
	long := strings.Repeat("a", 100_000)
	for name, answer := range map[string]http.HandlerFunc{
		"status": func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) },
		"content type": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/html")
		},
		"long content type": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/"+long)
		},
		"link elsewhere": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Link", `<https://elsewhere.example/`+long+`>; rel="next"`)
			fmt.Fprint(w, `{"items": []}`)
		},
		"link unreadable": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Link", `<https://elsewhere.example:port/`+long+`>; rel="next"`)
			fmt.Fprint(w, `{"items": []}`)
		},
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(answer)
			defer srv.Close()
			adapter := NewAdapter(&Config{
				Name: "error-feed", URL: strings.Replace(srv.URL, "http://", "http://user:url-password@", 1), Format: "json",
				RateLimit: 100, Timeout: "5s",
				Auth:       AuthConfig{Type: "bearer", TokenEnv: "TEST_FEED_SECRET"},
				Pagination: PaginationConfig{Type: "link-header"},
				Mapping:    MappingConfig{Root: "items", Fields: map[string]string{"cve_id": "cve"}},
			}, srv.Client())
			_, err := adapter.Fetch(t.Context(), nil)
			require.Error(t, err)
			assert.NotContains(t, err.Error(), "url-password")
			assert.Less(t, len(err.Error()), 1000)
		})
	}
}

// TestAdapter_RelativeNextLink: RFC 8288 allows a relative reference, which is relative to the
// page that holds it.
func TestAdapter_RelativeNextLink(t *testing.T) {
	t.Parallel()
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.RequestURI())
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.RequestURI() {
		case "/v1/feed":
			w.Header().Set("Link", `</v2/feed?page=2>; rel="next"`)
		case "/v2/feed?page=2":
			w.Header().Set("Link", `<feed?page=3>; rel="next"`)
		case "/v2/feed?page=3":
			w.Header().Set("Link", `</moved>; rel="next"`)
		case "/moved":
			http.Redirect(w, r, "/v3/feed", http.StatusFound)
			return
		case "/v3/feed":
			w.Header().Set("Link", `<feed?page=5>; rel="next"`)
		}
		fmt.Fprint(w, `{"items": [{"cve": "CVE-2026-5001"}]}`)
	}))
	defer srv.Close()
	adapter := NewAdapter(&Config{
		Name: "relative-feed", URL: srv.URL + "/v1/feed", Format: "json", RateLimit: 100, Timeout: "5s",
		Pagination: PaginationConfig{Type: "link-header"},
		Mapping:    MappingConfig{Root: "items", Fields: map[string]string{"cve_id": "cve"}},
	}, srv.Client())
	res, err := adapter.Fetch(t.Context(), nil)
	for err == nil && !res.LastPage {
		res, err = adapter.Fetch(t.Context(), res.NextCursor)
	}
	require.NoError(t, err)
	assert.Equal(t, []string{"/v1/feed", "/v2/feed?page=2", "/v2/feed?page=3", "/moved", "/v3/feed", "/v3/feed?page=5"}, paths)
}

// --- Task 6: Auth (Design doc test cases #7, #8) ---

func TestAdapter_BearerAuth(t *testing.T) {
	t.Setenv("TEST_BEARER_TOKEN", "secret-token-123")

	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"items": [{"cve": "CVE-2026-6001"}]}`)
	}))
	defer srv.Close()

	cfg := &Config{
		Name: "bearer-feed", URL: srv.URL, Format: "json",
		RateLimit: 100, Timeout: "5s",
		Auth: AuthConfig{Type: "bearer", TokenEnv: "TEST_BEARER_TOKEN"},
		Mapping: MappingConfig{
			Root:   "items",
			Fields: map[string]string{"cve_id": "cve"},
		},
	}
	adapter := NewAdapter(cfg, srv.Client())
	_, err := adapter.Fetch(context.Background(), nil)
	require.NoError(t, err)
	assert.Equal(t, "Bearer secret-token-123", gotAuth)
}

func TestAdapter_BasicAuth(t *testing.T) {
	t.Setenv("TEST_USER", "admin")
	t.Setenv("TEST_PASS", "secret")

	var gotUser, gotPass string
	var gotOK bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUser, gotPass, gotOK = r.BasicAuth()
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"items": [{"cve": "CVE-2026-6002"}]}`)
	}))
	defer srv.Close()

	cfg := &Config{
		Name: "basic-feed", URL: srv.URL, Format: "json",
		RateLimit: 100, Timeout: "5s",
		Auth: AuthConfig{Type: "basic", UsernameEnv: "TEST_USER", PasswordEnv: "TEST_PASS"},
		Mapping: MappingConfig{
			Root:   "items",
			Fields: map[string]string{"cve_id": "cve"},
		},
	}
	adapter := NewAdapter(cfg, srv.Client())
	_, err := adapter.Fetch(context.Background(), nil)
	require.NoError(t, err)
	assert.True(t, gotOK)
	assert.Equal(t, "admin", gotUser)
	assert.Equal(t, "secret", gotPass)
}

func TestAdapter_HeaderAuth(t *testing.T) {
	t.Setenv("TEST_API_KEY", "key-xyz")

	var gotHeader string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHeader = r.Header.Get("X-API-Key")
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"items": [{"cve": "CVE-2026-6003"}]}`)
	}))
	defer srv.Close()

	cfg := &Config{
		Name: "header-feed", URL: srv.URL, Format: "json",
		RateLimit: 100, Timeout: "5s",
		Auth: AuthConfig{Type: "header", HeaderName: "X-API-Key", HeaderValueEnv: "TEST_API_KEY"},
		Mapping: MappingConfig{
			Root:   "items",
			Fields: map[string]string{"cve_id": "cve"},
		},
	}
	adapter := NewAdapter(cfg, srv.Client())
	_, err := adapter.Fetch(context.Background(), nil)
	require.NoError(t, err)
	assert.Equal(t, "key-xyz", gotHeader)
}

func TestAdapter_AuthEnvVarUnset(t *testing.T) {
	// Deliberately do NOT set any env var. No t.Parallel() — shares env/slog state.

	// Capture slog output so the expected WARN doesn't leak to test output.
	var logBuf bytes.Buffer
	defaultlog.Replace(t, slog.NewTextHandler(&logBuf, nil))

	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"items": [{"cve": "CVE-2026-6004"}]}`)
	}))
	defer srv.Close()

	cfg := &Config{
		Name: "noauth-feed", URL: srv.URL, Format: "json",
		RateLimit: 100, Timeout: "5s",
		Auth: AuthConfig{Type: "bearer", TokenEnv: "NONEXISTENT_TOKEN_VAR_12345"},
		Mapping: MappingConfig{
			Root:   "items",
			Fields: map[string]string{"cve_id": "cve"},
		},
	}
	adapter := NewAdapter(cfg, srv.Client())
	result, err := adapter.Fetch(context.Background(), nil)
	require.NoError(t, err, "missing auth env var should not cause error")
	assert.Empty(t, gotAuth, "no auth header should be sent when env var is unset")
	assert.Len(t, result.Patches, 1)
	assert.Contains(t, logBuf.String(), "auth env var not set",
		"should log a warning when auth env var is missing")
}

// --- Task 7: Rate Limiting & Error Handling (Design doc test cases #10, #11) ---

func TestAdapter_RateLimiting(t *testing.T) {
	t.Parallel()

	requestTimes := []time.Time{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestTimes = append(requestTimes, time.Now())
		w.Header().Set("Content-Type", "application/json")
		// Return a page with items to keep paginating.
		page := r.URL.Query().Get("page")
		switch page {
		case "", "1":
			json.NewEncoder(w).Encode(map[string]any{ //nolint:gosec // G104: test helper
				"items": []map[string]any{{"cve": "CVE-2026-7001"}, {"cve": "CVE-2026-7002"}},
			})
		case "2":
			json.NewEncoder(w).Encode(map[string]any{ //nolint:gosec // G104: test helper
				"items": []map[string]any{{"cve": "CVE-2026-7003"}},
			})
		}
	}))
	defer srv.Close()

	cfg := &Config{
		Name: "ratelimit-feed", URL: srv.URL, Format: "json",
		RateLimit: 2, // 2 req/sec → at least 500ms between requests
		Timeout:   "5s",
		Pagination: PaginationConfig{
			Type:      "offset",
			PageParam: "page",
			SizeParam: "per_page",
			PageSize:  2,
		},
		Mapping: MappingConfig{
			Root:   "items",
			Fields: map[string]string{"cve_id": "cve"},
		},
	}
	// The first request is delivered slowly, as a first TCP dial on a loaded
	// host can be. That latency does not count toward the limiter's spacing.
	client := srv.Client()
	client.Transport = &firstRequestDelay{next: client.Transport, delay: 150 * time.Millisecond}
	adapter := NewAdapter(cfg, client)
	ctx := context.Background()

	start := time.Now()
	r1, err := adapter.Fetch(ctx, nil)
	require.NoError(t, err)
	assert.False(t, r1.LastPage)

	r2, err := adapter.Fetch(ctx, r1.NextCursor)
	require.NoError(t, err)
	assert.True(t, r2.LastPage)

	require.Len(t, requestTimes, 2)
	// With rate=2/sec and burst 1, the second Wait returns no earlier than
	// 500ms after the first Wait began, which was after start. The gap between
	// the two arrivals at the server is not bounded: it shrinks by however much
	// longer the first request took to arrive. The 1ms allowance covers the
	// limiter truncating its float delay to whole nanoseconds.
	elapsed := requestTimes[1].Sub(start)
	assert.GreaterOrEqual(t, elapsed, 499*time.Millisecond,
		"second request should wait for the rate limiter, it arrived %v after the first Fetch began", elapsed)
}

// firstRequestDelay is an http.RoundTripper that holds back the first request
// it sends by delay.
type firstRequestDelay struct {
	next  http.RoundTripper
	delay time.Duration
	sent  bool
}

func (d *firstRequestDelay) RoundTrip(r *http.Request) (*http.Response, error) {
	if !d.sent {
		d.sent = true
		time.Sleep(d.delay)
	}
	return d.next.RoundTrip(r)
}

func TestAdapter_URLUnreachable(t *testing.T) {
	t.Parallel()

	cfg := &Config{
		Name: "unreachable-feed", URL: "http://192.0.2.1:1", Format: "json",
		RateLimit: 100, Timeout: "1s",
		Mapping: MappingConfig{
			Root:   "items",
			Fields: map[string]string{"cve_id": "cve"},
		},
	}
	adapter := NewAdapter(cfg, nil)
	_, err := adapter.Fetch(context.Background(), nil)
	assert.Error(t, err, "unreachable URL should return error")
}

func TestAdapter_NonJSONResponse(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, "<html>not json</html>")
	}))
	defer srv.Close()

	cfg := &Config{
		Name: "html-feed", URL: srv.URL, Format: "json",
		RateLimit: 100, Timeout: "5s",
		Mapping: MappingConfig{
			Root:   "items",
			Fields: map[string]string{"cve_id": "cve"},
		},
	}
	adapter := NewAdapter(cfg, srv.Client())
	_, err := adapter.Fetch(context.Background(), nil)
	assert.Error(t, err, "non-JSON response should cause error")
}

func TestAdapter_HTTP500(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	cfg := &Config{
		Name: "error-feed", URL: srv.URL, Format: "json",
		RateLimit: 100, Timeout: "5s",
		Mapping: MappingConfig{
			Root:   "items",
			Fields: map[string]string{"cve_id": "cve"},
		},
	}
	adapter := NewAdapter(cfg, srv.Client())
	_, err := adapter.Fetch(context.Background(), nil)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "500")
}

func TestAdapter_EmptyResultArray(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"items": []}`)
	}))
	defer srv.Close()

	cfg := &Config{
		Name: "empty-feed", URL: srv.URL, Format: "json",
		RateLimit: 100, Timeout: "5s",
		Mapping: MappingConfig{
			Root:   "items",
			Fields: map[string]string{"cve_id": "cve"},
		},
	}
	adapter := NewAdapter(cfg, srv.Client())
	result, err := adapter.Fetch(context.Background(), nil)
	require.NoError(t, err)
	assert.Empty(t, result.Patches)
	assert.True(t, result.LastPage)
}

// --- Streaming JSON parse tests (Task 9) ---

func TestAdapter_FetchJSON_StreamingSimpleRoot(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"vulnerabilities": [
			{"cve": "CVE-2026-8001", "summary": "First vuln", "score": 7.5},
			{"cve": "CVE-2026-8002", "summary": "Second vuln", "score": 9.1}
		]}`)
	}))
	defer srv.Close()

	cfg := &Config{
		Name: "stream-feed", URL: srv.URL, Format: "json",
		RateLimit: 100, Timeout: "5s",
		Mapping: MappingConfig{
			Root: "vulnerabilities",
			Fields: map[string]string{
				"cve_id":        "cve",
				"description":   "summary",
				"cvss_v3_score": "score",
			},
		},
	}
	adapter := NewAdapter(cfg, srv.Client())
	result, err := adapter.Fetch(context.Background(), nil)
	require.NoError(t, err)
	require.Len(t, result.Patches, 2)

	assert.Equal(t, "CVE-2026-8001", result.Patches[0].CVEID)
	assert.Equal(t, "First vuln", *result.Patches[0].DescriptionPrimary)
	assert.Equal(t, 7.5, *result.Patches[0].CVSSv3Score)

	assert.Equal(t, "CVE-2026-8002", result.Patches[1].CVEID)
	assert.Equal(t, "Second vuln", *result.Patches[1].DescriptionPrimary)
	assert.Equal(t, 9.1, *result.Patches[1].CVSSv3Score)

	assert.Equal(t, "stream-feed", result.SourceMeta.SourceName)
	assert.True(t, result.LastPage)
}

func TestAdapter_FetchJSON_BufferedNestedRoot(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"data": {"items": [
			{"cve": "CVE-2026-8003", "summary": "Nested vuln"}
		]}}`)
	}))
	defer srv.Close()

	cfg := &Config{
		Name: "nested-buffered-feed", URL: srv.URL, Format: "json",
		RateLimit: 100, Timeout: "5s",
		Mapping: MappingConfig{
			Root: "data.items",
			Fields: map[string]string{
				"cve_id":      "cve",
				"description": "summary",
			},
		},
	}
	adapter := NewAdapter(cfg, srv.Client())
	result, err := adapter.Fetch(context.Background(), nil)
	require.NoError(t, err)
	require.Len(t, result.Patches, 1)
	assert.Equal(t, "CVE-2026-8003", result.Patches[0].CVEID)
	assert.Equal(t, "Nested vuln", *result.Patches[0].DescriptionPrimary)
	assert.True(t, result.LastPage)
}

func TestAdapter_FetchJSON_StreamingWithCursorPagination(t *testing.T) {
	t.Parallel()

	callCount := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		callCount++
		after := r.URL.Query().Get("after")
		w.Header().Set("Content-Type", "application/json")
		switch after {
		case "":
			fmt.Fprint(w, `{"next_cursor": "abc123", "results": [{"cve": "CVE-2026-8004"}]}`)
		case "abc123":
			fmt.Fprint(w, `{"next_cursor": "", "results": [{"cve": "CVE-2026-8005"}]}`)
		default:
			t.Errorf("unexpected cursor: %s", after)
			http.Error(w, "unexpected cursor", http.StatusInternalServerError)
			return
		}
	}))
	defer srv.Close()

	cfg := &Config{
		Name: "stream-cursor-feed", URL: srv.URL, Format: "json",
		RateLimit: 100, Timeout: "5s",
		Pagination: PaginationConfig{
			Type:        "cursor",
			CursorParam: "after",
			CursorPath:  "next_cursor",
		},
		Mapping: MappingConfig{
			Root:   "results",
			Fields: map[string]string{"cve_id": "cve"},
		},
	}
	adapter := NewAdapter(cfg, srv.Client())
	ctx := context.Background()

	// Page 1: cursor present → not last page.
	r1, err := adapter.Fetch(ctx, nil)
	require.NoError(t, err)
	require.Len(t, r1.Patches, 1)
	assert.Equal(t, "CVE-2026-8004", r1.Patches[0].CVEID)
	assert.False(t, r1.LastPage)

	// Page 2: empty cursor → last page.
	r2, err := adapter.Fetch(ctx, r1.NextCursor)
	require.NoError(t, err)
	require.Len(t, r2.Patches, 1)
	assert.Equal(t, "CVE-2026-8005", r2.Patches[0].CVEID)
	assert.True(t, r2.LastPage)

	assert.Equal(t, 2, callCount)
}

func TestAdapter_FetchJSON_StreamingEmptyArray(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"items": []}`)
	}))
	defer srv.Close()

	cfg := &Config{
		Name: "stream-empty-feed", URL: srv.URL, Format: "json",
		RateLimit: 100, Timeout: "5s",
		Mapping: MappingConfig{
			Root:   "items",
			Fields: map[string]string{"cve_id": "cve"},
		},
	}
	adapter := NewAdapter(cfg, srv.Client())
	result, err := adapter.Fetch(context.Background(), nil)
	require.NoError(t, err)
	assert.Empty(t, result.Patches)
	assert.True(t, result.LastPage)
}

func TestAdapter_FetchJSON_StreamingCursorBeforeArray(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		after := r.URL.Query().Get("after")
		w.Header().Set("Content-Type", "application/json")
		switch after {
		case "":
			// Cursor key appears BEFORE the array key in JSON output.
			fmt.Fprint(w, `{"next_cursor": "page2tok", "results": [{"cve": "CVE-2026-8006"}]}`)
		case "page2tok":
			fmt.Fprint(w, `{"next_cursor": "", "results": [{"cve": "CVE-2026-8007"}]}`)
		default:
			t.Errorf("unexpected cursor: %s", after)
			http.Error(w, "unexpected cursor", http.StatusInternalServerError)
			return
		}
	}))
	defer srv.Close()

	cfg := &Config{
		Name: "stream-cursor-before-feed", URL: srv.URL, Format: "json",
		RateLimit: 100, Timeout: "5s",
		Pagination: PaginationConfig{
			Type:        "cursor",
			CursorParam: "after",
			CursorPath:  "next_cursor",
		},
		Mapping: MappingConfig{
			Root:   "results",
			Fields: map[string]string{"cve_id": "cve"},
		},
	}
	adapter := NewAdapter(cfg, srv.Client())
	ctx := context.Background()

	r1, err := adapter.Fetch(ctx, nil)
	require.NoError(t, err)
	require.Len(t, r1.Patches, 1)
	assert.Equal(t, "CVE-2026-8006", r1.Patches[0].CVEID)
	assert.False(t, r1.LastPage, "cursor present → not last page")

	r2, err := adapter.Fetch(ctx, r1.NextCursor)
	require.NoError(t, err)
	require.Len(t, r2.Patches, 1)
	assert.Equal(t, "CVE-2026-8007", r2.Patches[0].CVEID)
	assert.True(t, r2.LastPage, "empty cursor → last page")
}

// A record whose CVE ID is malformed is left out with one warning a page, which names a
// few of the IDs, and is counted for the feed handler. A record with no CVE ID is ordinary
// in a feed that also lists other advisories and is not reported. Both ways of reading a
// body do the same.
func TestAdapter_ReportsMalformedCVEIDs(t *testing.T) {
	longID := "CVE-2026-" + strings.Repeat("9", 5000)
	records := `[{"cve": "CVE-2026-0001"}, {"cve": "CVE-2026-X1"}, {"cve": ""}, {"note": "no ID"}, {"cve": "` + longID + `"},
		{"cve": {"id": "CVE-2026-X3"}}, {"cve": "X4"}, {"cve": "X5"}, {"cve": "X6"}, {"cve": "X7"}, {"cve": "CVE-2026-0002"}]`
	for _, tc := range []struct{ name, root, body string }{
		{"streamed", "items", `{"items": ` + records + `}`},
		{"buffered", "data.items", `{"data": {"items": ` + records + `}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			defaultlog.Replace(t, slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelWarn}))
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprint(w, tc.body)
			}))
			defer srv.Close()

			result, err := NewAdapter(&Config{
				Name: "custom", URL: srv.URL, Format: "json", RateLimit: 100, Timeout: "5s",
				Mapping: MappingConfig{Root: tc.root, Fields: map[string]string{"cve_id": "cve"}},
			}, srv.Client()).Fetch(context.Background(), nil)
			require.NoError(t, err)
			require.Len(t, result.Patches, 2)
			assert.Equal(t, 7, result.MalformedIDs)

			var warning struct {
				Msg     string   `json:"msg"`
				Feed    string   `json:"feed"`
				Records int      `json:"records"`
				CVEIDs  []string `json:"cve_ids"`
			}
			require.NoError(t, json.Unmarshal(logs.Bytes(), &warning), "want one warning, got: %s", logs.String())
			assert.Equal(t, "generic feed: records with a malformed CVE ID left out", warning.Msg)
			assert.Equal(t, "custom", warning.Feed)
			assert.Equal(t, 7, warning.Records)
			assert.Equal(t, []string{"CVE-2026-X1", longID[:64] + "…", `{"id": "CVE-2026-X3"}`, "X4", "X5"}, warning.CVEIDs)
		})
	}
}

// A page without a malformed ID logs nothing.
func TestAdapter_NoWarningWithoutMalformedCVEIDs(t *testing.T) {
	var logs bytes.Buffer
	defaultlog.Replace(t, slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelWarn}))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"items": [{"cve": "CVE-2026-0001"}, {"cve": ""}, {"note": "no ID"}]}`)
	}))
	defer srv.Close()

	result, err := NewAdapter(&Config{
		Name: "custom", URL: srv.URL, Format: "json", RateLimit: 100, Timeout: "5s",
		Mapping: MappingConfig{Root: "items", Fields: map[string]string{"cve_id": "cve"}},
	}, srv.Client()).Fetch(context.Background(), nil)
	require.NoError(t, err)
	assert.Len(t, result.Patches, 1)
	assert.Zero(t, result.MalformedIDs)
	assert.Empty(t, logs.String())
}
