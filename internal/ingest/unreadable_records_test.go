// ABOUTME: Tests feed runs with records that an adapter cannot read, through each real adapter, the real merge and a database.
// ABOUTME: Covers which records are still stored, when a run fails, the run after the repair, and what the log says.
package ingest_test

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	promtestutil "github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/scarson/cvert-ops/internal/feed"
	"github.com/scarson/cvert-ops/internal/feed/generic"
	"github.com/scarson/cvert-ops/internal/feed/ghsa"
	"github.com/scarson/cvert-ops/internal/feed/kev"
	"github.com/scarson/cvert-ops/internal/feed/mitre"
	"github.com/scarson/cvert-ops/internal/feed/msrc"
	"github.com/scarson/cvert-ops/internal/feed/nvd"
	"github.com/scarson/cvert-ops/internal/feed/osv"
	"github.com/scarson/cvert-ops/internal/feed/redhat"
	"github.com/scarson/cvert-ops/internal/ingest"
	"github.com/scarson/cvert-ops/internal/merge"
	"github.com/scarson/cvert-ops/internal/metrics"
	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
	"github.com/scarson/cvert-ops/internal/testutil/reroute"
)

// upstreamText is in the unreadable records and must not reach the log or the fetch log.
const upstreamText = "TEXT-OF-THE-RECORD"

// longNumber is a number that no field can hold. The error of encoding/json quotes it.
var longNumber = strings.Repeat("7", 300) + "e999"

// published is what a source serves: its records, and the day it last changed.
type published struct {
	records []string
	day     int
}

func (p published) time() string { return fmt.Sprintf("2026-01-%02dT00:00:00Z", p.day) }

// recordID is the CVE ID of the record at position i.
func recordID(i int) string { return fmt.Sprintf("CVE-2026-%d", 10001+i) }

// recordSource is one kind of feed and how it publishes records.
type recordSource struct {
	name       string
	start      string                                 // the cursor of the first run, "" for none
	good       func(id, modified string) string       // a record that the adapter reads
	unreadable map[string]string                      // records that it cannot read, by what is wrong
	serve      func(published) http.HandlerFunc       // the source's server
	adapter    func(client *http.Client) feed.Adapter // the adapter that reads it
}

func jsonArray(records []string) string { return "[" + strings.Join(records, ",") + "]" }

func write(w http.ResponseWriter, body string) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = io.WriteString(w, body)
}

// archiveOf builds a ZIP archive with one entry for each record.
func archiveOf(records []string, name func(i int) string) []byte {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for i, record := range records {
		entry, err := zw.Create(name(i))
		if err == nil {
			_, err = io.WriteString(entry, record)
		}
		if err != nil {
			panic(err)
		}
	}
	if err := zw.Close(); err != nil {
		panic(err)
	}
	return buf.Bytes()
}

// serveOSV serves an OSV bucket with one ecosystem: ecosystems.txt, its all.zip,
// modified_id.csv and each advisory.
func serveOSV(p published) http.HandlerFunc {
	name := func(i int) string { return recordID(i) + ".json" }
	return func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "modified_id.csv"):
			for i := range p.records {
				_, _ = fmt.Fprintf(w, "%s,%s\n", p.time(), "Go/"+recordID(i))
			}
		case strings.HasSuffix(r.URL.Path, "ecosystems.txt"):
			_, _ = io.WriteString(w, "Go\n")
		case strings.HasSuffix(r.URL.Path, "Go/all.zip"):
			_, _ = w.Write(archiveOf(p.records, name))
		default:
			for i, record := range p.records {
				if strings.HasSuffix(r.URL.Path, name(i)) {
					write(w, record)
					return
				}
			}
			http.NotFound(w, r)
		}
	}
}

func recordSources() []recordSource {
	goodOSV := func(id, modified string) string {
		return fmt.Sprintf(`{"id":%q,"modified":%q,"details":"about it"}`, id, modified)
	}
	unreadableOSV := map[string]string{
		"not JSON":      `{` + upstreamText,
		"another type":  `["` + upstreamText + `"]`,
		"a bad field":   `{"affected":"` + upstreamText + `","id":"GO-2026-1"}`,
		"no ID":         `{"details":"` + upstreamText + `"}`,
		"an empty file": ``,
	}
	return []recordSource{
		{
			name:  "nvd",
			start: fmt.Sprintf(`{"window_start":%q,"window_end":%q}`, time.Now().UTC().Add(-time.Hour).Format(time.RFC3339), time.Now().UTC().Format(time.RFC3339)),
			good: func(id, modified string) string {
				return fmt.Sprintf(`{"cve":{"id":%q,"lastModified":%q}}`, id, modified)
			},
			unreadable: map[string]string{
				"another type":   `"` + upstreamText + `"`,
				"a bad field":    `{"cve":{"metrics":"` + upstreamText + `","id":"CVE-2026-1"}}`,
				"a bad number":   `{"cve":{"id":"CVE-2026-1","metrics":{"cvssMetricV31":[{"cvssData":{"baseScore":` + longNumber + `}}]}}}`,
				"no ID":          `{"cve":{"vulnStatus":"` + upstreamText + `"}}`,
				"a malformed ID": `{"cve":{"id":"CVE-2026-` + strings.Repeat("X", 100) + upstreamText + `"}}`,
				"null":           `null`,
			},
			serve: func(p published) http.HandlerFunc {
				return func(w http.ResponseWriter, _ *http.Request) {
					write(w, fmt.Sprintf(`{"totalResults":%d,"vulnerabilities":%s}`, len(p.records), jsonArray(p.records)))
				}
			},
			adapter: func(client *http.Client) feed.Adapter { return nvd.New(client) },
		},
		{
			name: "kev",
			good: func(id, modified string) string {
				return fmt.Sprintf(`{"cveID":%q,"dateAdded":%q}`, id, modified[:10])
			},
			unreadable: map[string]string{
				"another type":   `["` + upstreamText + `"]`,
				"a bad field":    `{"notes":{"text":"` + upstreamText + `"},"cveID":"CVE-2026-1"}`,
				"no ID":          `{"notes":"` + upstreamText + `"}`,
				"a malformed ID": `{"cveID":"CVE-2026-` + strings.Repeat("X", 100) + upstreamText + `"}`,
			},
			serve: func(p published) http.HandlerFunc {
				return func(w http.ResponseWriter, _ *http.Request) {
					write(w, fmt.Sprintf(`{"catalogVersion":"day %d","dateReleased":%q,"vulnerabilities":%s}`, p.day, p.time(), jsonArray(p.records)))
				}
			},
			adapter: func(client *http.Client) feed.Adapter { return kev.New(client) },
		},
		{
			name: "ghsa",
			good: func(id, modified string) string {
				return fmt.Sprintf(`{"ghsa_id":"GHSA-%s","cve_id":%q,"updated_at":%q}`, id, id, modified)
			},
			unreadable: map[string]string{
				"another type": `7`,
				"a bad field":  `{"severity":["` + upstreamText + `"],"ghsa_id":"GHSA-1"}`,
				"a bad number": `{"ghsa_id":"GHSA-1","cvss":{"score":` + longNumber + `}}`,
				"no ID":        `{"cve_id":"CVE-2026-1","summary":"` + upstreamText + `"}`,
			},
			serve: func(p published) http.HandlerFunc {
				return func(w http.ResponseWriter, _ *http.Request) { write(w, jsonArray(p.records)) }
			},
			adapter: func(client *http.Client) feed.Adapter { return ghsa.New(client) },
		},
		{
			name: "mitre",
			good: func(id, modified string) string {
				return fmt.Sprintf(`{"cveMetadata":{"cveId":%q,"state":"PUBLISHED","dateUpdated":%q}}`, id, modified)
			},
			unreadable: map[string]string{
				"not JSON":       `{` + upstreamText,
				"another type":   `["` + upstreamText + `"]`,
				"a bad field":    `{"cveMetadata":{"cveId":"CVE-2026-1","dateUpdated":"2026-01-01T00:00:00Z"},"containers":"` + upstreamText + `"}`,
				"a bad date":     `{"cveMetadata":{"cveId":"CVE-2026-1","dateUpdated":["` + upstreamText + `"]}}`,
				"no ID":          `{"cveMetadata":{"state":"` + upstreamText + `"}}`,
				"a malformed ID": `{"cveMetadata":{"cveId":"CVE-2026-` + strings.Repeat("X", 100) + upstreamText + `"}}`,
				"an empty file":  ``,
			},
			serve: func(p published) http.HandlerFunc {
				archive := archiveOf(p.records, func(i int) string { return "cvelistV5-main/cves/2026/10xxx/" + recordID(i) + ".json" })
				return func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(archive) }
			},
			adapter: func(client *http.Client) feed.Adapter { return mitre.New(client) },
		},
		{
			name: "osv, the first walk", good: goodOSV, unreadable: unreadableOSV, serve: serveOSV,
			adapter: func(client *http.Client) feed.Adapter { return osv.New(client) },
		},
		{
			name: "osv, changed advisories", start: `{"last_modified":"2025-12-01T00:00:00Z"}`,
			good: goodOSV, unreadable: unreadableOSV, serve: serveOSV,
			adapter: func(client *http.Client) feed.Adapter { return osv.New(client) },
		},
		{
			name: "msrc",
			good: func(id, _ string) string { return fmt.Sprintf(`{"cve":%q}`, id) },
			unreadable: map[string]string{
				"no ID": `{"title":"` + upstreamText + `"}`,
			},
			serve: func(p published) http.HandlerFunc {
				return func(w http.ResponseWriter, r *http.Request) {
					if strings.HasSuffix(r.URL.Path, "changes.csv") {
						_, _ = fmt.Fprintf(w, "\"2026/msrc_doc.json\",%q\n", p.time())
						return
					}
					write(w, fmt.Sprintf(`{"document":{"tracking":{"id":"DOC","current_release_date":%q}},"vulnerabilities":%s}`, p.time(), jsonArray(p.records)))
				}
			},
			adapter: func(client *http.Client) feed.Adapter { return msrc.New(client) },
		},
		{
			name: "redhat",
			good: func(id, modified string) string { return fmt.Sprintf(`{"name":%q,"public_date":%q}`, id, modified) },
			// A detail that is not JSON, or that has no name, fails the run.
			unreadable: map[string]string{
				"a list entry without an ID": "",
				"a malformed ID":             `{"name":"CVE-2026-` + strings.Repeat("X", 100) + upstreamText + `"}`,
				"another type":               `["` + upstreamText + `"]`,
				"a bad field":                `{"details":"` + upstreamText + `","name":"CVE-2026-1"}`,
				"a bad number":               `{"threat_severity":` + longNumber + `,"name":"CVE-2026-1"}`,
			},
			serve: func(p published) http.HandlerFunc {
				return func(w http.ResponseWriter, r *http.Request) {
					switch {
					case strings.HasSuffix(r.URL.Path, "changes.csv"):
						for i := range p.records {
							_, _ = fmt.Fprintf(w, "\"2026/%s.json\",%q\n", strings.ToLower(recordID(i)), p.time())
						}
					case strings.HasSuffix(r.URL.Path, "/cve.json"):
						var entries []string
						for i, record := range p.records {
							if record == "" {
								entries = append(entries, `{"severity":"`+upstreamText+`"}`)
								continue
							}
							entries = append(entries, fmt.Sprintf(`{"CVE":%q}`, recordID(i)))
						}
						write(w, jsonArray(entries))
					default:
						id := strings.TrimSuffix(r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:], ".json")
						n, _ := strconv.Atoi(strings.TrimPrefix(id, "CVE-2026-"))
						write(w, p.records[n-10001])
					}
				}
			},
			adapter: func(client *http.Client) feed.Adapter { return redhat.New(client) },
		},
		{
			name: "generic",
			good: func(id, _ string) string { return fmt.Sprintf(`{"cve":%q}`, id) },
			// A record without an ID is about no CVE, and a malformed ID does not count
			// towards the limit.
			unreadable: map[string]string{
				"text":     `"` + upstreamText + `"`,
				"a number": longNumber,
				"null":     `null`,
			},
			serve: func(p published) http.HandlerFunc {
				return func(w http.ResponseWriter, _ *http.Request) {
					write(w, `{"items":`+jsonArray(p.records)+`}`)
				}
			},
			adapter: func(client *http.Client) feed.Adapter {
				return generic.NewAdapter(&generic.Config{
					Name: "test-feed", URL: "https://feed.example.com/list", Format: "json", RateLimit: 1000,
					Mapping: generic.MappingConfig{Root: "items", Fields: map[string]string{"cve_id": "cve"}},
				}, client)
			},
		},
	}
}

// recordSourceRun serves what the returned pointer holds to a handler with the real merge.
func recordSourceRun(t *testing.T, src recordSource) (db *testutil.TestDB, serving *published, run func() error) {
	t.Helper()
	db = testutil.NewTestDB(t)
	if src.start != "" {
		if err := db.UpsertFeedSyncState(t.Context(), store.FeedSyncState{FeedName: "test-feed", CursorJSON: json.RawMessage(src.start)}); err != nil {
			t.Fatalf("set the first cursor: %v", err)
		}
	}
	serving = new(published)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { src.serve(*serving)(w, r) }))
	t.Cleanup(srv.Close)
	factory := func(string, *http.Client) (feed.Adapter, error) {
		return src.adapter(&http.Client{Transport: reroute.To(srv.URL)}), nil
	}
	handler := ingest.HandlerWithFactory(db.Store, nil, merge.Ingest, factory)
	return db, serving, func() error { return handler(t.Context(), json.RawMessage(`{"feed_name":"test-feed"}`)) }
}

// lastRun returns what the database holds after a run: the feed's state, the run's fetch
// log, and how many CVEs are stored.
func lastRun(t *testing.T, db *testutil.TestDB) (state *store.FeedSyncState, log store.FeedFetchLog, cves int) {
	t.Helper()
	state, err := db.GetFeedSyncState(t.Context(), "test-feed")
	if err != nil || state == nil {
		t.Fatalf("feed sync state %v, error %v", state, err)
	}
	logs, err := db.ListRecentFeedFetchLogs(t.Context(), "test-feed", 1)
	if err != nil || len(logs) != 1 {
		t.Fatalf("%d fetch logs, error %v; want 1", len(logs), err)
	}
	if err := db.DB().QueryRowContext(t.Context(), "SELECT count(*) FROM cves").Scan(&cves); err != nil {
		t.Fatalf("count cves: %v", err)
	}
	return state, logs[0], cves
}

// unreadableCount reads a counter that the whole process shares, so its tests do not run in
// parallel.
func unreadableCount() float64 {
	return promtestutil.ToFloat64(metrics.FeedRecordsLeftOutTotal.WithLabelValues("test-feed", "unreadable"))
}

// checkNoUpstreamText fails when the log or what the operator sees of a run holds text of an
// unreadable record beyond the start of its ID.
func checkNoUpstreamText(t *testing.T, texts ...string) {
	t.Helper()
	for _, text := range texts {
		for _, quoted := range []string{upstreamText, longNumber[:70], strings.Repeat("X", 70)} {
			if strings.Contains(text, quoted) {
				t.Errorf("text of the record is in %q", text)
			}
		}
	}
}

// A record that an adapter cannot read costs the feed that record: the ones before and
// after it are stored, and the run says that it left one out. Once the source corrects the
// record, the next run stores it.
func TestFeedHandler_UnreadableRecordIsLeftOut(t *testing.T) {
	for _, src := range recordSources() {
		for what, record := range src.unreadable {
			t.Run(src.name+"/"+what, func(t *testing.T) {
				logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)
				db, serving, run := recordSourceRun(t, src)
				counted := unreadableCount()

				*serving = published{day: 1}
				serving.records = []string{src.good(recordID(0), serving.time()), record, src.good(recordID(2), serving.time())}
				if err := run(); err != nil {
					t.Fatalf("run with the unreadable record: %v", err)
				}
				state, log, cves := lastRun(t, db)
				if cves != 2 {
					t.Errorf("%d CVEs stored, want the 2 good ones", cves)
				}
				if log.Status != "success" || log.ErrorSummary != "1 record left out: its data cannot be read" || state.LastSuccessAt == nil {
					t.Errorf("fetch log %q with summary %q, want a success with 1 record left out", log.Status, log.ErrorSummary)
				}
				if got := unreadableCount() - counted; got != 1 {
					t.Errorf("counter grew by %v, want 1", got)
				}
				if n := len(logs.JSONRecords(t, "level", "WARN")); n != 1 {
					t.Errorf("%d warnings, want 1: %s", n, logs)
				}
				checkNoUpstreamText(t, logs.String(), log.ErrorSummary)

				*serving = published{day: 10}
				for i := range 3 {
					serving.records = append(serving.records, src.good(recordID(i), serving.time()))
				}
				if err := run(); err != nil {
					t.Fatalf("run after the correction: %v", err)
				}
				if _, log, cves := lastRun(t, db); cves != 3 || log.ErrorSummary != "" {
					t.Errorf("after the correction: %d CVEs, summary %q; want all 3 and none left out", cves, log.ErrorSummary)
				}
			})
		}
	}
}

// Eleven unreadable records fail the run, as a changed format would, and keep its cursor.
// The run after the repair reads what the source published at the time, so it stores them all.
func TestFeedHandler_ManyUnreadableRecordsFailTheRun(t *testing.T) {
	for _, src := range recordSources() {
		t.Run(src.name, func(t *testing.T) {
			logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)
			db, serving, run := recordSourceRun(t, src)
			counted := unreadableCount()

			*serving = published{day: 1}
			serving.records = []string{src.good(recordID(0), serving.time())}
			for _, record := range src.unreadable {
				for len(serving.records) <= feed.MaxLeftOutRecords+1 {
					serving.records = append(serving.records, record)
				}
			}
			err := run()
			if err == nil || !strings.HasPrefix(err.Error(), "11 records cannot be read and 1 were stored") {
				t.Fatalf("run error %v, want one about 11 unreadable records", err)
			}
			state, log, cves := lastRun(t, db)
			if cves != 1 {
				t.Errorf("%d CVEs stored, want the good one", cves)
			}
			if !sameJSON(string(state.CursorJSON), src.start) || state.LastSuccessAt != nil || state.ConsecutiveFailures != 1 {
				t.Errorf("cursor %q, last success %v, %d failures; want a failure at the cursor %q", state.CursorJSON, state.LastSuccessAt, state.ConsecutiveFailures, src.start)
			}
			if got := unreadableCount() - counted; got != 0 {
				t.Errorf("counter grew by %v, want 0: the next run reads the records again", got)
			}
			if n := len(logs.JSONRecords(t, "level", "WARN")); n != 11 {
				t.Errorf("%d warnings, want 11", n)
			}
			checkNoUpstreamText(t, logs.String(), log.ErrorSummary, state.LastError)

			for i := range serving.records {
				serving.records[i] = src.good(recordID(i), serving.time())
			}
			if err := run(); err != nil {
				t.Fatalf("run after the repair: %v", err)
			}
			if _, _, cves := lastRun(t, db); cves != 12 {
				t.Errorf("%d CVEs stored, want all 12", cves)
			}
		})
	}
}

// sameJSON reports whether a and b are the same JSON object, or both empty.
func sameJSON(a, b string) bool {
	var x, y map[string]any
	_ = json.Unmarshal([]byte(a), &x)
	_ = json.Unmarshal([]byte(b), &y)
	return fmt.Sprint(x) == fmt.Sprint(y)
}

// A page whose JSON breaks off cannot be read to its end, however many records come after
// the break. The run stores the records before it, fails, and keeps its cursor.
func TestFeedHandler_PageWithMalformedJSONFailsTheRun(t *testing.T) {
	for _, src := range recordSources() {
		if src.name != "nvd" && src.name != "kev" && src.name != "ghsa" {
			continue // one JSON document for each record, or a page that fails before its first record
		}
		t.Run(src.name, func(t *testing.T) {
			testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)
			db, serving, run := recordSourceRun(t, src)
			*serving = published{day: 1}
			serving.records = []string{src.good(recordID(0), serving.time()), `{` + upstreamText + `}`, src.good(recordID(2), serving.time())}
			for i := range 2 {
				if err := run(); err == nil {
					t.Fatalf("run %d succeeded with a page that it could not read", i+1)
				}
				state, log, cves := lastRun(t, db)
				if !sameJSON(string(state.CursorJSON), src.start) || state.LastSuccessAt != nil || log.Status != "error" {
					t.Errorf("cursor %s, last success %v, fetch log %q; want a failure at the cursor %q", state.CursorJSON, state.LastSuccessAt, log.Status, src.start)
				}
				if cves != 1 {
					t.Errorf("%d CVEs stored, want the one before the break", cves)
				}
				checkNoUpstreamText(t, log.ErrorSummary, state.LastError)
			}
			serving.records[1] = src.good(recordID(1), serving.time())
			if err := run(); err != nil {
				t.Fatalf("run after the repair: %v", err)
			}
			if _, _, cves := lastRun(t, db); cves != 3 {
				t.Errorf("%d CVEs stored, want all 3", cves)
			}
		})
	}
}

// paddedBody puts empty lines, which JSON and CSV allow, before the answers for one path.
type paddedBody struct {
	next    http.RoundTripper
	path    string // the end of the path
	padding int64
}

type emptyLines struct{}

func (emptyLines) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = '\n'
	}
	return len(p), nil
}

func (p paddedBody) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := p.next.RoundTrip(r)
	if err == nil && strings.HasSuffix(r.URL.Path, p.path) {
		resp.Body = struct {
			io.Reader
			io.Closer
		}{io.MultiReader(io.LimitReader(emptyLines{}, p.padding), resp.Body), resp.Body}
	}
	return resp, err
}

// A response over an adapter's size limit fails with an error that says so. Cut off at the
// limit, it would look like one that broke off on the way, and each run would end at the
// same place without telling the operator why.
func TestAdapters_ResponseOverTheSizeLimitSaysSo(t *testing.T) {
	const overEveryLimit = 51 << 20
	sources := make(map[string]recordSource)
	for _, src := range recordSources() {
		sources[src.name] = src
	}
	for _, tt := range []struct{ source, path string }{
		{"nvd", ""},
		{"kev", ""},
		{"ghsa", ""},
		{"generic", ""},
		{"msrc", "changes.csv"},
		{"msrc", "msrc_doc.json"},
		{"redhat", "/cve.json"},
		{"redhat", recordID(0) + ".json"},
	} {
		t.Run(tt.source+tt.path, func(t *testing.T) {
			src := sources[tt.source]
			serving := published{day: 1}
			serving.records = []string{src.good(recordID(0), serving.time())}
			srv := httptest.NewServer(src.serve(serving))
			t.Cleanup(srv.Close)
			fetch := func(padding int64) error {
				client := &http.Client{Transport: paddedBody{next: reroute.To(srv.URL), path: tt.path, padding: padding}}
				_, err := src.adapter(client).Fetch(t.Context(), json.RawMessage(src.start))
				return err
			}
			if err := fetch(1000); err != nil {
				t.Errorf("a response within the limit: %v", err)
			}
			if err := fetch(overEveryLimit); !errors.Is(err, feed.ErrBodyTooLarge) {
				t.Errorf("a response over the limit: error %v, want %v", err, feed.ErrBodyTooLarge)
			}
		})
	}
}

// A source that has nothing to send is healthy: a window in which nothing changed, the empty
// page after the last advisory, a list without changes.
func TestAdapters_AnswerWithoutRecordsIsAPage(t *testing.T) {
	for _, src := range recordSources() {
		switch src.name {
		case "mitre", "osv, the first walk", "redhat", "msrc":
			continue // an archive, a list of every CVE or a document without records is not normal
		}
		t.Run(src.name, func(t *testing.T) {
			srv := httptest.NewServer(src.serve(published{day: 1}))
			t.Cleanup(srv.Close)
			var cursor json.RawMessage
			if src.start != "" {
				cursor = json.RawMessage(src.start)
			}
			page, err := src.adapter(&http.Client{Transport: reroute.To(srv.URL)}).Fetch(t.Context(), cursor)
			if err != nil {
				t.Fatalf("Fetch: %v", err)
			}
			if len(page.Patches) != 0 || page.Unreadable.Count != 0 || page.Incomplete != nil || !page.LastPage || page.NextCursor == nil {
				t.Errorf("page = %+v, want the last one, without records and with a cursor", page)
			}
		})
	}
}
