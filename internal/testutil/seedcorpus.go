// ABOUTME: Test helper that seeds a test database with curated CVEs from golden fixtures.
// ABOUTME: Runs adapters against fixture files through the real merge pipeline for deterministic data.
package testutil

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/scarson/cvert-ops/internal/feed"
	"github.com/scarson/cvert-ops/internal/feed/epss"
	"github.com/scarson/cvert-ops/internal/feed/ghsa"
	"github.com/scarson/cvert-ops/internal/feed/kev"
	"github.com/scarson/cvert-ops/internal/feed/mitre"
	"github.com/scarson/cvert-ops/internal/feed/msrc"
	"github.com/scarson/cvert-ops/internal/feed/nvd"
	"github.com/scarson/cvert-ops/internal/feed/osv"
	"github.com/scarson/cvert-ops/internal/feed/redhat"
	"github.com/scarson/cvert-ops/internal/merge"
	"github.com/scarson/cvert-ops/internal/store"
)

// SeedStats reports what SeedCorpus populated.
type SeedStats struct {
	TotalCVEs   int      // total unique CVEs ingested across all feeds
	FeedsSeeded int      // number of feeds that produced patches
	FeedNames   []string // names of feeds that were seeded
}

// SeedCorpus runs all feed adapters against their golden fixtures through
// the real merge pipeline, producing a deterministic CVE corpus in the test DB.
// EPSS scores are applied last (requires CVE rows to exist). It fails the test
// if any feed yields no patches or no CVE ends up with an EPSS score.
func SeedCorpus(t *testing.T, db *TestDB) SeedStats {
	t.Helper()
	stats, err := seedCorpus(context.Background(), db.Store, corpusFeeds, t.Logf)
	if err != nil {
		t.Fatalf("SeedCorpus: %v", err)
	}
	return stats
}

// corpusFeed is one feed of the corpus. Its name is also the source name its
// patches are ingested under.
type corpusFeed struct {
	name  string
	fetch func(projectRoot string) ([]feed.CanonicalPatch, error)
}

// corpusFeeds is the order the corpus is ingested in, which matters for merge
// field precedence (PLAN.md §5.1).
var corpusFeeds = []corpusFeed{
	{"nvd", fetchNVDGolden},
	{"mitre", fetchMITREGolden},
	{"ghsa", fetchGHSAGolden},
	{"osv", fetchOSVGolden},
	{"kev", fetchKEVGolden},
	{"msrc", fetchMSRCGolden},
	{"redhat", fetchRedHatGolden},
}

// seedCorpus ingests feeds through the merge pipeline into s, then applies the
// golden EPSS scores. It fails on a feed that yields no patches, a missing EPSS
// fixture, or an EPSS apply after which no CVE has a score. logf receives one
// line per feed.
func seedCorpus(ctx context.Context, s *store.Store, feeds []corpusFeed, logf func(string, ...any)) (SeedStats, error) {
	projectRoot := goldenProjectRoot()
	var stats SeedStats
	cvesSeen := make(map[string]bool)

	for _, fd := range feeds {
		patches, err := fd.fetch(projectRoot)
		if err != nil {
			return SeedStats{}, fmt.Errorf("feed %s: %w", fd.name, err)
		}
		if len(patches) == 0 {
			return SeedStats{}, fmt.Errorf("feed %s produced no patches", fd.name)
		}

		for _, patch := range patches {
			if err := merge.Ingest(ctx, s, patch, fd.name); err != nil {
				return SeedStats{}, fmt.Errorf("merge.Ingest %s/%s: %w", fd.name, patch.CVEID, err)
			}
			if patch.CVEID != "" {
				cvesSeen[patch.CVEID] = true
			}
		}

		stats.FeedsSeeded++
		stats.FeedNames = append(stats.FeedNames, fd.name)
		logf("SeedCorpus: %s ingested %d patches", fd.name, len(patches))
	}

	// Apply EPSS last — it needs CVE rows to exist.
	scored, err := applyEPSSGolden(ctx, s.DB(), projectRoot)
	if err != nil {
		return SeedStats{}, err
	}
	stats.FeedsSeeded++
	stats.FeedNames = append(stats.FeedNames, "epss")
	logf("SeedCorpus: epss applied; %d CVEs have scores", scored)

	stats.TotalCVEs = len(cvesSeen)
	return stats, nil
}

// goldenProjectRoot is the repository root, located relative to this source
// file; each adapter's golden fixtures live below it.
func goldenProjectRoot() string {
	_, thisFile, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(thisFile), "..", "..")
}

// goldenFetchers are the feeds whose golden patches GoldenPatch and GoldenAdvisory
// can return.
var goldenFetchers = map[string]func(projectRoot string) ([]feed.CanonicalPatch, error){
	"nvd":   fetchNVDGolden,
	"mitre": fetchMITREGolden,
	"kev":   fetchKEVGolden,
	"osv":   fetchOSVGolden,
}

// GoldenPatch returns the patch one adapter builds for one CVE from its golden
// fixtures, for tests that need a real record but not the whole corpus.
// Supported feeds are "nvd", "mitre", "kev" and "osv". OSV publishes several
// advisories about one CVE; GoldenAdvisory picks one of them.
func GoldenPatch(t *testing.T, feedName, cveID string) feed.CanonicalPatch {
	t.Helper()
	return goldenPatchWhere(t, "GoldenPatch", feedName, cveID, func(p feed.CanonicalPatch) string { return p.CVEID })
}

// GoldenAdvisory returns the patch one adapter builds for one advisory, named by
// its source ID, from its golden fixtures. Supported feeds are as for GoldenPatch.
func GoldenAdvisory(t *testing.T, feedName, sourceID string) feed.CanonicalPatch {
	t.Helper()
	return goldenPatchWhere(t, "GoldenAdvisory", feedName, sourceID, func(p feed.CanonicalPatch) string { return p.SourceID })
}

// goldenPatchWhere returns the first golden patch of a feed whose key is id, and
// fails the test, naming caller, when the feed or the patch is missing.
func goldenPatchWhere(t *testing.T, caller, feedName, id string, key func(feed.CanonicalPatch) string) feed.CanonicalPatch {
	t.Helper()
	fetch, ok := goldenFetchers[feedName]
	if !ok {
		t.Fatalf("%s: unsupported feed %q", caller, feedName)
	}
	patches, err := fetch(goldenProjectRoot())
	if err != nil {
		t.Fatalf("%s: %v", caller, err)
	}
	for _, p := range patches {
		if key(p) == id {
			return p
		}
	}
	t.Fatalf("%s: %s missing from %s golden fixtures", caller, id, feedName)
	return feed.CanonicalPatch{}
}

func fetchNVDGolden(projectRoot string) ([]feed.CanonicalPatch, error) {
	goldenDir := filepath.Join(projectRoot, "internal", "feed", "nvd", "testdata", "golden")
	entries, err := os.ReadDir(goldenDir)
	if err != nil {
		return nil, fmt.Errorf("NVD golden fixtures missing: %w", err)
	}

	var pages []string
	for _, e := range entries {
		if filepath.Ext(e.Name()) == ".json" {
			pages = append(pages, filepath.Join(goldenDir, e.Name()))
		}
	}
	sort.Strings(pages)

	var requestCount atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		idx := int(requestCount.Add(1)) - 1
		if idx >= len(pages) {
			http.Error(w, "no more pages", http.StatusNotFound)
			return
		}
		data, err := os.ReadFile(pages[idx])
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Date", "Tue, 11 Mar 2026 10:00:00 GMT")
		_, _ = w.Write(data)
	}))
	defer srv.Close()

	client := newFixtureClient("https://services.nvd.nist.gov", srv)

	// The fetch makes one request, so the NVD limiter, faster with an API key,
	// never waits. A key in the environment is read but never sent: fixtureTransport
	// removes it.
	adapter := nvd.New(client)

	initialCursor, _ := json.Marshal(nvd.Cursor{
		WindowStart: time.Date(2025, 12, 1, 0, 0, 0, 0, time.UTC),
		WindowEnd:   time.Date(2026, 3, 11, 10, 0, 0, 0, time.UTC),
		StartIndex:  0,
	})

	return fetchAllPatches(adapter, json.RawMessage(initialCursor))
}

func fetchMITREGolden(projectRoot string) ([]feed.CanonicalPatch, error) {
	goldenDir := filepath.Join(projectRoot, "internal", "feed", "mitre", "testdata", "golden")
	zipData, err := os.ReadFile(filepath.Join(goldenDir, "cvelistV5.zip"))
	if err != nil {
		return nil, fmt.Errorf("MITRE golden fixture missing: %w", err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/zip")
		_, _ = w.Write(zipData)
	}))
	defer srv.Close()

	client := newFixtureClient("https://github.com", srv)

	return fetchAllPatches(mitre.New(client), nil)
}

func fetchGHSAGolden(projectRoot string) ([]feed.CanonicalPatch, error) {
	goldenDir := filepath.Join(projectRoot, "internal", "feed", "ghsa", "testdata", "golden")
	pageData, err := os.ReadFile(filepath.Join(goldenDir, "page-001.json"))
	if err != nil {
		return nil, fmt.Errorf("GHSA golden fixture missing: %w", err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(pageData)
	}))
	defer srv.Close()

	client := newFixtureClient("https://api.github.com", srv)

	return fetchAllPatches(ghsa.New(client), nil)
}

func fetchOSVGolden(projectRoot string) ([]feed.CanonicalPatch, error) {
	goldenDir := filepath.Join(projectRoot, "internal", "feed", "osv", "testdata", "golden")
	zipData, err := os.ReadFile(filepath.Join(goldenDir, "all.zip"))
	if err != nil {
		return nil, fmt.Errorf("OSV golden fixture missing: %w", err)
	}

	// A backfill reads the newest time in modified_id.csv, then all.zip.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/modified_id.csv" {
			_, _ = w.Write([]byte("2026-01-01T00:00:00Z,Alpine/ALPINE-CVE-2021-42771\n"))
			return
		}
		w.Header().Set("Content-Type", "application/zip")
		_, _ = w.Write(zipData)
	}))
	defer srv.Close()

	client := newFixtureClient("https://osv-vulnerabilities.storage.googleapis.com", srv)

	return fetchAllPatches(osv.New(client), nil)
}

func fetchKEVGolden(projectRoot string) ([]feed.CanonicalPatch, error) {
	goldenDir := filepath.Join(projectRoot, "internal", "feed", "kev", "testdata", "golden")
	catalogData, err := os.ReadFile(filepath.Join(goldenDir, "catalog.json"))
	if err != nil {
		return nil, fmt.Errorf("KEV golden fixture missing: %w", err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(catalogData)
	}))
	defer srv.Close()

	client := newFixtureClient("https://www.cisa.gov", srv)

	return fetchAllPatches(kev.New(client), nil)
}

func fetchMSRCGolden(projectRoot string) ([]feed.CanonicalPatch, error) {
	goldenDir := filepath.Join(projectRoot, "internal", "feed", "msrc", "testdata", "golden")

	changesData, err := os.ReadFile(filepath.Join(goldenDir, "changes.csv"))
	if err != nil {
		return nil, fmt.Errorf("MSRC changes.csv fixture missing: %w", err)
	}

	csafDir := filepath.Join(goldenDir, "csaf")
	csafEntries, err := os.ReadDir(csafDir)
	if err != nil {
		return nil, fmt.Errorf("MSRC CSAF fixtures missing: %w", err)
	}

	csafByName := make(map[string][]byte)
	for _, e := range csafEntries {
		if filepath.Ext(e.Name()) != ".json" {
			continue
		}
		data, readErr := os.ReadFile(filepath.Join(csafDir, e.Name()))
		if readErr != nil {
			return nil, fmt.Errorf("read MSRC CSAF fixture %s: %w", e.Name(), readErr)
		}
		csafByName[e.Name()] = data
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path

		if strings.HasSuffix(path, "/changes.csv") {
			w.Header().Set("Content-Type", "text/csv")
			_, _ = w.Write(changesData)
			return
		}

		if strings.HasSuffix(path, ".json") {
			parts := strings.Split(path, "/")
			filename := parts[len(parts)-1]
			if data, ok := csafByName[filename]; ok {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(data)
				return
			}
		}

		http.NotFound(w, r)
	}))
	defer srv.Close()

	client := newFixtureClient("https://msrc.microsoft.com", srv)

	return fetchAllPatches(msrc.New(client), nil)
}

func fetchRedHatGolden(projectRoot string) ([]feed.CanonicalPatch, error) {
	goldenDir := filepath.Join(projectRoot, "internal", "feed", "redhat", "testdata", "golden")
	listData, err := os.ReadFile(filepath.Join(goldenDir, "list.json"))
	if err != nil {
		return nil, fmt.Errorf("golden Red Hat fixture missing: %w", err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		path := r.URL.Path
		if strings.HasSuffix(path, "/cve.json") {
			_, _ = w.Write(listData)
			return
		}
		if strings.Contains(path, "/cve/CVE-") {
			parts := strings.Split(path, "/")
			if len(parts) > 0 {
				filename := parts[len(parts)-1]
				cveID := strings.TrimSuffix(filename, ".json")
				if strings.ContainsAny(cveID, "/\\") || strings.Contains(cveID, "..") {
					http.NotFound(w, r)
					return
				}
				detailPath := filepath.Join(goldenDir, "detail", cveID+".json")
				data, err := os.ReadFile(detailPath) //nolint:gosec // G304: path validated above, reads from golden fixture directory
				if err != nil {
					http.NotFound(w, r)
					return
				}
				_, _ = w.Write(data) //nolint:gosec // G705: test helper serves golden fixture data, not user input
				return
			}
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	client := newFixtureClient("https://access.redhat.com", srv)

	return fetchAllPatches(redhat.New(client), nil)
}

// errNoEPSSScores reports a golden EPSS apply after which no CVE has a score:
// the adapter staged the scores because their CVEs were not in the database.
var errNoEPSSScores = errors.New("no CVE has an EPSS score after the golden apply")

// applyEPSSGolden applies the golden EPSS scores to db and returns how many CVEs
// have a score afterwards, counting scores set before the apply too, so seeding
// a database twice still succeeds.
func applyEPSSGolden(ctx context.Context, db *sql.DB, projectRoot string) (int, error) {
	goldenDir := filepath.Join(projectRoot, "internal", "feed", "epss", "testdata", "golden")
	scoresData, err := os.ReadFile(filepath.Join(goldenDir, "scores.csv.gz"))
	if err != nil {
		return 0, fmt.Errorf("EPSS golden fixture missing: %w", err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/gzip")
		_, _ = w.Write(scoresData)
	}))
	defer srv.Close()

	client := newFixtureClient("https://epss.empiricalsecurity.com", srv)

	adapter := epss.New(client)
	cursor, err := adapter.Apply(ctx, db, nil)
	if err != nil {
		return 0, fmt.Errorf("EPSS Apply: %w", err)
	}
	if cursor == nil {
		return 0, errors.New("EPSS Apply returned nil cursor")
	}

	// Count how many CVEs got EPSS scores.
	var count int
	if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM cves WHERE epss_score IS NOT NULL").Scan(&count); err != nil {
		return 0, fmt.Errorf("count EPSS scores: %w", err)
	}
	if count == 0 {
		return 0, errNoEPSSScores
	}
	return count, nil
}

// fetchAllPatches calls Fetch in a loop until LastPage. An adapter that holds a
// downloaded archive (MITRE, OSV) implements io.Closer; it is closed on every
// exit, since nothing else would release the archive.
func fetchAllPatches(adapter feed.Adapter, initialCursor json.RawMessage) (all []feed.CanonicalPatch, err error) {
	if c, ok := adapter.(io.Closer); ok {
		defer func() {
			if closeErr := c.Close(); closeErr != nil {
				err = errors.Join(err, fmt.Errorf("close adapter: %w", closeErr))
			}
		}()
	}
	cursor := initialCursor
	for {
		result, fetchErr := adapter.Fetch(context.Background(), cursor)
		if fetchErr != nil {
			return nil, fmt.Errorf("fetch: %w", fetchErr)
		}
		all = append(all, result.Patches...)
		if result.LastPage {
			return all, nil
		}
		cursor = result.NextCursor
	}
}
