// ABOUTME: Local servers for the NVD, MITRE, MSRC and Red Hat golden fixtures, at the adapters' real
// ABOUTME: paths. Each refuses and records any other request, so a fetch that strays from them fails.
package testutil

import (
	"encoding/csv"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// GoldenFeedServer serves one feed's golden fixtures. It refuses every request
// it has no fixture for, and every request that carries a credential header,
// and records each, so a fetch that strays from the fixtures can be failed.
type GoldenFeedServer struct {
	*httptest.Server
	requests   atomic.Int64
	mu         sync.Mutex
	unexpected []string
}

// feedHandler serves one fixture and returns "", or writes nothing and returns
// the reason it has no fixture for the request.
type feedHandler func(w http.ResponseWriter, r *http.Request) (refusal string)

// goldenCredentialHeaders are the headers adapters fill from the environment: the NVD
// adapter's API key and the GHSA adapter's bearer token. NewFixtureClient
// removes both, so one arriving here means a client that sends credentials.
var goldenCredentialHeaders = []string{"apiKey", "Authorization"}

func newGoldenFeedServer(serve feedHandler) *GoldenFeedServer {
	s := &GoldenFeedServer{}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.requests.Add(1)
		if r.Method != http.MethodGet {
			s.refuse(w, r, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		for _, name := range goldenCredentialHeaders {
			if len(r.Header.Values(name)) > 0 {
				s.refuse(w, r, http.StatusBadRequest, "credential header "+name+" sent to a fixture server")
				return
			}
		}
		if reason := serve(w, r); reason != "" {
			s.refuse(w, r, http.StatusNotFound, reason)
		}
	}))
	return s
}

// refuse records a refused request, then answers it. Recording first means a
// client that has its response can already see the record.
func (s *GoldenFeedServer) refuse(w http.ResponseWriter, r *http.Request, status int, reason string) {
	s.mu.Lock()
	s.unexpected = append(s.unexpected, fmt.Sprintf("%s %s: %s", r.Method, r.URL.EscapedPath(), reason))
	s.mu.Unlock()
	http.Error(w, reason, status)
}

// Requests returns how many requests the server received, refused or not.
func (s *GoldenFeedServer) Requests() int64 {
	return s.requests.Load()
}

// Unexpected returns nil, or one error listing every refused request in the
// order they were recorded.
func (s *GoldenFeedServer) Unexpected() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.unexpected) == 0 {
		return nil
	}
	return fmt.Errorf("golden feed server refused %d request(s):\n%s", len(s.unexpected), strings.Join(s.unexpected, "\n"))
}

// CheckAtCleanup closes the server when t ends, then fails t if the server
// refused any request.
func (s *GoldenFeedServer) CheckAtCleanup(t testing.TB) {
	t.Helper()
	t.Cleanup(func() {
		s.Close()
		if err := s.Unexpected(); err != nil {
			t.Errorf("%v", err)
		}
	})
}

// goldenDir is a feed's golden fixture directory under projectRoot.
func goldenDir(projectRoot, feedName string) string {
	return filepath.Join(projectRoot, "internal", "feed", feedName, "testdata", "golden")
}

// readJSONFiles reads every .json file in dir, keyed by file name.
func readJSONFiles(dir string) (map[string][]byte, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	files := make(map[string][]byte)
	for _, e := range entries {
		if e.IsDir() || filepath.Ext(e.Name()) != ".json" {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, err
		}
		files[e.Name()] = data
	}
	return files, nil
}

// nvdAPIPath is the path of the NVD adapter's apiURL.
const nvdAPIPath = "/rest/json/cves/2.0"

// NewNVDGoldenServer serves the NVD golden pages at the NVD API path, one page
// per request in file name order, with the Date header the pages were captured
// with. A request past the last page is refused.
func NewNVDGoldenServer() (*GoldenFeedServer, error) {
	return newNVDGoldenServer(goldenProjectRoot())
}

func newNVDGoldenServer(projectRoot string) (*GoldenFeedServer, error) {
	dir := goldenDir(projectRoot, "nvd")
	files, err := readJSONFiles(dir)
	if err != nil {
		return nil, fmt.Errorf("NVD golden fixtures: %w", err)
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("NVD golden fixtures: no .json pages in %s", dir)
	}
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	pages := make([][]byte, len(names))
	for i, name := range names {
		pages[i] = files[name]
	}

	// next advances only on a request for the API path, so a refused request
	// uses no page.
	var next atomic.Int64
	return newGoldenFeedServer(func(w http.ResponseWriter, r *http.Request) string {
		if r.URL.Path != nvdAPIPath {
			return "no fixture"
		}
		idx := next.Add(1) - 1
		if idx >= int64(len(pages)) {
			return "no fixture page left"
		}
		w.Header().Set("Content-Type", "application/json")
		// The adapter's cursor falls back to Date when a page has no timestamp.
		w.Header().Set("Date", "Tue, 11 Mar 2026 10:00:00 GMT")
		_, _ = w.Write(pages[idx])
		return ""
	}), nil
}

// mitreArchivePath is the path of the MITRE adapter's bulkZIPURL.
const mitreArchivePath = "/CVEProject/cvelistV5/archive/refs/heads/main.zip"

// NewMITREGoldenServer serves the MITRE golden cvelistV5 archive at the path of
// the GitHub archive the adapter downloads.
func NewMITREGoldenServer() (*GoldenFeedServer, error) {
	return newMITREGoldenServer(goldenProjectRoot())
}

func newMITREGoldenServer(projectRoot string) (*GoldenFeedServer, error) {
	zipData, err := os.ReadFile(filepath.Join(goldenDir(projectRoot, "mitre"), "cvelistV5.zip"))
	if err != nil {
		return nil, fmt.Errorf("MITRE golden fixture: %w", err)
	}
	return newGoldenFeedServer(func(w http.ResponseWriter, r *http.Request) string {
		if r.URL.Path != mitreArchivePath {
			return "no fixture"
		}
		w.Header().Set("Content-Type", "application/zip")
		_, _ = w.Write(zipData)
		return ""
	}), nil
}

// msrcBasePath is the path of the MSRC adapter's baseURL.
const msrcBasePath = "/csaf/advisories/"

// NewMSRCGoldenServer serves the MSRC golden changes.csv and, at exactly each
// path it lists, the CSAF file of that name.
func NewMSRCGoldenServer() (*GoldenFeedServer, error) {
	return newMSRCGoldenServer(goldenProjectRoot())
}

func newMSRCGoldenServer(projectRoot string) (*GoldenFeedServer, error) {
	dir := goldenDir(projectRoot, "msrc")
	changes, err := os.ReadFile(filepath.Join(dir, "changes.csv"))
	if err != nil {
		return nil, fmt.Errorf("MSRC golden fixtures: %w", err)
	}
	csafDir := filepath.Join(dir, "csaf")
	csafByName, err := readJSONFiles(csafDir)
	if err != nil {
		return nil, fmt.Errorf("MSRC golden CSAF fixtures: %w", err)
	}
	if len(csafByName) == 0 {
		return nil, fmt.Errorf("MSRC golden fixtures: no CSAF files in %s", csafDir)
	}
	reader := csv.NewReader(strings.NewReader(string(changes)))
	reader.FieldsPerRecord = -1
	records, err := reader.ReadAll()
	if err != nil {
		return nil, fmt.Errorf("MSRC golden changes.csv: %w", err)
	}
	byPath := make(map[string][]byte, len(records))
	for _, rec := range records {
		if len(rec) == 0 || rec[0] == "" {
			continue
		}
		data, ok := csafByName[filepath.Base(rec[0])]
		if !ok {
			return nil, fmt.Errorf("MSRC golden fixtures: changes.csv lists %s, which has no file in %s", rec[0], csafDir)
		}
		byPath[msrcBasePath+rec[0]] = data
	}

	return newGoldenFeedServer(func(w http.ResponseWriter, r *http.Request) string {
		if r.URL.Path == msrcBasePath+"changes.csv" {
			w.Header().Set("Content-Type", "text/csv")
			_, _ = w.Write(changes)
			return ""
		}
		data, ok := byPath[r.URL.Path]
		if !ok {
			return "no fixture"
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(data)
		return ""
	}), nil
}

// redhatBasePath is the path of the Red Hat adapter's baseURL.
const redhatBasePath = "/hydra/rest/securitydata/"

// redhatChangesPath is the path of the Red Hat adapter's changesURL.
const redhatChangesPath = "/data/csaf/v2/vex/changes.csv"

// redhatCVEID matches the CVE IDs a Red Hat detail path may carry.
var redhatCVEID = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)

// NewRedHatGoldenServer serves the Red Hat golden list at the list path, each
// golden detail at its CVE's detail path, and the golden changes.csv at its own.
// The adapter reads two hosts, so its client is NewRedHatFixtureClient's.
func NewRedHatGoldenServer() (*GoldenFeedServer, error) {
	return newRedHatGoldenServer(goldenProjectRoot())
}

func newRedHatGoldenServer(projectRoot string) (*GoldenFeedServer, error) {
	dir := goldenDir(projectRoot, "redhat")
	listData, err := os.ReadFile(filepath.Join(dir, "list.json"))
	if err != nil {
		return nil, fmt.Errorf("redhat golden fixtures: %w", err)
	}
	details, err := readJSONFiles(filepath.Join(dir, "detail"))
	if err != nil {
		return nil, fmt.Errorf("redhat golden detail fixtures: %w", err)
	}
	changes, err := os.ReadFile(filepath.Join(dir, "changes.csv"))
	if err != nil {
		return nil, fmt.Errorf("redhat golden fixtures: %w", err)
	}

	return newGoldenFeedServer(func(w http.ResponseWriter, r *http.Request) string {
		if r.URL.Path == redhatBasePath+"cve.json" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(listData)
			return ""
		}
		if r.URL.Path == redhatChangesPath {
			w.Header().Set("Content-Type", "text/csv")
			_, _ = w.Write(changes)
			return ""
		}
		name, ok := strings.CutPrefix(r.URL.Path, redhatBasePath+"cve/")
		if !ok {
			return "no fixture"
		}
		id, ok := strings.CutSuffix(name, ".json")
		if !ok || !redhatCVEID.MatchString(id) {
			return "no fixture"
		}
		data, ok := details[id+".json"]
		if !ok {
			return "no fixture"
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(data)
		return ""
	}), nil
}
