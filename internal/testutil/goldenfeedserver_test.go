// ABOUTME: Tests for the golden feed servers: each serves its feed's fixtures at the adapter's
// ABOUTME: real paths, and refuses and records every other request and every credential header.
package testutil_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/scarson/cvert-ops/internal/testutil"
)

// goldenFixture reads a file from a feed's golden fixture directory. Tests run
// in internal/testutil, so the feeds are one directory up.
func goldenFixture(t *testing.T, feedName string, parts ...string) []byte {
	t.Helper()
	path := filepath.Join(append([]string{"..", "feed", feedName, "testdata", "golden"}, parts...)...)
	data, err := os.ReadFile(path) //nolint:gosec // G304: a fixture path built from constants in this test
	if err != nil {
		t.Fatalf("read fixture %s: %v", path, err)
	}
	return data
}

// goldenDo sends one request through the server's own client: plain HTTP, so
// no header is stripped on the way. It returns errors rather than failing the
// test, so worker goroutines can call it.
func goldenDo(ctx context.Context, srv *testutil.GoldenFeedServer, method, pathAndQuery string, header http.Header) (int, http.Header, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, srv.URL+pathAndQuery, nil)
	if err != nil {
		return 0, nil, nil, fmt.Errorf("new request: %w", err)
	}
	for name, values := range header {
		req.Header[name] = values
	}
	resp, err := srv.Client().Do(req)
	if err != nil {
		return 0, nil, nil, fmt.Errorf("%s %s: %w", method, pathAndQuery, err)
	}
	defer resp.Body.Close() //nolint:errcheck
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return 0, nil, nil, fmt.Errorf("read body of %s %s: %w", method, pathAndQuery, err)
	}
	return resp.StatusCode, resp.Header, body, nil
}

// goldenGet is goldenDo for the test goroutine: it fails the test on an error.
func goldenGet(t *testing.T, srv *testutil.GoldenFeedServer, method, pathAndQuery string, header http.Header) (int, http.Header, []byte) {
	t.Helper()
	status, h, body, err := goldenDo(t.Context(), srv, method, pathAndQuery, header)
	if err != nil {
		t.Fatal(err)
	}
	return status, h, body
}

// mustServe requires a 200 carrying exactly want, with the given content type.
func mustServe(t *testing.T, srv *testutil.GoldenFeedServer, pathAndQuery, contentType string, want []byte) http.Header {
	t.Helper()
	status, header, body := goldenGet(t, srv, http.MethodGet, pathAndQuery, nil)
	if status != http.StatusOK {
		t.Fatalf("GET %s: status %d, want 200; body %q", pathAndQuery, status, body)
	}
	if got := header.Get("Content-Type"); got != contentType {
		t.Errorf("GET %s: Content-Type %q, want %q", pathAndQuery, got, contentType)
	}
	if !bytes.Equal(body, want) {
		t.Errorf("GET %s: body differs from the fixture (%d bytes, want %d)", pathAndQuery, len(body), len(want))
	}
	return header
}

// mustRefuse requires the given status for one request, and that the server
// recorded it with the given reason.
func mustRefuse(t *testing.T, srv *testutil.GoldenFeedServer, method, pathAndQuery string, header http.Header, status int, reason string) {
	t.Helper()
	got, _, body := goldenGet(t, srv, method, pathAndQuery, header)
	if got != status {
		t.Errorf("%s %s: status %d, want %d; body %q", method, pathAndQuery, got, status, body)
	}
	path, _, _ := strings.Cut(pathAndQuery, "?")
	want := fmt.Sprintf("%s %s: %s", method, path, reason)
	err := srv.Unexpected()
	if err == nil || !slices.Contains(refusalLines(err), want) {
		t.Errorf("%s %s: Unexpected() = %v, want a refusal line exactly %q", method, pathAndQuery, err, want)
	}
}

// refusalLines returns the refused requests Unexpected() lists, one per line,
// without its first line, which counts them.
func refusalLines(err error) []string {
	lines := strings.Split(err.Error(), "\n")
	return lines[1:]
}

func mustBeClean(t *testing.T, srv *testutil.GoldenFeedServer) {
	t.Helper()
	if err := srv.Unexpected(); err != nil {
		t.Errorf("Unexpected() = %v, want nil after serving only fixtures", err)
	}
}

func newServer(t *testing.T, build func() (*testutil.GoldenFeedServer, error)) *testutil.GoldenFeedServer {
	t.Helper()
	srv, err := build()
	if err != nil {
		t.Fatalf("build golden feed server: %v", err)
	}
	t.Cleanup(srv.Close)
	return srv
}

const nvdPath = "/rest/json/cves/2.0"

func TestNVDGoldenServer_ServesItsPageOnceAtTheAPIPath(t *testing.T) {
	t.Parallel()
	srv := newServer(t, testutil.NewNVDGoldenServer)

	header := mustServe(t, srv, nvdPath+"?lastModEndDate=2026-03-11T10%3A00%3A00.000Z&lastModStartDate=2025-12-01T00%3A00%3A00.000Z&resultsPerPage=2000&startIndex=0", "application/json", goldenFixture(t, "nvd", "page-001.json"))
	if got := header.Get("Date"); got != "Tue, 11 Mar 2026 10:00:00 GMT" {
		t.Errorf("Date %q, want the fixture's capture time", got)
	}
	mustBeClean(t, srv)
	if n := srv.Requests(); n != 1 {
		t.Errorf("Requests() = %d, want 1", n)
	}
}

func TestNVDGoldenServer_RefusesOtherPathsWithoutUsingAPage(t *testing.T) {
	t.Parallel()
	srv := newServer(t, testutil.NewNVDGoldenServer)

	mustRefuse(t, srv, http.MethodGet, "/other"+nvdPath, nil, http.StatusNotFound, "no fixture")
	// The refused request consumed no page: the API path still gets page 1.
	mustServe(t, srv, nvdPath, "application/json", goldenFixture(t, "nvd", "page-001.json"))
	mustRefuse(t, srv, http.MethodGet, nvdPath, nil, http.StatusNotFound, "no fixture page left")
	if n := srv.Requests(); n != 3 {
		t.Errorf("Requests() = %d, want 3", n)
	}
}

const mitrePath = "/CVEProject/cvelistV5/archive/refs/heads/main.zip"

func TestMITREGoldenServer_ServesTheArchiveOnlyAtItsPath(t *testing.T) {
	t.Parallel()
	srv := newServer(t, testutil.NewMITREGoldenServer)
	zip := goldenFixture(t, "mitre", "cvelistV5.zip")

	mustServe(t, srv, mitrePath, "application/zip", zip)
	// An incremental fetch downloads the same archive again.
	mustServe(t, srv, mitrePath, "application/zip", zip)
	mustBeClean(t, srv)

	mustRefuse(t, srv, http.MethodGet, "/CVEProject/cvelistV5/archive/refs/heads/other.zip", nil, http.StatusNotFound, "no fixture")
	mustRefuse(t, srv, http.MethodGet, "/main.zip", nil, http.StatusNotFound, "no fixture")
}

const msrcBase = "/csaf/advisories/"

func TestMSRCGoldenServer_ServesTheListedPathsOnly(t *testing.T) {
	t.Parallel()
	srv := newServer(t, testutil.NewMSRCGoldenServer)

	mustServe(t, srv, msrcBase+"changes.csv", "text/csv", goldenFixture(t, "msrc", "changes.csv"))
	for _, p := range []string{"2026/msrc_cve-2026-32194.json", "2026/msrc_cve-2026-21510.json", "2025/msrc_cve-2025-14174.json"} {
		mustServe(t, srv, msrcBase+p, "application/json", goldenFixture(t, "msrc", "csaf", filepath.Base(p)))
	}
	mustBeClean(t, srv)

	mustRefuse(t, srv, http.MethodGet, "/other/changes.csv", nil, http.StatusNotFound, "no fixture")
	// A known file name in a directory changes.csv does not list it under.
	mustRefuse(t, srv, http.MethodGet, msrcBase+"2025/msrc_cve-2026-32194.json", nil, http.StatusNotFound, "no fixture")
	mustRefuse(t, srv, http.MethodGet, msrcBase+"2026/msrc_cve-2026-99999.json", nil, http.StatusNotFound, "no fixture")
}

const redhatBase = "/hydra/rest/securitydata/"

func TestRedHatGoldenServer_ServesTheListAndDetailsAtTheirPaths(t *testing.T) {
	t.Parallel()
	srv := newServer(t, testutil.NewRedHatGoldenServer)

	mustServe(t, srv, redhatBase+"cve.json?page=1&per_page=100", "application/json", goldenFixture(t, "redhat", "list.json"))
	for _, id := range []string{"CVE-2025-14174", "CVE-2025-40110", "CVE-2026-27962", "CVE-2026-31938", "CVE-2026-3909"} {
		mustServe(t, srv, redhatBase+"cve/"+id+".json", "application/json", goldenFixture(t, "redhat", "detail", id+".json"))
	}
	mustServe(t, srv, "/data/csaf/v2/vex/changes.csv", "text/csv", goldenFixture(t, "redhat", "changes.csv"))
	mustBeClean(t, srv)
}

func TestRedHatGoldenServer_RefusesOtherPaths(t *testing.T) {
	t.Parallel()
	srv := newServer(t, testutil.NewRedHatGoldenServer)

	mustRefuse(t, srv, http.MethodGet, "/other/cve.json", nil, http.StatusNotFound, "no fixture")
	// CVE-2026-31938 has a detail fixture: only the missing extension refuses it.
	mustRefuse(t, srv, http.MethodGet, redhatBase+"cve/CVE-2026-31938", nil, http.StatusNotFound, "no fixture")
	mustRefuse(t, srv, http.MethodGet, "/hydra/rest/other/cve/CVE-2026-31938.json", nil, http.StatusNotFound, "no fixture")
	mustRefuse(t, srv, http.MethodGet, redhatBase+"cve/..%2Fsecret.json", nil, http.StatusNotFound, "no fixture")
	// A well-formed ID with no detail file: the adapter skips such a 404, so the
	// record is what catches it.
	mustRefuse(t, srv, http.MethodGet, redhatBase+"cve/CVE-2026-0001.json", nil, http.StatusNotFound, "no fixture")
}

func TestGoldenFeedServer_RefusesOtherMethods(t *testing.T) {
	t.Parallel()
	srv := newServer(t, testutil.NewMITREGoldenServer)
	mustRefuse(t, srv, http.MethodPost, mitrePath, nil, http.StatusMethodNotAllowed, "method not allowed")
}

func TestGoldenFeedServer_RefusesCredentialHeaders(t *testing.T) {
	t.Parallel()
	const headerValue = "synthetic-value-from-the-environment"
	for _, name := range []string{"apiKey", "Authorization"} {
		for _, value := range []string{headerValue, ""} {
			t.Run(fmt.Sprintf("%s=%q", name, value), func(t *testing.T) {
				t.Parallel()
				srv := newServer(t, testutil.NewMITREGoldenServer)
				header := http.Header{name: {value}} //nolint:canonicalheader // the header names adapters send
				mustRefuse(t, srv, http.MethodGet, mitrePath, header, http.StatusBadRequest,
					fmt.Sprintf("credential header %s sent to a fixture server", name))
				if err := srv.Unexpected(); value != "" && err != nil && strings.Contains(err.Error(), value) {
					t.Errorf("Unexpected() records the header's value: %v", err)
				}
			})
		}
	}
}

func TestGoldenFeedServer_RecordsConcurrentRequests(t *testing.T) {
	t.Parallel()
	srv := newServer(t, testutil.NewMSRCGoldenServer)

	const each = 10
	statuses := make(chan int, 2*each)
	errs := make(chan error, 2*each)
	send := func(path string) {
		status, _, _, err := goldenDo(t.Context(), srv, http.MethodGet, path, nil)
		if err != nil {
			errs <- err
			return
		}
		statuses <- status
	}
	var wg sync.WaitGroup
	for i := range each {
		wg.Add(2)
		go func() {
			defer wg.Done()
			send(msrcBase + "changes.csv")
		}()
		go func() {
			defer wg.Done()
			send(fmt.Sprintf("%srefused-%d.json", msrcBase, i))
		}()
	}
	wg.Wait()
	close(statuses)
	close(errs)
	for err := range errs {
		t.Errorf("concurrent request: %v", err)
	}

	counts := map[int]int{}
	for s := range statuses {
		counts[s]++
	}
	if counts[http.StatusOK] != each || counts[http.StatusNotFound] != each {
		t.Errorf("statuses %v, want %d of 200 and %d of 404", counts, each, each)
	}
	if n := srv.Requests(); n != 2*each {
		t.Errorf("Requests() = %d, want %d", n, 2*each)
	}
	first := srv.Unexpected()
	if first == nil {
		t.Fatal("Unexpected() = nil, want the refused requests")
	}
	if lines := strings.Count(first.Error(), ": no fixture"); lines != each {
		t.Errorf("Unexpected() records %d refusals, want %d: %v", lines, each, first)
	}
	for i := range each {
		want := fmt.Sprintf("GET %srefused-%d.json: no fixture", msrcBase, i)
		if c := strings.Count(first.Error(), want); c != 1 {
			t.Errorf("Unexpected() names %q %d times, want once", want, c)
		}
	}
	if again := srv.Unexpected(); again == nil || again.Error() != first.Error() {
		t.Errorf("second Unexpected() = %v, want the same as the first", again)
	}
}

// cleanupRecorder is a testing.TB that records Errorf and Cleanup calls, so a
// test can run CheckAtCleanup's cleanup and see whether it reports.
type cleanupRecorder struct {
	testing.TB
	errors   []string
	cleanups []func()
}

func (r *cleanupRecorder) Helper()          {}
func (r *cleanupRecorder) Cleanup(f func()) { r.cleanups = append(r.cleanups, f) }
func (r *cleanupRecorder) Errorf(f string, a ...any) {
	r.errors = append(r.errors, fmt.Sprintf(f, a...))
}

func (r *cleanupRecorder) runCleanups() {
	for i := len(r.cleanups) - 1; i >= 0; i-- {
		r.cleanups[i]()
	}
}

func TestGoldenFeedServer_CheckAtCleanup(t *testing.T) {
	t.Parallel()
	for _, refuse := range []bool{false, true} {
		t.Run(fmt.Sprintf("refused=%v", refuse), func(t *testing.T) {
			t.Parallel()
			srv, err := testutil.NewMITREGoldenServer()
			if err != nil {
				t.Fatalf("build: %v", err)
			}
			rec := &cleanupRecorder{TB: t}
			srv.CheckAtCleanup(rec)
			goldenGet(t, srv, http.MethodGet, mitrePath, nil)
			if refuse {
				goldenGet(t, srv, http.MethodGet, "/unexpected", nil)
			}
			conn, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", srv.Listener.Addr().String())
			if err != nil {
				t.Fatalf("dial the server: %v", err)
			}
			defer conn.Close() //nolint:errcheck // test
			rec.runCleanups()

			want := 0
			if refuse {
				want = 1
			}
			if len(rec.errors) != want {
				t.Errorf("CheckAtCleanup reported %d errors %q, want %d", len(rec.errors), rec.errors, want)
			}
			if refuse && len(rec.errors) == 1 && !strings.Contains(rec.errors[0], "GET /unexpected: no fixture") {
				t.Errorf("CheckAtCleanup error %q, want it to name the refused request", rec.errors[0])
			}
			// A closed server ends its open connections. A request to its address proves
			// nothing: the port can belong to another test's server.
			if err := conn.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
				t.Fatalf("set read deadline: %v", err)
			}
			if _, err := conn.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
				t.Errorf("read on a connection opened before CheckAtCleanup's cleanup: %v, want it ended by the server's close", err)
			}
		})
	}
}
