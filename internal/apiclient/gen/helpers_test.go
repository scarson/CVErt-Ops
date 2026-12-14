// ABOUTME: Shared helpers for the generated client's tests: the repository root and a recording test server.
// ABOUTME: The recording server keeps each request's method, path, query and body and answers with a fixed response.
package gen_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/scarson/cvert-ops/internal/apiclient/gen"
)

// repoRoot returns the repository root, found by walking up from the test's
// working directory (the package directory under go test) to the directory
// that holds go.mod, openapi.json and tools/go.mod.
func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("working directory: %v", err)
	}
	for {
		if fileExists(filepath.Join(dir, "go.mod")) &&
			fileExists(filepath.Join(dir, "openapi.json")) &&
			fileExists(filepath.Join(dir, "tools", "go.mod")) {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatalf("no directory above the test holds go.mod, openapi.json and tools/go.mod")
		}
		dir = parent
	}
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

// recordedRequest is what the recording server saw of one request.
type recordedRequest struct {
	Method string
	Path   string
	Query  map[string][]string
	Body   []byte
}

// recordingServer answers every request with one fixed response and records
// the requests it received.
type recordingServer struct {
	*httptest.Server

	mu       sync.Mutex
	requests []recordedRequest
}

// newRecordingServer starts a server that answers with status, and with
// contentType and body when body is not empty.
func newRecordingServer(t *testing.T, status int, contentType, body string) *recordingServer {
	t.Helper()
	rs := &recordingServer{}
	rs.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read request body: %v", err)
		}
		rs.mu.Lock()
		rs.requests = append(rs.requests, recordedRequest{
			Method: r.Method,
			Path:   r.URL.Path,
			Query:  r.URL.Query(),
			Body:   raw,
		})
		rs.mu.Unlock()
		if body != "" {
			w.Header().Set("Content-Type", contentType)
		}
		w.WriteHeader(status)
		if body != "" {
			if _, err := io.WriteString(w, body); err != nil {
				t.Errorf("write response body: %v", err)
			}
		}
	}))
	t.Cleanup(rs.Close)
	return rs
}

// only returns the single request the server received, failing the test if
// it received any other number.
func (rs *recordingServer) only(t *testing.T) recordedRequest {
	t.Helper()
	rs.mu.Lock()
	defer rs.mu.Unlock()
	if len(rs.requests) != 1 {
		t.Fatalf("server received %d requests, want 1", len(rs.requests))
	}
	return rs.requests[0]
}

// send makes one request with a generated client whose server URL is the
// test server's /api/v1, the base the spec's paths are relative to. It
// returns the response's status code and its body, which it reads and
// closes. name labels a failure.
func (rs *recordingServer) send(t *testing.T, name string, call func(*gen.Client) (*http.Response, error)) (int, []byte) {
	t.Helper()
	c, err := gen.NewClient(rs.URL+"/api/v1", gen.WithHTTPClient(rs.Client()))
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	resp, err := call(c)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	defer func() {
		if err := resp.Body.Close(); err != nil {
			t.Errorf("%s: close response body: %v", name, err)
		}
	}()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("%s: read response body: %v", name, err)
	}
	return resp.StatusCode, body
}

func ptr[T any](v T) *T { return &v }
