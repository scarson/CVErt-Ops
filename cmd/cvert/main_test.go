// ABOUTME: Shared helpers for the cvert tests: run in process, a scripted API server on loopback, and the key check.
// ABOUTME: Every run through runCLI fails its test when the configured key appears in stdout or stderr.
package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/scarson/cvert-ops/internal/testutil"
)

// TestMain terminates the shared database container that the one test against
// a real server starts; database-free tests start none.
func TestMain(m *testing.M) { os.Exit(testutil.Run(m)) }

// testKeyHex is the recognisable part of the fake key that every test searches
// for in both streams.
const testKeyHex = "c11c11c11c11c11c11c11c11c11c11c11c11c11c11c11c11c11c11c11c11c11c"

const testKey = "cvo_" + testKeyHex

// cliResult is one in-process run of the command.
type cliResult struct {
	code   int
	stdout string
	stderr string
}

// runWith runs the command with exactly env, stdin and args, and fails the
// test when key, if not empty, appears in either stream.
func runWith(t *testing.T, key string, env []string, stdin string, args ...string) cliResult {
	t.Helper()
	var stdout, stderr strings.Builder
	code := run(args, env, strings.NewReader(stdin), &stdout, &stderr)
	res := cliResult{code: code, stdout: stdout.String(), stderr: stderr.String()}
	assertNoKey(t, key, res)
	return res
}

// runCLI runs the command against serverURL with the fake key.
func runCLI(t *testing.T, serverURL, stdin string, args ...string) cliResult {
	t.Helper()
	return runWith(t, testKey, []string{"CVERT_URL=" + serverURL, "CVERT_API_KEY=" + testKey}, stdin, args...)
}

// assertNoKey fails the test when key, or its recognisable second half, is in
// stdout or stderr.
func assertNoKey(t *testing.T, key string, res cliResult) {
	t.Helper()
	if key == "" {
		return
	}
	for name, s := range map[string]string{"stdout": res.stdout, "stderr": res.stderr} {
		if strings.Contains(s, key) || strings.Contains(s, key[len(key)/2:]) {
			t.Errorf("%s holds the API key:\n%s", name, s)
		}
	}
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// recordedRequest is one request the scripted server received.
type recordedRequest struct {
	method    string
	path      string
	query     string
	body      string
	userAgent string
	auth      string
}

// apiServer is an httptest server on loopback that records each request and
// answers it with respond.
type apiServer struct {
	*httptest.Server
	mu       sync.Mutex
	requests []recordedRequest
}

func newAPIServer(t *testing.T, respond func(w http.ResponseWriter, r *http.Request, body string)) *apiServer {
	t.Helper()
	s := &apiServer{}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		s.mu.Lock()
		s.requests = append(s.requests, recordedRequest{
			method: r.Method, path: r.URL.Path, query: r.URL.RawQuery, body: string(raw),
			userAgent: r.UserAgent(), auth: r.Header.Get("Authorization"),
		})
		s.mu.Unlock()
		respond(w, r, string(raw))
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *apiServer) recorded() []recordedRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]recordedRequest(nil), s.requests...)
}

// unusedServer fails the test if it receives any request.
func unusedServer(t *testing.T) *apiServer {
	t.Helper()
	return newAPIServer(t, func(w http.ResponseWriter, r *http.Request, _ string) {
		t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		w.WriteHeader(http.StatusTeapot)
	})
}

// writeJSON answers with status and a JSON body.
func writeJSON(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}

// writeProblem answers with an RFC 9457 problem body.
func writeProblem(w http.ResponseWriter, status int, typ, title, detail string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.Header().Set("X-Request-Id", "req-1")
	w.WriteHeader(status)
	problem := map[string]any{"status": status, "title": title, "detail": detail}
	if typ != "" {
		problem["type"] = typ
	}
	body, _ := json.Marshal(problem)
	_, _ = w.Write(body)
}

// whoamiBody is a valid whoami answer for an API key of an org.
const whoamiBody = `{
  "principal": "api_key",
  "user_id": "3c4d5e6f-7a8b-4c9d-8e0f-1a2b3c4d5e6f",
  "server": {"version": "1.4.2"},
  "api_key": {"id": "4d5e6f7a-8b9c-4d0e-9f1a-2b3c4d5e6f7a", "name": "ci", "role": "member", "scope": "full", "expires_at": null},
  "org": {
    "id": "6f1c2b0e-3d4a-4e5f-8a9b-0c1d2e3f4a5b",
    "name": "Acme",
    "role": "member",
    "suspended": false,
    "tier": "free",
    "rate_limit": {"requests_per_minute": 60, "burst": 10, "scope": "org"}
  }
}`

const testOrgID = "6f1c2b0e-3d4a-4e5f-8a9b-0c1d2e3f4a5b"

// TestCVECommandsNameAnUnusableID checks that a lookup by an ID that names no record is refused before
// the configuration is read, with what is wrong with the ID.
func TestCVECommandsNameAnUnusableID(t *testing.T) {
	for _, command := range []string{"get", "sources", "fix-status"} {
		for id, fault := range map[string]string{
			"\u00a0": "is blank",
			"..":     "is a part of a URL path, not the ID of a record",
		} {
			res := runWith(t, testKey, nil, "", "cves", command, id)
			want := "cvert: the ID " + fault + ": give a CVE ID or an advisory ID"
			if res.code != exitUsage || res.stdout != "" || !strings.HasPrefix(res.stderr, want) {
				t.Errorf("cves %s %q: exit %d, stdout %q, stderr %q; want 2 and %q", command, id, res.code, res.stdout, res.stderr, want)
			}
		}
	}
}

// An unset shell variable expands to an empty value. A command that dropped it would answer for
// more than was asked, or ask the server for another resource.
func TestCommandsRefuseEmptyValues(t *testing.T) {
	const id = "11111111-2222-4333-8444-555555555555"
	for _, args := range [][]string{
		{"cves", "get", ""}, {"cves", "sources", ""}, {"cves", "fix-status", ""},
		// A blank ID is as empty, and a URL reads a path segment of dots as another path.
		{"cves", "get", " "}, {"cves", "get", "."}, {"cves", "sources", ".."}, {"cves", "fix-status", ".."},
		{"check", ""}, {"check", "--input="}, {"check", "--fail-on="}, {"check", "--epss-threshold="},
		{"events", "list", "--rule="}, {"events", "list", "--cve="}, {"events", "list", "--since="}, {"events", "list", "--limit="},
		{"watchlists", "items", "list", ""}, {"watchlists", "items", "list", id, "--type="},
		{"watchlists", "items", "add", "", "--cve", "CVE-2024-3094"}, {"watchlists", "items", "add", id, "--cve="},
		{"watchlists", "items", "add", id, "--package="}, {"watchlists", "items", "add", id, "--package", "npm/"},
		{"watchlists", "items", "add", id, "--package", "/lodash"}, {"watchlists", "items", "add", id, "--cpe="},
		{"watchlists", "items", "remove", "", id}, {"watchlists", "items", "remove", id, ""},
		{"watchlists", "items", "replace", id, "--file="}, {"watchlists", "items", "replace", id, "--cves="},
		{"rules", "list", "--status="}, {"rules", "validate", ""}, {"rules", "dry-run", ""}, {"rules", "dry-run", "--file="},
		{"rules", "dry-run", id, "--lookback-days="}, {"whoami", "--url="}, {"whoami", "--output="}, {"whoami", "--max-wait="},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			srv := unusedServer(t)
			res := runCLI(t, srv.URL, "pkg:npm/a@1\n", args...)
			if res.code != exitUsage || res.stdout != "" || !strings.HasPrefix(res.stderr, "cvert: ") {
				t.Errorf("exit %d, stdout %q, stderr %q; want 2 and a cvert: line", res.code, res.stdout, res.stderr)
			}
		})
	}
}
