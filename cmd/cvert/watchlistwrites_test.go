// ABOUTME: Tests of cvert's watchlist writes against a scripted server: add, remove and both replace forms, every local
// ABOUTME: refusal sending nothing, ordered partial results, strict --file decoding, bounds, and uncertain outcomes.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/scarson/cvert-ops/internal/apiclient"
	"github.com/scarson/cvert-ops/internal/apiclient/gen"
	"github.com/scarson/cvert-ops/internal/ecosystem"
)

const (
	cveItemsPath = watchlistsPath + "/" + testWatchlistID + "/cve-items"
	testItemID   = "00000000-0000-4000-a000-000000000001"
	testItemID2  = "00000000-0000-4000-a000-000000000002"
)

// writeRequest is one write request a scripted server received.
type writeRequest struct {
	method, path, body string
}

// writeServer answers whoami with whoamiBody and every other request with
// respond, given the request's number among the non-whoami ones.
func writeServer(t *testing.T, respond func(n int, w http.ResponseWriter, r *http.Request, body string)) *apiServer {
	t.Helper()
	var mu sync.Mutex
	next := 0
	return newAPIServer(t, func(w http.ResponseWriter, r *http.Request, body string) {
		if r.URL.Path == "/api/v1/whoami" {
			writeJSON(w, 200, whoamiBody)
			return
		}
		mu.Lock()
		n := next
		next++
		mu.Unlock()
		respond(n, w, r, body)
	})
}

// writes returns the non-whoami requests a server received.
func writes(s *apiServer) []writeRequest {
	var out []writeRequest
	for _, r := range s.recorded() {
		if r.path != "/api/v1/whoami" {
			out = append(out, writeRequest{r.method, r.path, r.body})
		}
	}
	return out
}

// createdItem answers an add with the item it was sent, as the server stores it.
func createdItem(w http.ResponseWriter, body string, n int) {
	var item map[string]any
	_ = json.Unmarshal([]byte(body), &item)
	if id, ok := item["cve_id"].(string); ok {
		item["cve_id"] = strings.ToUpper(id)
	}
	if purl, ok := item["purl"].(string); ok { // stored as the package it names
		c, _ := ecosystem.FromRequestPurl(purl)
		delete(item, "purl")
		item["ecosystem"], item["package_name"], item["version"] = c.Ecosystem, c.Name, c.Version
	}
	item["id"] = fmt.Sprintf("00000000-0000-4000-b000-%012d", n)
	item["created_at"] = "2026-12-01T00:00:00Z"
	raw, _ := json.Marshal(item)
	writeJSON(w, http.StatusCreated, string(raw))
}

// replaced answers a replace with counts that cover every distinct item.
func replaced(w http.ResponseWriter, body string) {
	var req struct {
		Items  []map[string]any `json:"items"`
		CveIDs []string         `json:"cve_ids"`
	}
	_ = json.Unmarshal([]byte(body), &req)
	distinct := map[string]bool{}
	for _, item := range req.Items {
		key, _ := json.Marshal(item)
		distinct[string(key)] = true
	}
	for _, id := range req.CveIDs {
		distinct[strings.ToUpper(id)] = true
	}
	writeJSON(w, 200, fmt.Sprintf(`{"added":%d,"removed":0,"unchanged":0}`, len(distinct)))
}

// dropConnection closes the connection without an answer.
func dropConnection(w http.ResponseWriter) {
	conn, _, err := w.(http.Hijacker).Hijack()
	if err == nil {
		_ = conn.Close()
	}
}

// runReader runs one invocation with stdin as given.
func runReader(t *testing.T, serverURL string, stdin io.Reader, args ...string) cliResult {
	t.Helper()
	inv := newInvocation([]string{"CVERT_URL=" + serverURL, "CVERT_API_KEY=" + testKey}, stdin)
	code := inv.execute(args)
	var out, errOut strings.Builder
	code = inv.flush(&out, &errOut, code)
	res := cliResult{code: code, stdout: out.String(), stderr: errOut.String()}
	assertNoKey(t, testKey, res)
	return res
}

// failingReader yields prefix, then a read error.
type failingReader struct{ prefix *strings.Reader }

func readerFailingAfter(prefix string) *failingReader {
	return &failingReader{prefix: strings.NewReader(prefix)}
}

func (r *failingReader) Read(p []byte) (int, error) {
	if r.prefix.Len() > 0 {
		return r.prefix.Read(p)
	}
	return 0, errors.New("device read failed")
}

// addOutput is what watchlists items add prints.
type addOutput struct {
	Added          []map[string]any `json:"added"`
	AlreadyPresent []map[string]any `json:"already_present"`
}

func decodeAdd(t *testing.T, stdout string) addOutput {
	t.Helper()
	var out addOutput
	if err := json.Unmarshal([]byte(stdout), &out); err != nil || out.Added == nil || out.AlreadyPresent == nil {
		t.Fatalf("stdout %q (%v) is not an add result with both lists", stdout, err)
	}
	return out
}

// itemsFile is a --file body of n distinct CPE items whose request, encoded as
// the wrapper encodes it, is exactly size bytes: the CPEs share a filler
// length, and the first items take one more character each to make up the rest.
func itemsFile(t *testing.T, n, size int) string {
	t.Helper()
	cpes := make([]string, n)
	encode := func() string {
		items := make([]gen.CreateWatchlistItemBody, n)
		for i := range items {
			items[i] = gen.CreateWatchlistItemBody{ItemType: "cpe", CpeNormalized: &cpes[i]}
		}
		encoded, _ := json.Marshal(gen.ReplaceWatchlistItemsBody{Items: items})
		return string(encoded)
	}
	filler := 0
	for {
		for i := range cpes {
			cpes[i] = fmt.Sprintf("cpe:2.3:a:vendor%05d:", i) + strings.Repeat("p", filler)
		}
		if len(encode())+n > size {
			break
		}
		filler++
	}
	pad := size - len(encode())
	if pad < 0 || pad >= n {
		t.Fatalf("cannot make %d items %d bytes: %d left over", n, size, pad)
	}
	for i := range pad {
		cpes[i] += "p"
	}
	body := encode()
	if len(body) != size {
		t.Fatalf("encoded %d bytes, want %d", len(body), size)
	}
	return body
}

func TestWatchlistWrites(t *testing.T) {
	t.Run("add sends each item in the order given and prints what was added", func(t *testing.T) {
		srv := writeServer(t, func(n int, w http.ResponseWriter, _ *http.Request, body string) { createdItem(w, body, n) })
		res := runCLI(t, srv.URL, "", "watchlists", "items", "add", testWatchlistID,
			"--cve", "cve-2026-0001", "--package", "npm/@scope/name", "--cpe", "cpe:2.3:a:acme:widget", "--cve", "CVE-2026-0002", "--purl", "pkg:npm/lodash@4.17.21")
		if res.code != exitOK {
			t.Fatalf("exit %d; stderr:\n%s", res.code, res.stderr)
		}
		got := writes(srv)
		want := []string{
			`{"cve_id":"CVE-2026-0001","item_type":"cve"}`,
			`{"ecosystem":"npm","item_type":"package","package_name":"@scope/name"}`,
			`{"cpe_normalized":"cpe:2.3:a:acme:widget","item_type":"cpe"}`,
			`{"cve_id":"CVE-2026-0002","item_type":"cve"}`,
			`{"item_type":"package","purl":"pkg:npm/lodash@4.17.21"}`,
		}
		if len(got) != len(want) {
			t.Fatalf("requests %+v, want %d adds", got, len(want))
		}
		for i := range want {
			if got[i].method != http.MethodPost || got[i].path != itemsPath || got[i].body != want[i] {
				t.Errorf("request %d = %+v, want POST %s %s", i, got[i], itemsPath, want[i])
			}
		}
		out := decodeAdd(t, res.stdout)
		if len(out.Added) != 5 || len(out.AlreadyPresent) != 0 || out.Added[1]["package_name"] != "@scope/name" || out.Added[0]["id"] == nil {
			t.Errorf("output %+v, want the five items as the server answered them", out)
		}
	})

	t.Run("add refuses a purl the server would refuse, before any request", func(t *testing.T) {
		srv := writeServer(t, func(n int, w http.ResponseWriter, _ *http.Request, body string) { createdItem(w, body, n) })
		for purl, message := range map[string]string{
			"pkg:npm/lodash": "is not a package URL with a version",
			"pkg:deb/debian/openssl@3.0.11-1?distro=debian-12": "a version is not supported for this package's ecosystem yet",
		} {
			res := runCLI(t, srv.URL, "", "watchlists", "items", "add", testWatchlistID, "--purl", purl)
			if res.code != exitUsage || !strings.Contains(res.stderr, message) || len(writes(srv)) != 0 {
				t.Errorf("%s: exit %d, %d requests, stderr %q; want a usage error saying %q", purl, res.code, len(writes(srv)), res.stderr, message)
			}
		}
	})

	t.Run("replace sends versions and purls as the file holds them", func(t *testing.T) {
		srv := writeServer(t, func(_ int, w http.ResponseWriter, _ *http.Request, _ string) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"added":2,"removed":0,"unchanged":0}`))
		})
		file := `{"items":[{"item_type":"package","ecosystem":"npm","package_name":"lodash","version":"4.17.20"},{"item_type":"package","purl":"pkg:npm/lodash@4.17.21"}]}`
		res := runCLI(t, srv.URL, file, "watchlists", "items", "replace", testWatchlistID, "--file", "-")
		want := `{"items":[{"ecosystem":"npm","item_type":"package","package_name":"lodash","version":"4.17.20"},{"item_type":"package","purl":"pkg:npm/lodash@4.17.21"}]}`
		if got := writes(srv); res.code != exitOK || len(got) != 1 || got[0].body != want {
			t.Errorf("exit %d, requests %+v, stderr %q; want one replace of %s", res.code, got, res.stderr, want)
		}
	})

	t.Run("add accepts a name holding a real U+FFFD character", func(t *testing.T) {
		srv := writeServer(t, func(n int, w http.ResponseWriter, _ *http.Request, body string) { createdItem(w, body, n) })
		res := runCLI(t, srv.URL, "", "watchlists", "items", "add", testWatchlistID, "--package", "npm/a\ufffdb")
		if got := writes(srv); res.code != exitOK || len(got) != 1 || got[0].body != `{"ecosystem":"npm","item_type":"package","package_name":"a`+"\ufffd"+`b"}` {
			t.Errorf("exit %d, requests %+v; want the name sent as given", res.code, got)
		}
	})

	t.Run("add reports the typed duplicate, and stops at another conflict", func(t *testing.T) {
		srv := writeServer(t, func(n int, w http.ResponseWriter, _ *http.Request, body string) {
			switch n {
			case 0:
				createdItem(w, body, n)
			case 1:
				writeProblem(w, 409, apiclient.ProblemTypeWatchlistItemExists, "Conflict", "item already exists in watchlist")
			default:
				writeProblem(w, 409, "", "Conflict", "package is already in the watchlist with a different namespace")
			}
		})
		res := runCLI(t, srv.URL, "", "watchlists", "items", "add", testWatchlistID,
			"--cve", "CVE-2026-0001", "--cve", "cve-2026-0002", "--package", "Maven/core", "--cve", "CVE-2026-0004")
		if res.code != exitRejected {
			t.Errorf("exit %d, want %d", res.code, exitRejected)
		}
		out := decodeAdd(t, res.stdout)
		if len(out.Added) != 1 || len(out.AlreadyPresent) != 1 || out.AlreadyPresent[0]["cve_id"] != "CVE-2026-0002" ||
			out.AlreadyPresent[0]["item_type"] != "cve" || out.AlreadyPresent[0]["id"] != nil {
			t.Errorf("output %+v, want one added and CVE-2026-0002 already present, without an ID", out)
		}
		if n := len(writes(srv)); n != 3 {
			t.Errorf("%d adds sent, want 3: the fourth item follows the failure", n)
		}
	})

	t.Run("the duplicate's type with another status is a failure", func(t *testing.T) {
		srv := writeServer(t, func(_ int, w http.ResponseWriter, _ *http.Request, _ string) {
			writeProblem(w, 500, apiclient.ProblemTypeWatchlistItemExists, "Internal Server Error", "boom")
		})
		res := runCLI(t, srv.URL, "", "watchlists", "items", "add", testWatchlistID, "--cve", "CVE-2026-0001")
		if out := decodeAdd(t, res.stdout); res.code != exitServerError || len(out.AlreadyPresent) != 0 {
			t.Errorf("exit %d, output %+v; want 7 and nothing already present", res.code, out)
		}
	})

	t.Run("local refusals send nothing", func(t *testing.T) {
		srv := unusedServer(t)
		for name, args := range map[string][]string{
			"add: invalid UTF-8 in a package name after a valid item": {"add", testWatchlistID, "--cve", "CVE-2026-0001", "--package", "npm/a\xffb"},
			"add: invalid UTF-8 in an ecosystem after a valid item":   {"add", testWatchlistID, "--cve", "CVE-2026-0001", "--package", "Debian:12\xff/openssl"},
			"add: invalid UTF-8 in a CPE":                             {"add", testWatchlistID, "--cpe", "cpe:2.3:a:acme:\xff"},
			"replace: a watchlist ID inside other text":               {"replace", "x00000000-0000-4000-a000-000000000001y", "--cves", "-"},
			"replace: a clear with a watchlist ID inside other text":  {"replace", "x00000000-0000-4000-a000-000000000001y", "--cves", "-", "--allow-empty"},
			"remove: a second item ID inside other text":              {"remove", testWatchlistID, testItemID, "x" + testItemID2 + "y"},
			"add: no items":                           {"add", testWatchlistID},
			"add: a watchlist ID that is no UUID":     {"add", "my-list", "--cve", "CVE-2026-0001"},
			"add: a CVE ID that is not one":           {"add", testWatchlistID, "--cve", "CVE-2026-0001", "--cve", "CVE-26-1"},
			"add: a CVE ID over 32 characters":        {"add", testWatchlistID, "--cve", "CVE-2026-" + strings.Repeat("1", 24)},
			"add: a package without a slash":          {"add", testWatchlistID, "--package", "left-pad"},
			"add: a package without a name":           {"add", testWatchlistID, "--package", "npm/"},
			"add: an unknown ecosystem":               {"add", testWatchlistID, "--package", "npmx/left-pad"},
			"add: an ecosystem in another case":       {"add", testWatchlistID, "--package", "NPM/left-pad"},
			"add: a CPE without its prefix":           {"add", testWatchlistID, "--cpe", "acme:widget"},
			"remove: no item":                         {"remove", testWatchlistID},
			"remove: an item ID that is no UUID":      {"remove", testWatchlistID, testItemID, "item-2"},
			"replace: --file and --cves":              {"replace", testWatchlistID, "--file", "a.json", "--cves", "b.txt"},
			"replace: both, with --allow-empty":       {"replace", testWatchlistID, "--file", "a.json", "--cves", "b.txt", "--allow-empty"},
			"replace: neither":                        {"replace", testWatchlistID},
			"replace: --cves twice":                   {"replace", testWatchlistID, "--cves", "a.txt", "--cves", "b.txt"},
			"replace: --file twice":                   {"replace", testWatchlistID, "--file", "a.json", "--file", "b.json"},
			"replace: an empty --file":                {"replace", testWatchlistID, "--file", ""},
			"replace: an empty --cves":                {"replace", testWatchlistID, "--cves", ""},
			"replace: a watchlist ID that is no UUID": {"replace", "my-list", "--cves", "-"},
		} {
			t.Run(name, func(t *testing.T) {
				res := runCLI(t, srv.URL, "CVE-2026-0001\n", append([]string{"watchlists", "items"}, args...)...)
				if res.code != exitUsage || res.stdout != "" || !strings.HasPrefix(res.stderr, "cvert: ") {
					t.Errorf("exit %d, stdout %q, stderr %q; want 2 and a cvert: line", res.code, res.stdout, res.stderr)
				}
			})
		}
	})

	t.Run("a refused item gets the reason", func(t *testing.T) {
		srv := unusedServer(t)
		for _, tc := range []struct {
			args    []string
			file    string
			message string
		}{
			{[]string{"add", testWatchlistID, "--package", "Wolfi/curl"}, "", `CVErt Ops does not import Wolfi data`},
			{[]string{"add", testWatchlistID, "--package", "npm/lodash "}, "", `package_name "lodash " must not start or end with white space`},
			{[]string{"add", testWatchlistID, "--cpe", "cpe:2.3:a:acme:widget\t"}, "", `cpe_normalized "cpe:2.3:a:acme:widget\t" must not start or end with white space`},
			{[]string{"replace", testWatchlistID, "--file", "-"}, `{"items":[{"item_type":"package","ecosystem":"npm","package_name":"lodash","namespace":" @corp"}]}`,
				`namespace " @corp" must not start or end with white space`},
		} {
			res := runCLI(t, srv.URL, tc.file, append([]string{"watchlists", "items"}, tc.args...)...)
			if res.code != exitUsage || res.stdout != "" || !strings.Contains(res.stderr, tc.message) {
				t.Errorf("%q: exit %d, stdout %q, stderr %q; want 2 and %s", tc.args, res.code, res.stdout, res.stderr, tc.message)
			}
		}
	})

	t.Run("remove stops at the first failure and prints what was removed", func(t *testing.T) {
		srv := writeServer(t, func(n int, w http.ResponseWriter, _ *http.Request, _ string) {
			if n == 0 {
				w.WriteHeader(http.StatusNoContent)
				return
			}
			writeProblem(w, 404, "", "Not Found", "not found")
		})
		res := runCLI(t, srv.URL, "", "watchlists", "items", "remove", testWatchlistID, testItemID, testItemID2, "00000000-0000-4000-a000-000000000003")
		if res.code != exitRejected || res.stdout != `{"removed":["`+testItemID+`"]}`+"\n" {
			t.Errorf("exit %d, stdout %q; want 8 and the first item removed", res.code, res.stdout)
		}
		if got := writes(srv); len(got) != 2 || got[0].method != http.MethodDelete || got[0].path != itemsPath+"/"+testItemID {
			t.Errorf("requests %+v, want two DELETEs", got)
		}
	})

	t.Run("a rate-limited remove is retried", func(t *testing.T) {
		clock := newTestClock()
		srv := writeServer(t, func(n int, w http.ResponseWriter, _ *http.Request, _ string) {
			if n == 0 {
				w.Header().Set("Retry-After", "1")
				writeProblem(w, 429, apiclient.ProblemTypeRateLimited, "Too Many Requests", "rate limit exceeded")
				return
			}
			w.WriteHeader(http.StatusNoContent)
		})
		res := runPaced(t, srv.URL, "", clock, "watchlists", "items", "remove", testWatchlistID, testItemID)
		if res.code != exitOK || len(writes(srv)) != 2 || fmt.Sprint(clock.recordedWaits()) != fmt.Sprint(seconds(1)) {
			t.Errorf("exit %d, %d requests, waits %v; want success after one wait of 1s", res.code, len(writes(srv)), clock.recordedWaits())
		}
	})

	t.Run("replace --cves sends one CVE-only request of the distinct IDs", func(t *testing.T) {
		srv := writeServer(t, func(_ int, w http.ResponseWriter, _ *http.Request, body string) { replaced(w, body) })
		res := runCLI(t, srv.URL, " cve-2026-0001 \n\nCVE-2026-0001\r\nCVE-2026-0002\n", "--output", "table", "watchlists", "items", "replace", testWatchlistID, "--cves", "-")
		if res.code != exitOK || res.stdout != `{"added":2,"removed":0,"unchanged":0}`+"\n" || !strings.Contains(res.stderr, "prints JSON") {
			t.Errorf("exit %d, stdout %q, stderr %q", res.code, res.stdout, res.stderr)
		}
		if got := writes(srv); len(got) != 1 || got[0].method != http.MethodPut || got[0].path != cveItemsPath ||
			got[0].body != `{"cve_ids":["CVE-2026-0001","CVE-2026-0002"]}` {
			t.Errorf("requests %+v", got)
		}
	})

	t.Run("replace --cves refusals send nothing", func(t *testing.T) {
		srv := unusedServer(t)
		var many strings.Builder
		for i := range 10001 {
			fmt.Fprintf(&many, "CVE-2026-%d\n", 10000+i)
		}
		for name, tc := range map[string]struct {
			stdin     io.Reader
			args      []string
			readError bool
		}{
			"a line that is no CVE ID":        {strings.NewReader("CVE-2026-0001\nlog4shell\n"), nil, false},
			"no CVE ID without --allow-empty": {strings.NewReader("\n \n"), nil, false},
			"over 10,000 distinct IDs":        {strings.NewReader(many.String()), nil, false},
			"a read error after a valid line": {readerFailingAfter("CVE-2026-0001\n"), nil, true},
			"a read error before any line":    {readerFailingAfter(""), []string{"--allow-empty"}, true},
		} {
			t.Run(name, func(t *testing.T) {
				res := runReader(t, srv.URL, tc.stdin, append([]string{"watchlists", "items", "replace", testWatchlistID, "--cves", "-"}, tc.args...)...)
				if res.code != exitUsage || res.stdout != "" {
					t.Errorf("exit %d, stdout %q, stderr %q; want 2", res.code, res.stdout, res.stderr)
				}
				if tc.readError && !strings.Contains(res.stderr, "read") {
					t.Errorf("stderr %q does not report the read error", res.stderr)
				}
			})
		}
	})

	t.Run("replace --cves with --allow-empty sends an empty list", func(t *testing.T) {
		srv := writeServer(t, func(_ int, w http.ResponseWriter, _ *http.Request, body string) { replaced(w, body) })
		res := runCLI(t, srv.URL, "\n", "watchlists", "items", "replace", testWatchlistID, "--cves", "-", "--allow-empty")
		if got := writes(srv); res.code != exitOK || len(got) != 1 || got[0].body != `{"cve_ids":[]}` {
			t.Errorf("exit %d, requests %+v", res.code, got)
		}
	})

	t.Run("a server without the CVE-only route", func(t *testing.T) {
		for _, status := range []int{404, 405} {
			srv := writeServer(t, func(_ int, w http.ResponseWriter, _ *http.Request, _ string) {
				writeProblem(w, status, "", http.StatusText(status), "")
			})
			res := runCLI(t, srv.URL, "CVE-2026-0001\n", "watchlists", "items", "replace", testWatchlistID, "--cves", "-")
			if got := writes(srv); res.code != exitRejected || len(got) != 1 || got[0].path != cveItemsPath {
				t.Errorf("%d: exit %d, requests %+v; want 8 after the one CVE-only request", status, res.code, got)
			}
		}
	})

	t.Run("replace --file decodes strictly and sends the items", func(t *testing.T) {
		srv := writeServer(t, func(_ int, w http.ResponseWriter, _ *http.Request, body string) { replaced(w, body) })
		file := `{"$schema":{"any":"value"},"items":[{"item_type":"package","ecosystem":"npm","package_name":"a\ud83d\ude00b","namespace":"","cve_id":null},` +
			`{"item_type":"cve","cve_id":"cve-2026-0001"}]}`
		res := runCLI(t, srv.URL, file, "watchlists", "items", "replace", testWatchlistID, "--file", "-")
		if res.code != exitOK {
			t.Fatalf("exit %d; stderr:\n%s", res.code, res.stderr)
		}
		want := `{"items":[{"ecosystem":"npm","item_type":"package","package_name":"a😀b"},{"cve_id":"CVE-2026-0001","item_type":"cve"}]}`
		if got := writes(srv); len(got) != 1 || got[0].method != http.MethodPut || got[0].path != itemsPath || got[0].body != want {
			t.Errorf("requests %+v, want PUT %s %s", got, itemsPath, want)
		}
	})

	t.Run("replace --file refusals send nothing", func(t *testing.T) {
		srv := unusedServer(t)
		item := `{"item_type":"cve","cve_id":"CVE-2026-0001"}`
		for name, tc := range map[string]struct {
			file string
			args []string
		}{
			"trailing JSON":                       {`{"items":[]} {}`, []string{"--allow-empty"}},
			"a repeated items member":             {`{"items":[` + item + `],"items":[]}`, []string{"--allow-empty"}},
			"a case variant":                      {`{"Items":[` + item + `]}`, nil},
			"an unknown top-level member":         {`{"items":[` + item + `],"replace":true}`, nil},
			"an unknown item member":              {`{"items":[{"item_type":"cve","cve_id":"CVE-2026-0001","note":"x"}]}`, nil},
			"a repeated item member":              {`{"items":[{"item_type":"cve","cve_id":"CVE-2026-0001","cve_id":"CVE-2026-0002"}]}`, nil},
			"a nested $schema":                    {`{"items":[{"$schema":"x","item_type":"cve","cve_id":"CVE-2026-0001"}]}`, nil},
			"invalid UTF-8":                       {"{\"items\":[{\"item_type\":\"package\",\"ecosystem\":\"npm\",\"package_name\":\"a\xffb\"}]}", nil},
			"an unpaired surrogate escape":        {`{"items":[{"item_type":"package","ecosystem":"npm","package_name":"a\ud800"}]}`, nil},
			"a lone low surrogate escape":         {`{"items":[{"item_type":"package","ecosystem":"npm","package_name":"\udc00a"}]}`, nil},
			"a null entry":                        {`{"items":[` + item + `,null]}`, nil},
			"no items member":                     {`{}`, []string{"--allow-empty"}},
			"a null items member":                 {`{"items":null}`, []string{"--allow-empty"}},
			"a list":                              {`[` + item + `]`, nil},
			"a field of another type":             {`{"items":[{"item_type":"cve","cve_id":"CVE-2026-0001","ecosystem":"npm"}]}`, nil},
			"an unknown item type":                {`{"items":[{"item_type":"image","cve_id":"CVE-2026-0001"}]}`, nil},
			"an unknown ecosystem":                {`{"items":[{"item_type":"package","ecosystem":"npmx","package_name":"a"}]}`, nil},
			"a package without its name":          {`{"items":[{"item_type":"package","ecosystem":"npm"}]}`, nil},
			"a blank package name":                {`{"items":[{"item_type":"package","ecosystem":"npm","package_name":"  "}]}`, nil},
			"a CPE without its prefix":            {`{"items":[{"item_type":"cpe","cpe_normalized":"acme:widget"}]}`, nil},
			"an empty list without --allow-empty": {`{"items":[]}`, nil},
			"10,001 items":                        {tooManyItems(), nil},
			"one byte over 1 MiB":                 {itemsFile(t, 9000, 1<<20+1), nil},
		} {
			t.Run(name, func(t *testing.T) {
				res := runCLI(t, srv.URL, tc.file, append([]string{"watchlists", "items", "replace", testWatchlistID, "--file", "-"}, tc.args...)...)
				if res.code != exitUsage || res.stdout != "" || !strings.HasPrefix(res.stderr, "cvert: ") {
					t.Errorf("exit %d, stdout %q, stderr %q; want 2", res.code, res.stdout, res.stderr)
				}
			})
		}
	})

	t.Run("replace --file at exactly 1 MiB, and an explicit clear", func(t *testing.T) {
		srv := writeServer(t, func(_ int, w http.ResponseWriter, _ *http.Request, body string) { replaced(w, body) })
		if res := runCLI(t, srv.URL, itemsFile(t, 9000, 1<<20), "watchlists", "items", "replace", testWatchlistID, "--file", "-"); res.code != exitOK {
			t.Errorf("exactly 1 MiB: exit %d; stderr:\n%s", res.code, res.stderr)
		}
		if res := runCLI(t, srv.URL, `{"items":[]}`, "watchlists", "items", "replace", testWatchlistID, "--file", "-", "--allow-empty"); res.code != exitOK {
			t.Errorf("an explicit clear: exit %d; stderr:\n%s", res.code, res.stderr)
		}
		if got := writes(srv); len(got) != 2 || len(got[0].body) != 1<<20 || got[1].body != `{"items":[]}` {
			t.Errorf("%d requests, want the 1 MiB body and the clear", len(got))
		}
	})

	t.Run("a --file read error sends nothing, even after a complete document", func(t *testing.T) {
		srv := unusedServer(t)
		for doc, args := range map[string][]string{
			`{"items":[{"item_type":"cve","cve_id":"CVE-2026-0001"}]}`: nil,
			`{"items":[]}`: {"--allow-empty"},
		} {
			res := runReader(t, srv.URL, readerFailingAfter(doc), append([]string{"watchlists", "items", "replace", testWatchlistID, "--file", "-"}, args...)...)
			if res.code != exitUsage || !strings.Contains(res.stderr, "read") {
				t.Errorf("%s: exit %d, stderr %q; want 2 and the read error", doc, res.code, res.stderr)
			}
		}
	})

	t.Run("uncertain outcomes are named", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			args    []string
			stdin   string
			respond func(n int, w http.ResponseWriter, body string)
			code    int
			stdout  string
			stderr  string
			writes  int
		}{
			{"an add whose connection drops", []string{"add", testWatchlistID, "--cve", "CVE-2026-0001", "--cve", "CVE-2026-0002"}, "",
				func(n int, w http.ResponseWriter, body string) {
					if n == 0 {
						createdItem(w, body, n)
						return
					}
					dropConnection(w)
				}, exitFailure, `"cve_id":"CVE-2026-0001"`, "the outcome of adding cve CVE-2026-0002 is unknown", 2},
			{"a remove answered 200", []string{"remove", testWatchlistID, testItemID}, "",
				func(_ int, w http.ResponseWriter, _ string) { writeJSON(w, 200, `{}`) }, exitFailure, `{"removed":[]}`,
				"the outcome of removing " + testItemID + " is unknown", 1},
			{"a CVE replace with counts that do not fit", []string{"replace", testWatchlistID, "--cves", "-"}, "CVE-2026-0001\n",
				func(_ int, w http.ResponseWriter, _ string) {
					writeJSON(w, 200, `{"added":0,"removed":0,"unchanged":0}`)
				}, exitFailure, "",
				"sending the same complete snapshot again is safe", 1},
			{"an add answered 502 by a gateway", []string{"add", testWatchlistID, "--cve", "CVE-2026-0001"}, "",
				func(_ int, w http.ResponseWriter, _ string) { writeProblem(w, 502, "", "Bad Gateway", "") }, exitServerError, `{"added":[],"already_present":[]}`,
				"the outcome of adding cve CVE-2026-0001 is unknown", 1},
			{"a replace answered 502 by a gateway", []string{"replace", testWatchlistID, "--cves", "-"}, "CVE-2026-0001\n",
				func(_ int, w http.ResponseWriter, _ string) { writeProblem(w, 502, "", "Bad Gateway", "") }, exitServerError, "",
				"the outcome of this replacement is unknown", 1},
			{"a replace whose connection drops twice", []string{"replace", testWatchlistID, "--file", "-"}, `{"items":[{"item_type":"cve","cve_id":"CVE-2026-0001"}]}`,
				func(_ int, w http.ResponseWriter, _ string) { dropConnection(w) }, exitFailure, "", "the outcome of this replacement is unknown", 2},
		} {
			t.Run(tc.name, func(t *testing.T) {
				srv := writeServer(t, func(n int, w http.ResponseWriter, _ *http.Request, body string) { tc.respond(n, w, body) })
				res := runCLI(t, srv.URL, tc.stdin, append([]string{"watchlists", "items"}, tc.args...)...)
				if res.code != tc.code || !strings.Contains(res.stdout, tc.stdout) || !strings.Contains(res.stderr, tc.stderr) {
					t.Errorf("exit %d, stdout %q, stderr %q; want %d, %q, %q", res.code, res.stdout, res.stderr, tc.code, tc.stdout, tc.stderr)
				}
				if got := len(writes(srv)); got != tc.writes {
					t.Errorf("%d writes sent, want %d", got, tc.writes)
				}
			})
		}
	})

	t.Run("a refusal after a dropped attempt warns that the attempt may have committed", func(t *testing.T) {
		srv := writeServer(t, func(n int, w http.ResponseWriter, _ *http.Request, _ string) {
			if n == 0 {
				dropConnection(w)
				return
			}
			w.Header().Set("Retry-After", "1")
			writeProblem(w, 429, apiclient.ProblemTypeRateLimited, "Too Many Requests", "rate limit exceeded")
		})
		res := runCLI(t, srv.URL, "CVE-2026-0001\n", "--max-wait", "0", "watchlists", "items", "replace", testWatchlistID, "--cves", "-")
		if res.code != exitRateLimited || len(writes(srv)) != 2 || !strings.Contains(res.stderr, "may have committed") {
			t.Errorf("exit %d, %d requests, stderr %q; want 6 after two sends, with the warning", res.code, len(writes(srv)), res.stderr)
		}
	})

	t.Run("a retried replace prints the last counts and a note", func(t *testing.T) {
		srv := writeServer(t, func(n int, w http.ResponseWriter, _ *http.Request, body string) {
			if n == 0 {
				dropConnection(w)
				return
			}
			replaced(w, body)
		})
		res := runCLI(t, srv.URL, "CVE-2026-0001\n", "watchlists", "items", "replace", testWatchlistID, "--cves", "-")
		if res.code != exitOK || res.stdout != `{"added":1,"removed":0,"unchanged":0}`+"\n" || !strings.Contains(res.stderr, "sent again") {
			t.Errorf("exit %d, stdout %q, stderr %q", res.code, res.stdout, res.stderr)
		}
	})

	t.Run("adds are paced from whoami's rate", func(t *testing.T) {
		clock := newTestClock()
		var mu sync.Mutex
		var starts []time.Duration
		srv := newAPIServer(t, func(w http.ResponseWriter, r *http.Request, body string) {
			if r.URL.Path == "/api/v1/whoami" {
				writeJSON(w, 200, whoamiWithRate(6, 1))
				return
			}
			mu.Lock()
			starts = append(starts, clock.since())
			n := len(starts)
			mu.Unlock()
			createdItem(w, body, n)
		})
		res := runPaced(t, srv.URL, "", clock, "watchlists", "items", "add", testWatchlistID, "--cve", "CVE-2026-0001", "--cve", "CVE-2026-0002", "--cve", "CVE-2026-0003")
		mu.Lock()
		got := append([]time.Duration(nil), starts...)
		mu.Unlock()
		if res.code != exitOK || fmt.Sprint(got) != fmt.Sprint(seconds(20, 40, 60)) {
			t.Errorf("exit %d, add starts %v; want 20 s apart after whoami at 0", res.code, got)
		}
	})
}

// tooManyItems is a --file body of 10,001 CVE items.
func tooManyItems() string {
	items := make([]string, 10001)
	for i := range items {
		items[i] = fmt.Sprintf(`{"item_type":"cve","cve_id":"CVE-2026-%d"}`, 10000+i)
	}
	return `{"items":[` + strings.Join(items, ",") + `]}`
}

// The client judges a response's size before its status, so an oversized
// 5xx from a gateway arrives as a BodyTooLargeError, and a write it answers
// may have committed. An oversized 4xx is a refusal.
func TestUncertainOutcomeOfOversizedResponses(t *testing.T) {
	for _, tc := range []struct {
		status    int
		uncertain bool
	}{{200, true}, {502, true}, {504, true}, {409, false}, {429, false}} {
		err := &apiclient.BodyTooLargeError{Operation: apiclient.OpCreateWatchlistItem, Status: tc.status, Limit: apiclient.MaxResponseBytes}
		if got := apiclient.WriteOutcomeUnknown(err); got != tc.uncertain {
			t.Errorf("an oversized HTTP %d: uncertain %v, want %v", tc.status, got, tc.uncertain)
		}
		if got := exitCodeFor(err, false); got != exitFailure {
			t.Errorf("an oversized HTTP %d: exit %d, want %d", tc.status, got, exitFailure)
		}
	}
}

func TestParseCVELinesSkipsOneLeadingByteOrderMark(t *testing.T) {
	const bom = "\ufeff"
	for name, tc := range map[string]struct {
		input string
		want  []string
	}{
		"before an ID":          {bom + "CVE-2026-0001\r\nCVE-2026-0002\r\n", []string{"CVE-2026-0001", "CVE-2026-0002"}},
		"before a blank line":   {bom + "\nCVE-2026-0001\n", []string{"CVE-2026-0001"}},
		"with nothing after it": {bom, []string{}},
	} {
		got, err := parseCVELines([]byte(tc.input))
		if err != nil || !slices.Equal(got, tc.want) {
			t.Errorf("%s: %q, %v; want %q", name, got, err, tc.want)
		}
	}
	for name, input := range map[string]string{"two marks": bom + bom + "CVE-2026-0001\n", "a mark on a later line": "CVE-2026-0001\n" + bom + "CVE-2026-0002\n"} {
		if got, err := parseCVELines([]byte(input)); err == nil {
			t.Errorf("%s: %q, want a refusal", name, got)
		}
	}
}

func TestParseCVELinesNamesAnotherEncoding(t *testing.T) {
	const ids = "CVE-2026-0001\nCVE-2026-0002\n"
	for name, tc := range map[string]struct{ input, want string }{
		"UTF-16 with its mark":            {utf16Text(true, ids), "UTF-16"},
		"UTF-16 without a mark":           {utf16Text(false, ids), "UTF-16"},
		"UTF-16, high byte first":         {"\xfe\xff\x00C\x00V\x00E", "UTF-16"},
		"a UTF-16 mark with nothing else": {utf16Text(true, ""), "UTF-16"},
		"an invalid byte":                 {"CVE-2026-0001\n\xe9\n", "not valid UTF-8: byte offset 14"},
	} {
		got, err := parseCVELines([]byte(tc.input))
		var ue *usageError
		if !errors.As(err, &ue) || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %q, %v; want a usage error with %q", name, got, err, tc.want)
		}
	}
}
