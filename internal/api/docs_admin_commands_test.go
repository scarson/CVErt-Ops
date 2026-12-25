// ABOUTME: Sends the curl commands of docs/deployment for admin endpoints to a server, signed in as they say.
// ABOUTME: A command with authentication the server refuses, or a path it does not have, fails the test.
package api

import (
	"context"
	"io"
	"io/fs"
	"net/http"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/google/uuid"
)

var (
	docsCurlURL    = regexp.MustCompile(`https://[^/\s"]+(/api/v1/admin/[^\s"]*)`)
	docsCurlHeader = regexp.MustCompile(`-H "([^":]+): ([^"]*)"`)
	docsCurlCookie = regexp.MustCompile(`-b "([^"]*)"`)
	docsCurlMethod = regexp.MustCompile(`-X ([A-Z]+)`)
)

// docsAdminCommands returns the curl commands for admin endpoints in docs/deployment, each
// on one line, by the file and command.
func docsAdminCommands(t *testing.T) map[string]string {
	t.Helper()
	docs := os.DirFS("../../docs/deployment")
	commands := map[string]string{}
	err := fs.WalkDir(docs, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".md") {
			return err
		}
		text, err := fs.ReadFile(docs, path)
		if err != nil {
			return err
		}
		// A Windows checkout can end lines with CRLF; the join below looks for a backslash and LF.
		lines := strings.ReplaceAll(string(text), "\r\n", "\n")
		for line := range strings.Lines(strings.ReplaceAll(lines, "\\\n", " ")) {
			if command := strings.TrimSpace(line); strings.HasPrefix(command, "curl ") && strings.Contains(command, "/admin/") {
				commands[path+": "+command] = command
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("read docs/deployment: %v", err)
	}
	return commands
}

func TestDocsAdminCommandsWork(t *testing.T) {
	t.Parallel()
	a := newFeedAdmin(t)
	commands := docsAdminCommands(t)
	if len(commands) < 10 {
		t.Fatalf("found %d admin commands in docs/deployment, want at least 10", len(commands))
	}
	fill := strings.NewReplacer("$ACCESS_TOKEN", a.token, "{feed_name}", "nvd", "{delivery_id}", uuid.NewString())
	for name, command := range commands {
		target := docsCurlURL.FindStringSubmatchIndex(command)
		if target == nil {
			t.Errorf("%s: no admin URL found", name)
			continue
		}
		// The shell ends a command at an unquoted "&".
		if strings.Contains(command[target[2]:target[3]], "&") && command[target[0]-1] != '"' {
			t.Errorf("%s: the URL has an & and no quotes", name)
		}
		method := http.MethodGet
		if m := docsCurlMethod.FindStringSubmatch(command); m != nil {
			method = m[1]
		}
		req, err := http.NewRequestWithContext(context.Background(), method, a.ts.URL+fill.Replace(command[target[2]:target[3]]), nil)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for _, h := range docsCurlHeader.FindAllStringSubmatch(command, -1) {
			req.Header.Set(h[1], fill.Replace(h[2]))
		}
		if c := docsCurlCookie.FindStringSubmatch(command); c != nil {
			req.Header.Set("Cookie", fill.Replace(c[1]))
		}
		resp, err := a.ts.Client().Do(req) //nolint:gosec // G704 false positive: the test server's URL
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close() //nolint:errcheck,gosec // G104
		// A single delivery's retry answers 404 for the ID made up here.
		missing := resp.StatusCode == http.StatusNotFound && strings.Contains(command, "{delivery_id}")
		// The doctor answers 503 with its report when a check fails, as some do for a test server.
		report := resp.StatusCode == http.StatusServiceUnavailable && strings.HasPrefix(string(body), `{"checks":`)
		if resp.StatusCode >= 300 && !missing && !report {
			t.Errorf("%s: got %d %s", name, resp.StatusCode, body)
		}
	}
}
