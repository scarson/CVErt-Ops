// ABOUTME: Tests of cvert's configuration: each configuration error exits 2 and sends nothing, the key file is trimmed,
// ABOUTME: no flag can carry the key, the version and user agent, and that only main touches the process's state.
package main

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

func TestConfigurationErrorsExitTwoAndSendNothing(t *testing.T) {
	srv := unusedServer(t)
	dir := t.TempDir()
	noCert := filepath.Join(dir, "empty.pem")
	if err := os.WriteFile(noCert, []byte("not a certificate\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	badKeyFile := filepath.Join(dir, "bad-key")
	if err := os.WriteFile(badKeyFile, []byte("cvo_not-a-key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(dir, "key")
	if err := os.WriteFile(keyFile, []byte(testKey+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		env  []string
		args []string
		want string
	}{
		{"no URL", []string{"CVERT_API_KEY=" + testKey}, nil, "CVERT_URL"},
		{"both key settings", []string{"CVERT_URL=" + srv.URL, "CVERT_API_KEY=" + testKey, "CVERT_API_KEY_FILE=" + keyFile}, nil, "not both"},
		{"neither key setting", []string{"CVERT_URL=" + srv.URL}, nil, "CVERT_API_KEY"},
		{"malformed key", []string{"CVERT_URL=" + srv.URL, "CVERT_API_KEY=cvo_1234"}, nil, "CVERT_API_KEY holds a malformed API key"},
		{"malformed key in the key file", []string{"CVERT_URL=" + srv.URL, "CVERT_API_KEY_FILE=" + badKeyFile}, nil, "CVERT_API_KEY_FILE holds a malformed API key"},
		{"unreadable key file", []string{"CVERT_URL=" + srv.URL, "CVERT_API_KEY_FILE=" + filepath.Join(dir, "missing")}, nil, "CVERT_API_KEY_FILE"},
		{"plain http to a named host", []string{"CVERT_URL=http://cvert.example.internal", "CVERT_API_KEY=" + testKey}, nil, "loopback"},
		{"plain http to localhost", []string{"CVERT_URL=http://localhost:8080", "CVERT_API_KEY=" + testKey}, nil, "loopback"},
		{"URL with userinfo", []string{"CVERT_URL=https://user@cvert.example.internal", "CVERT_API_KEY=" + testKey}, nil, "userinfo"},
		{"unreadable CA file", []string{"CVERT_URL=" + srv.URL, "CVERT_API_KEY=" + testKey, "CVERT_CA_FILE=" + filepath.Join(dir, "missing.pem")}, nil, "CA file"},
		{"CA file with no certificate", []string{"CVERT_URL=" + srv.URL, "CVERT_API_KEY=" + testKey, "CVERT_CA_FILE=" + noCert}, nil, "no PEM certificate"},
		{"negative --max-wait", []string{"CVERT_URL=" + srv.URL, "CVERT_API_KEY=" + testKey}, []string{"--max-wait", "-1s"}, "--max-wait"},
		{"unknown --output", []string{"CVERT_URL=" + srv.URL, "CVERT_API_KEY=" + testKey}, []string{"--output", "yaml"}, "--output"},
		{"unknown flag", []string{"CVERT_URL=" + srv.URL, "CVERT_API_KEY=" + testKey}, []string{"--colour"}, "colour"},
		{"empty --url over CVERT_URL", []string{"CVERT_URL=" + srv.URL, "CVERT_API_KEY=" + testKey}, []string{"--url="}, "--url"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := runWith(t, testKey, tc.env, "", append([]string{"whoami"}, tc.args...)...)
			if res.code != exitUsage {
				t.Errorf("exit %d, want %d; stderr:\n%s", res.code, exitUsage, res.stderr)
			}
			if res.stdout != "" {
				t.Errorf("stdout = %q, want nothing", res.stdout)
			}
			if !strings.HasPrefix(res.stderr, "cvert: ") || !strings.Contains(res.stderr, tc.want) {
				t.Errorf("stderr = %q, want a cvert: line that names %q", res.stderr, tc.want)
			}
		})
	}
	if n := len(srv.recorded()); n != 0 {
		t.Errorf("the server received %d requests, want none", n)
	}
}

func TestKeyFileContentIsTrimmedAndURLFlagIsUsed(t *testing.T) {
	srv := newAPIServer(t, func(w http.ResponseWriter, _ *http.Request, _ string) { writeJSON(w, 200, whoamiBody) })
	keyFile := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(keyFile, []byte("  "+testKey+"\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	res := runWith(t, testKey, []string{"CVERT_API_KEY_FILE=" + keyFile}, "", "--url", srv.URL, "whoami")
	if res.code != exitOK {
		t.Fatalf("exit %d; stderr:\n%s", res.code, res.stderr)
	}
	reqs := srv.recorded()
	if len(reqs) != 1 || reqs[0].auth != "Bearer "+testKey || reqs[0].path != "/api/v1/whoami" {
		t.Errorf("requests = %+v, want one GET /api/v1/whoami with the trimmed key", reqs)
	}
}

func TestNoFlagNameContainsKey(t *testing.T) {
	root := newInvocation(nil, strings.NewReader("")).rootCommand()
	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		for _, set := range []*pflag.FlagSet{c.Flags(), c.PersistentFlags(), c.InheritedFlags()} {
			set.VisitAll(func(f *pflag.Flag) {
				if strings.Contains(strings.ToLower(f.Name), "key") {
					t.Errorf("%s has the flag --%s, whose name says it carries the key", c.CommandPath(), f.Name)
				}
			})
		}
		for _, sub := range c.Commands() {
			walk(sub)
		}
	}
	walk(root)
	if len(root.Commands()) == 0 {
		t.Fatal("the command tree has no subcommand")
	}
}

func TestVersionAndUserAgent(t *testing.T) {
	saved := version
	version = "1.2.3-test"
	t.Cleanup(func() { version = saved })

	res := runWith(t, "", nil, "", "--version")
	if res.code != exitOK || res.stdout != "cvert 1.2.3-test\n" {
		t.Errorf("--version: exit %d, stdout %q; want 0 and \"cvert 1.2.3-test\\n\"", res.code, res.stdout)
	}

	srv := newAPIServer(t, func(w http.ResponseWriter, _ *http.Request, _ string) { writeJSON(w, 200, whoamiBody) })
	if res := runCLI(t, srv.URL, "", "whoami"); res.code != exitOK {
		t.Fatalf("whoami: exit %d; stderr:\n%s", res.code, res.stderr)
	}
	if reqs := srv.recorded(); len(reqs) != 1 || reqs[0].userAgent != "cvert/1.2.3-test" {
		t.Errorf("requests = %+v, want one with User-Agent cvert/1.2.3-test", reqs)
	}
}

func TestBuildVersionFallsBackToBuildInfo(t *testing.T) {
	saved := version
	version = ""
	t.Cleanup(func() { version = saved })
	if v := buildVersion(); v == "" {
		t.Error("buildVersion() is empty, want the build's recorded version or dev")
	}
}

// TestOnlyMainTouchesProcessState reads the package's non-test files: only
// main.go may use the process's arguments, environment, streams or exit.
func TestOnlyMainTouchesProcessState(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	denied := []string{"os.Args", "os.Getenv", "os.LookupEnv", "os.Environ", "os.Stdin", "os.Stdout", "os.Stderr", "os.Exit"}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") || f == "main.go" {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range denied {
			if strings.Contains(string(src), d) {
				t.Errorf("%s uses %s; only main.go may", f, d)
			}
		}
	}
}
