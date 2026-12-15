// ABOUTME: Tests of client construction: URL rules, the key format check, the private CA file and the in-process constructor.
// ABOUTME: Also proves that construction sends nothing and that the key appears in no formatting of a config, client or error.
package apiclient_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/scarson/cvert-ops/internal/apiclient"
)

func TestNewBaseURL(t *testing.T) {
	cases := []struct{ in, want string }{
		{"https://cvert.example", "https://cvert.example/api/v1/"},
		{"https://cvert.example/", "https://cvert.example/api/v1/"},
		{"https://cvert.example/prefix", "https://cvert.example/prefix/api/v1/"},
		{"https://cvert.example/prefix/", "https://cvert.example/prefix/api/v1/"},
		{"https://cvert.example/api/v1", "https://cvert.example/api/v1/"},
		{"https://cvert.example/prefix/api/v1/", "https://cvert.example/prefix/api/v1/"},
		{"https://cvert.example:8443/a%20b", "https://cvert.example:8443/a%20b/api/v1/"},
		{"http://127.0.0.1:8080", "http://127.0.0.1:8080/api/v1/"},
		{"http://[::1]:8080/x", "http://[::1]:8080/x/api/v1/"},
		{"http://127.1.2.3:8080", "http://127.1.2.3:8080/api/v1/"},
		{"https://localhost:8443", "https://localhost:8443/api/v1/"},
		{"HTTPS://CVERT.example", "https://CVERT.example/api/v1/"},
	}
	for _, tc := range cases {
		c, err := apiclient.New(apiclient.Config{URL: tc.in, APIKey: testKey})
		if err != nil {
			t.Errorf("New(%q): %v", tc.in, err)
			continue
		}
		if got := c.BaseURL(); got != tc.want {
			t.Errorf("New(%q).BaseURL() = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestNewRefusesURL(t *testing.T) {
	cases := map[string]string{ //nolint:gosec // G101: test URLs with userinfo the constructor must refuse; no real credential
		"userinfo":            "https://user:pass@cvert.example",
		"user only":           "https://user@cvert.example",
		"query":               "https://cvert.example/?a=b",
		"empty query":         "https://cvert.example/?",
		"fragment":            "https://cvert.example/#top",
		"empty fragment":      "https://cvert.example/#",
		"plain http named":    "http://cvert.example",
		"plain http private":  "http://10.0.0.5:8080",
		"plain http any addr": "http://0.0.0.0:8080",
		"other scheme":        "ftp://cvert.example",
		"no scheme":           "cvert.example",
		"no host":             "https:///api",
		"empty":               "",
		"opaque":              "https:cvert.example",
	}
	for name, in := range cases {
		_, err := apiclient.New(apiclient.Config{URL: in, APIKey: testKey})
		if err == nil {
			t.Errorf("%s: New(%q) succeeded, want an error", name, in)
			continue
		}
		if containsKey(err.Error()) {
			t.Errorf("%s: error repeats the key: %v", name, err)
		}
	}
}

func TestNewRefusesPlainHTTPToLocalhostName(t *testing.T) {
	for _, in := range []string{"http://localhost:8080", "http://LOCALHOST", "http://app.localhost:8080", "http://localhost.:8080"} {
		_, err := apiclient.New(apiclient.Config{URL: in, APIKey: testKey})
		if err == nil {
			t.Errorf("New(%q) succeeded: the name can resolve to an address that is not loopback", in)
			continue
		}
		if !strings.Contains(err.Error(), "127.0.0.1") || !strings.Contains(err.Error(), "https") {
			t.Errorf("New(%q) error %q does not say to use 127.0.0.1 or https", in, err)
		}
	}
}

func TestNewChecksKeyFormat(t *testing.T) {
	bad := map[string]string{
		"empty":             "",
		"no prefix":         testKeyHex,
		"short":             testKey[:len(testKey)-1],
		"long":              testKey + "0",
		"upper-case hex":    "cvo_" + strings.ToUpper(testKeyHex),
		"not hex":           "cvo_" + strings.Repeat("g", 64),
		"surrounding space": " " + testKey,
		"other prefix":      "cvx_" + testKeyHex,
	}
	for name, key := range bad {
		_, err := apiclient.New(apiclient.Config{URL: "https://cvert.example", APIKey: key})
		if err == nil {
			t.Errorf("%s: network constructor accepted the key", name)
		} else if key != "" && strings.Contains(err.Error(), strings.TrimSpace(key)) {
			t.Errorf("%s: network constructor error repeats the key: %v", name, err)
		}
		_, err = apiclient.NewInProcess(roundTripFunc(nil), key, "")
		if err == nil {
			t.Errorf("%s: in-process constructor accepted the key", name)
		} else if key != "" && strings.Contains(err.Error(), strings.TrimSpace(key)) {
			t.Errorf("%s: in-process constructor error repeats the key: %v", name, err)
		}
	}
	if _, err := apiclient.New(apiclient.Config{URL: "https://cvert.example", APIKey: testKey}); err != nil {
		t.Errorf("well-formed key refused: %v", err)
	}
}

func TestNewCAFile(t *testing.T) {
	dir := t.TempDir()

	t.Run("unreadable", func(t *testing.T) {
		_, err := apiclient.New(apiclient.Config{URL: "https://cvert.example", APIKey: testKey, CAFile: filepath.Join(dir, "missing.pem")})
		if err == nil {
			t.Fatal("New accepted a CA file that does not exist")
		}
	})

	t.Run("no certificate", func(t *testing.T) {
		path := filepath.Join(dir, "empty.pem")
		if err := os.WriteFile(path, []byte("not a certificate\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := apiclient.New(apiclient.Config{URL: "https://cvert.example", APIKey: testKey, CAFile: path})
		if err == nil {
			t.Fatal("New accepted a CA file with no certificate")
		}
	})
}

func TestNewInProcessRefusesNilTransport(t *testing.T) {
	if _, err := apiclient.NewInProcess(nil, testKey, "ua"); err == nil {
		t.Fatal("NewInProcess accepted a nil transport")
	}
}

func TestNewInProcessBaseURL(t *testing.T) {
	c := inProcessClient(t, roundTripFunc(nil))
	if want := apiclient.InProcessOrigin + "/api/v1/"; c.BaseURL() != want {
		t.Fatalf("BaseURL() = %q, want %q", c.BaseURL(), want)
	}
}

func TestConstructorsSendNothing(t *testing.T) {
	var calls atomic.Int32
	rt := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls.Add(1)
		return jsonResponse(r, http.StatusOK, whoamiBody), nil
	})
	if _, err := apiclient.NewInProcess(rt, testKey, "ua"); err != nil {
		t.Fatal(err)
	}
	srv := newCountingServer(t)
	if _, err := apiclient.New(apiclient.Config{URL: srv.URL, APIKey: testKey}); err != nil {
		t.Fatal(err)
	}
	if n := calls.Load() + srv.count.Load(); n != 0 {
		t.Fatalf("constructors sent %d requests, want 0", n)
	}
}

func TestKeyAppearsInNoFormatting(t *testing.T) {
	cfg := apiclient.Config{URL: "https://cvert.example", APIKey: testKey, CAFile: "", UserAgent: "ua"}
	c, err := apiclient.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	inproc := inProcessClient(t, roundTripFunc(nil))
	type holder struct {
		Config apiclient.Config
		Client *apiclient.Client
	}
	values := map[string]any{
		"config":         cfg,
		"config pointer": &cfg,
		"client":         c,
		"client value":   *c,
		"in-process":     inproc,
		"holder":         holder{Config: cfg, Client: c},
	}
	for name, v := range values {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X"} {
			if out := fmt.Sprintf(verb, v); containsKey(out) {
				t.Errorf("%s formatted with %s shows the key: %s", name, verb, out)
			}
		}
		raw, err := json.Marshal(v)
		if err != nil {
			t.Errorf("%s: json.Marshal: %v", name, err)
		} else if containsKey(string(raw)) {
			t.Errorf("%s JSON shows the key: %s", name, raw)
		}
	}
	if containsKey(cfg.String()) || containsKey(cfg.GoString()) {
		t.Errorf("Config String or GoString shows the key")
	}
	if containsKey(c.String()) || containsKey(c.GoString()) {
		t.Errorf("Client String or GoString shows the key")
	}
	if !strings.Contains(fmt.Sprint(cfg), "https://cvert.example") {
		t.Errorf("Config formatting dropped the URL: %v", cfg)
	}
}

func TestFakeKeyIsWellFormed(t *testing.T) {
	if len(testKey) != len("cvo_")+64 {
		t.Fatalf("fake key has %d characters, want %d", len(testKey), len("cvo_")+64)
	}
}

func TestContainsKey(t *testing.T) {
	c := inProcessClient(t, roundTripFunc(nil))
	for _, tc := range []struct {
		s    string
		want bool
	}{
		{testKey, true},
		{"lodash-" + testKey + "-fork", true},
		{"pkg/" + testKey, true},
		{testKeyHex, false},
		{testKey[:len(testKey)-1], false},
		{strings.ToUpper(testKey), false},
		{"", false},
	} {
		if got := c.ContainsKey(tc.s); got != tc.want {
			t.Errorf("ContainsKey(%.20q...) = %v, want %v", tc.s, got, tc.want)
		}
	}
}
