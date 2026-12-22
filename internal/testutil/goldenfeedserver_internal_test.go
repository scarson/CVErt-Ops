// ABOUTME: Tests that the golden feed server constructors fail, rather than serve nothing,
// ABOUTME: when a feed's fixtures are missing or incomplete, using a temporary project root.
package testutil

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/scarson/cvert-ops/internal/feed"
)

// refusedGet sends one request the MITRE server has no fixture for.
func refusedGet(t *testing.T, srv *GoldenFeedServer) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL+"/not-the-archive", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
}

// TestFetchGoldenChecked_FailsAFetchThatMadeARefusedRequest covers what a seed
// relies on: an adapter that skips a 404 (Red Hat's details) still returns
// patches and no error, and only the server's record shows the gap.
func TestFetchGoldenChecked_FailsAFetchThatMadeARefusedRequest(t *testing.T) {
	t.Parallel()
	errFetch := errors.New("adapter failed")
	for _, tt := range []struct {
		name     string
		fetchErr error
	}{
		{"fetch succeeded", nil},
		{"fetch failed", errFetch},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			srv, err := NewMITREGoldenServer()
			if err != nil {
				t.Fatal(err)
			}
			defer srv.Close()

			patches, err := fetchGoldenChecked(srv, func() ([]feed.CanonicalPatch, error) {
				refusedGet(t, srv)
				return []feed.CanonicalPatch{{CVEID: "CVE-2026-0001"}}, tt.fetchErr
			})
			if err == nil || !strings.Contains(err.Error(), "GET /not-the-archive: no fixture") {
				t.Errorf("error %v, want it to name the refused request", err)
			}
			if tt.fetchErr != nil && !errors.Is(err, tt.fetchErr) {
				t.Errorf("error %v, want it to keep the adapter's error", err)
			}
			if patches != nil {
				t.Errorf("patches %v, want none from a fetch that made a refused request", patches)
			}
		})
	}
}

func TestFetchGoldenChecked_ReturnsPatchesOfACleanFetch(t *testing.T) {
	t.Parallel()
	srv, err := NewMITREGoldenServer()
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	want := []feed.CanonicalPatch{{CVEID: "CVE-2026-0001"}}
	patches, err := fetchGoldenChecked(srv, func() ([]feed.CanonicalPatch, error) { return want, nil })
	if err != nil || len(patches) != 1 || patches[0].CVEID != "CVE-2026-0001" {
		t.Errorf("fetchGoldenChecked = %v, %v; want the fetch's patches and no error", patches, err)
	}
}

// TestRedHatGoldenServer_RefusesAMalformedIDEvenWithAFixture isolates the ID
// pattern: the malformed name has a detail file, so only the pattern refuses it.
func TestRedHatGoldenServer_RefusesAMalformedIDEvenWithAFixture(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	writeFixture(t, root, "redhat", "list.json", "[]")
	writeFixture(t, root, "redhat", "detail/CVE-2026-1.json", "{}")
	writeFixture(t, root, "redhat", "changes.csv", "")
	srv, err := newRedHatGoldenServer(root)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL+redhatBasePath+"cve/CVE-2026-1.json", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("status %d, want 404 for an ID outside CVE-YYYY-NNNN", resp.StatusCode)
	}
	if err := srv.Unexpected(); err == nil || !strings.Contains(err.Error(), "cve/CVE-2026-1.json: no fixture") {
		t.Errorf("Unexpected() = %v, want it to record the malformed ID", err)
	}
}

// writeFixture writes one file under root's golden directory for feedName.
func writeFixture(t *testing.T, root, feedName, rel, content string) {
	t.Helper()
	path := filepath.Join(root, "internal", "feed", feedName, "testdata", "golden", rel)
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestGoldenFeedServerConstructors_FailOnMissingFixtures(t *testing.T) {
	t.Parallel()
	constructors := map[string]func(string) (*GoldenFeedServer, error){
		"nvd":    newNVDGoldenServer,
		"mitre":  newMITREGoldenServer,
		"msrc":   newMSRCGoldenServer,
		"redhat": newRedHatGoldenServer,
	}
	tests := []struct {
		name  string
		feed  string
		setup func(t *testing.T, root string)
		want  string
	}{
		{"nvd directory missing", "nvd", func(*testing.T, string) {}, "nvd"},
		{"nvd has no pages", "nvd", func(t *testing.T, root string) { writeFixture(t, root, "nvd", "README.txt", "x") }, "no .json pages"},
		{"mitre archive missing", "mitre", func(*testing.T, string) {}, "mitre"},
		{"msrc changes.csv missing", "msrc", func(*testing.T, string) {}, "changes.csv"},
		{"msrc has no csaf files", "msrc", func(t *testing.T, root string) {
			writeFixture(t, root, "msrc", "changes.csv", `"2026/msrc_cve-2026-1.json","2026-01-01T00:00:00Z"`+"\n")
			writeFixture(t, root, "msrc", "csaf/README.txt", "x")
		}, "no CSAF files"},
		{"msrc listed path has no csaf file", "msrc", func(t *testing.T, root string) {
			writeFixture(t, root, "msrc", "changes.csv", `"2026/msrc_cve-2026-1.json","2026-01-01T00:00:00Z"`+"\n")
			writeFixture(t, root, "msrc", "csaf/msrc_cve-2026-2.json", "{}")
		}, "2026/msrc_cve-2026-1.json"},
		{"redhat list missing", "redhat", func(t *testing.T, root string) { writeFixture(t, root, "redhat", "detail/CVE-2026-0001.json", "{}") }, "list.json"},
		{"redhat detail directory missing", "redhat", func(t *testing.T, root string) { writeFixture(t, root, "redhat", "list.json", "[]") }, "detail"},
		{"redhat changes.csv missing", "redhat", func(t *testing.T, root string) {
			writeFixture(t, root, "redhat", "list.json", "[]")
			writeFixture(t, root, "redhat", "detail/CVE-2026-0001.json", "{}")
		}, "changes.csv"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			tt.setup(t, root)
			srv, err := constructors[tt.feed](root)
			if err == nil {
				srv.Close()
				t.Fatalf("constructor succeeded, want an error mentioning %q", tt.want)
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error %q, want it to mention %q", err, tt.want)
			}
		})
	}
}
