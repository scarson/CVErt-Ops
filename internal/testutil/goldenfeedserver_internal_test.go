// ABOUTME: Tests that the golden feed server constructors fail, rather than serve nothing,
// ABOUTME: when a feed's fixtures are missing or incomplete, using a temporary project root.
package testutil

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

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
