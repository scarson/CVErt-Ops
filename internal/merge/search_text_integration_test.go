// ABOUTME: Integration tests of CVEs with more text than a tsvector can hold.
// ABOUTME: Such a CVE must merge, stay findable by its ID, names and first words, and get the same document from an index rebuild.
package merge_test

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/scarson/cvert-ops/internal/feed"
	logpkg "github.com/scarson/cvert-ops/internal/log"
	"github.com/scarson/cvert-ops/internal/merge"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// distinctWords returns at least size bytes of distinct words. Each has 20 letters, first
// or second, and is followed by sep and a space in turn.
func distinctWords(size int, first, second rune, sep string) string {
	var b strings.Builder
	for i := 0; b.Len() < size; i++ {
		for bit := range 20 {
			if i>>bit&1 == 0 {
				b.WriteRune(first)
			} else {
				b.WriteRune(second)
			}
		}
		if i%2 == 0 {
			b.WriteString(sep)
		} else {
			b.WriteByte(' ')
		}
	}
	return b.String()
}

// mustFind reports an error unless a search for word finds cveID exactly when want is true.
func mustFind(t *testing.T, s *testutil.TestDB, cveID, word string, want bool) {
	t.Helper()
	var found bool
	if err := s.DB().QueryRowContext(context.Background(),
		"SELECT fts_document @@ websearch_to_tsquery('english', $2) FROM cve_search_index WHERE cve_id = $1",
		cveID, word).Scan(&found); err != nil {
		t.Fatalf("search %s for %q: %v", cveID, word, err)
	}
	if found != want {
		t.Errorf("a search for %q finds %s: %v, want %v", word, cveID, found, want)
	}
}

// The test replaces the default logger, so it does not run in parallel.
func TestIngest_MoreTextThanASearchDocumentHolds(t *testing.T) {
	logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)
	s := testutil.NewTestDB(t)
	ctx := logpkg.Enrich(context.Background(), "request_id", t.Name())

	longNames := make([]feed.AffectedPackage, 0, 3001)
	for i := range 3000 {
		longNames = append(longNames, feed.AffectedPackage{Ecosystem: "npm", PackageName: fmt.Sprintf("%0600x", i)})
	}
	manyCWEs := make([]string, 6000)
	for i := range manyCWEs {
		manyCWEs[i] = fmt.Sprintf("CWE-%0240d", i)
	}
	webmin := feed.AffectedPackage{Ecosystem: "npm", PackageName: "aaawebmin"}

	for _, tc := range []struct {
		cveID       string
		description string
		cwes        []string
		packages    []feed.AffectedPackage
		foundLast   bool // whether the description's last word is found
	}{
		{"CVE-2026-30301", "firstword " + distinctWords(3_000_000, 'q', 'z', " ") + "lastword", []string{"CWE-79"}, []feed.AffectedPackage{webmin}, false},
		// The parser gives a hyphenated word and each of its parts, and lower case Ⱥ and Ⱦ
		// take a byte more: the text whose document is longest for its size.
		{"CVE-2026-30302", "firstword " + distinctWords(3_000_000, 'Ⱥ', 'Ⱦ', "-") + "lastword", []string{"CWE-79"}, []feed.AffectedPackage{webmin}, false},
		{"CVE-2026-30303", "firstword and lastword", []string{"CWE-79"}, append(longNames, webmin), true},
		{"CVE-2026-30304", "firstword and lastword", append(manyCWEs, "CWE-0"), []feed.AffectedPackage{webmin}, true},
	} {
		if err := merge.Ingest(ctx, s.Store, feed.CanonicalPatch{
			CVEID: tc.cveID, SourceID: "OSV-" + tc.cveID, DescriptionPrimary: &tc.description, CWEIDs: tc.cwes, AffectedPackages: tc.packages,
		}, "osv"); err != nil {
			t.Errorf("Ingest %s: %v", tc.cveID, err)
			continue
		}
		if len(tc.packages) == 1 {
			mustFind(t, s, tc.cveID, "aaawebmin", true)
		} else { // names are taken in order, so the first is found
			mustFind(t, s, tc.cveID, tc.packages[0].PackageName, true)
		}
		mustFind(t, s, tc.cveID, tc.cveID, true)
		mustFind(t, s, tc.cveID, "firstword", true)
		mustFind(t, s, tc.cveID, "lastword", tc.foundLast)
		if n := len(logs.JSONRecords(t, "cve_id", tc.cveID)); n != 1 {
			t.Errorf("logged %d records about %s, want one warning", n, tc.cveID)
		}
		var stored string
		if err := s.DB().QueryRowContext(ctx, "SELECT description_primary FROM cves WHERE cve_id = $1", tc.cveID).Scan(&stored); err != nil {
			t.Fatalf("read description: %v", err)
		}
		if stored != tc.description {
			t.Errorf("%s: stored a description of %d bytes, want the %d bytes sent", tc.cveID, len(stored), len(tc.description))
		}

		merged := readFTSDocument(t, s, tc.cveID)
		if _, err := s.DB().ExecContext(ctx, "DELETE FROM cve_search_index WHERE cve_id = $1", tc.cveID); err != nil {
			t.Fatalf("delete index row: %v", err)
		}
		if _, err := rebuildSearchIndex(ctx, s, 10); err != nil {
			t.Fatalf("RebuildSearchIndex: %v", err)
		}
		if readFTSDocument(t, s, tc.cveID) != merged {
			t.Errorf("%s: the rebuilt document differs from the merge's", tc.cveID)
		}
	}
}
