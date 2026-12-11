// ABOUTME: Tests the decision to use or drop a CVE's Red Hat enrichment from the state of its Red Hat
// ABOUTME: cve_sources rows: dropped only when every row is withdrawn, as the merge leaves such rows out.
package fixstatus

import (
	"reflect"
	"testing"

	"github.com/scarson/cvert-ops/internal/feed"
)

func TestLiveRedHatEnrichment(t *testing.T) {
	t.Parallel()
	enrichment := []byte(`{"affected_release":[]}`)
	live := osvPatch(t, feed.CanonicalPatch{CVEID: testCVE, SourceID: testCVE})
	withdrawn := osvPatch(t, feed.CanonicalPatch{CVEID: testCVE, SourceID: testCVE, IsWithdrawn: true})
	unreadable := SourceRow{SourceID: testCVE, NormalizedJSON: []byte(`{not json`)}

	tests := []struct {
		name       string
		rows       []SourceRow
		enrichment []byte
		want       []byte
	}{
		{"no Red Hat source row keeps the enrichment", nil, enrichment, enrichment},
		{"a live row keeps the enrichment", []SourceRow{live}, enrichment, enrichment},
		{"a withdrawn row drops the enrichment", []SourceRow{withdrawn}, enrichment, nil},
		{"one live row among withdrawn rows keeps the enrichment", []SourceRow{withdrawn, live}, enrichment, enrichment},
		// A row that cannot be read is not known to be withdrawn.
		{"an unreadable row keeps the enrichment", []SourceRow{withdrawn, unreadable}, enrichment, enrichment},
		{"no enrichment stays none", []SourceRow{live}, nil, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := LiveRedHatEnrichment(tt.rows, tt.enrichment); !reflect.DeepEqual(got, tt.want) {
				t.Errorf("LiveRedHatEnrichment = %s, want %s", got, tt.want)
			}
		})
	}
}
