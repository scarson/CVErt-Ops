// ABOUTME: Tests the decision to use or drop a CVE's Red Hat enrichment from the state of its Red Hat
// ABOUTME: cve_sources rows: dropped only when every row is withdrawn, as the merge leaves such rows out.
package fixstatus

import (
	"reflect"
	"slices"
	"testing"

	"github.com/scarson/cvert-ops/internal/feed"
)

func TestLiveRedHatEnrichment(t *testing.T) {
	t.Parallel()
	enrichment := []byte(`{"affected_release":[]}`)
	live := osvPatch(t, feed.CanonicalPatch{CVEID: testCVE, SourceID: testCVE})
	withdrawn := osvPatch(t, feed.CanonicalPatch{CVEID: testCVE, SourceID: testCVE, IsWithdrawn: true})
	unreadable := SourceRow{SourceID: testCVE, NormalizedJSON: []byte(`{not json`)}
	empty := SourceRow{SourceID: "CVE-2026-9999", NormalizedJSON: nil}
	nullRow := SourceRow{SourceID: "CVE-2026-9998", NormalizedJSON: []byte(`null`)}

	tests := []struct {
		name           string
		rows           []SourceRow
		enrichment     []byte
		want           []byte
		wantUnreadable []string
	}{
		{"no Red Hat source row keeps the enrichment", nil, enrichment, enrichment, []string{}},
		{"a live row keeps the enrichment", []SourceRow{live}, enrichment, enrichment, []string{}},
		{"a withdrawn row drops the enrichment", []SourceRow{withdrawn}, enrichment, nil, []string{}},
		{"one live row among withdrawn rows keeps the enrichment", []SourceRow{withdrawn, live}, enrichment, enrichment, []string{}},
		// A row that cannot be read is not known to be withdrawn, and is reported.
		{"an unreadable row keeps the enrichment and is reported", []SourceRow{withdrawn, unreadable}, enrichment, enrichment, []string{testCVE}},
		{"unreadable rows are reported sorted, once each", []SourceRow{unreadable, empty, unreadable, live}, enrichment, enrichment,
			[]string{"CVE-2026-1234", "CVE-2026-9999"}},
		// JSON null is not a patch, so the row is unreadable and not known to be withdrawn.
		{"a null row keeps the enrichment and is reported", []SourceRow{withdrawn, nullRow}, enrichment, enrichment, []string{"CVE-2026-9998"}},
		{"no enrichment stays none", []SourceRow{live}, nil, nil, []string{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, unreadableIDs := liveRedHatEnrichment(tt.rows, tt.enrichment)
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("enrichment = %s, want %s", got, tt.want)
			}
			if !slices.Equal(unreadableIDs, tt.wantUnreadable) || unreadableIDs == nil {
				t.Errorf("unreadable source IDs = %#v, want %#v", unreadableIDs, tt.wantUnreadable)
			}
		})
	}
}
