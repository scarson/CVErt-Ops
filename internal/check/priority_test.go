// ABOUTME: Tests the exploitation priority tier of an affected advisory and of an item.
// ABOUTME: Covers the four tiers, the EPSS threshold boundary, multi-CVE advisories and non-affected verdicts.
package check

import "testing"

func TestAdvisoryPriority(t *testing.T) {
	t.Parallel()
	kevRansomware := CVEEnrichment{InCISAKEV: true, KEVRansomwareUse: true}
	kev := CVEEnrichment{InCISAKEV: true}
	ransomwareOutsideKEV := CVEEnrichment{KEVRansomwareUse: true}
	tests := []struct {
		name       string
		verdict    string
		cveIDs     []string
		enrichment map[string]CVEEnrichment
		want       *string
	}{
		{
			name:       "KEV with known ransomware use",
			verdict:    VerdictAffected,
			cveIDs:     []string{"CVE-1"},
			enrichment: map[string]CVEEnrichment{"CVE-1": kevRansomware},
			want:       ptr(PriorityKEVRansomware),
		},
		{
			name:       "KEV without ransomware use",
			verdict:    VerdictAffected,
			cveIDs:     []string{"CVE-1"},
			enrichment: map[string]CVEEnrichment{"CVE-1": kev},
			want:       ptr(PriorityKEV),
		},
		{
			name:       "KEV ransomware outranks a high EPSS score",
			verdict:    VerdictAffected,
			cveIDs:     []string{"CVE-1"},
			enrichment: map[string]CVEEnrichment{"CVE-1": {InCISAKEV: true, KEVRansomwareUse: true, EPSSScore: ptr(0.9)}},
			want:       ptr(PriorityKEVRansomware),
		},
		{
			name:       "KEV outranks a high EPSS score",
			verdict:    VerdictAffected,
			cveIDs:     []string{"CVE-1"},
			enrichment: map[string]CVEEnrichment{"CVE-1": {InCISAKEV: true, EPSSScore: ptr(0.9)}},
			want:       ptr(PriorityKEV),
		},
		{
			name:       "EPSS above the threshold",
			verdict:    VerdictAffected,
			cveIDs:     []string{"CVE-1"},
			enrichment: map[string]CVEEnrichment{"CVE-1": {EPSSScore: ptr(0.5)}},
			want:       ptr(PriorityEPSSHigh),
		},
		{
			name:       "EPSS equal to the threshold counts as high",
			verdict:    VerdictAffected,
			cveIDs:     []string{"CVE-1"},
			enrichment: map[string]CVEEnrichment{"CVE-1": {EPSSScore: ptr(0.1)}},
			want:       ptr(PriorityEPSSHigh),
		},
		{
			name:       "EPSS just below the threshold",
			verdict:    VerdictAffected,
			cveIDs:     []string{"CVE-1"},
			enrichment: map[string]CVEEnrichment{"CVE-1": {EPSSScore: ptr(0.0999)}},
			want:       ptr(PriorityOther),
		},
		{
			name:       "no EPSS score",
			verdict:    VerdictAffected,
			cveIDs:     []string{"CVE-1"},
			enrichment: map[string]CVEEnrichment{"CVE-1": {CVSSv3Score: ptr(9.8)}},
			want:       ptr(PriorityOther),
		},
		{
			name:       "CVE IDs with no enrichment rows",
			verdict:    VerdictAffected,
			cveIDs:     []string{"CVE-1", "CVE-2"},
			enrichment: map[string]CVEEnrichment{},
			want:       ptr(PriorityOther),
		},
		{
			name:       "no CVE IDs",
			verdict:    VerdictAffected,
			cveIDs:     []string{},
			enrichment: map[string]CVEEnrichment{"CVE-1": kevRansomware},
			want:       ptr(PriorityOther),
		},
		{
			name:    "one KEV CVE and one ransomware KEV CVE",
			verdict: VerdictAffected,
			cveIDs:  []string{"CVE-1", "CVE-2"},
			enrichment: map[string]CVEEnrichment{
				"CVE-1": kev,
				"CVE-2": kevRansomware,
			},
			want: ptr(PriorityKEVRansomware),
		},
		{
			name:    "ransomware flag outside KEV and KEV on another CVE",
			verdict: VerdictAffected,
			cveIDs:  []string{"CVE-1", "CVE-2"},
			enrichment: map[string]CVEEnrichment{
				"CVE-1": ransomwareOutsideKEV,
				"CVE-2": kev,
			},
			want: ptr(PriorityKEV),
		},
		{
			name:       "ransomware flag outside KEV alone",
			verdict:    VerdictAffected,
			cveIDs:     []string{"CVE-1"},
			enrichment: map[string]CVEEnrichment{"CVE-1": ransomwareOutsideKEV},
			want:       ptr(PriorityOther),
		},
		{
			name:    "highest EPSS across CVEs decides",
			verdict: VerdictAffected,
			cveIDs:  []string{"CVE-1", "CVE-2", "CVE-3"},
			enrichment: map[string]CVEEnrichment{
				"CVE-1": {EPSSScore: ptr(0.01)},
				"CVE-2": {EPSSScore: ptr(0.2)},
				"CVE-3": {},
			},
			want: ptr(PriorityEPSSHigh),
		},
		{
			name:       "cannot_evaluate with KEV ransomware data",
			verdict:    VerdictCannotEvaluate,
			cveIDs:     []string{"CVE-1"},
			enrichment: map[string]CVEEnrichment{"CVE-1": kevRansomware},
			want:       nil,
		},
		{
			name:       "cannot_evaluate with a high EPSS score",
			verdict:    VerdictCannotEvaluate,
			cveIDs:     []string{"CVE-1"},
			enrichment: map[string]CVEEnrichment{"CVE-1": {EPSSScore: ptr(0.9)}},
			want:       nil,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := advisoryPriority(tt.verdict, tt.cveIDs, tt.enrichment, DefaultEPSSThreshold)
			if deref(got) != deref(tt.want) {
				t.Errorf("advisoryPriority = %v, want %v", deref(got), deref(tt.want))
			}
		})
	}
}

func TestAdvisoryPriorityUsesGivenThreshold(t *testing.T) {
	t.Parallel()
	enrichment := map[string]CVEEnrichment{"CVE-1": {EPSSScore: ptr(0.3)}}
	if got := advisoryPriority(VerdictAffected, []string{"CVE-1"}, enrichment, 0.5); deref(got) != PriorityOther {
		t.Errorf("score 0.3 at threshold 0.5 = %v, want %s", deref(got), PriorityOther)
	}
	if got := advisoryPriority(VerdictAffected, []string{"CVE-1"}, enrichment, 0.3); deref(got) != PriorityEPSSHigh {
		t.Errorf("score 0.3 at threshold 0.3 = %v, want %s", deref(got), PriorityEPSSHigh)
	}
}

func TestAdvisoryPriorityReturnsDistinctPointers(t *testing.T) {
	t.Parallel()
	enrichment := map[string]CVEEnrichment{"CVE-1": {InCISAKEV: true}}
	a := advisoryPriority(VerdictAffected, []string{"CVE-1"}, enrichment, DefaultEPSSThreshold)
	b := advisoryPriority(VerdictAffected, []string{"CVE-1"}, enrichment, DefaultEPSSThreshold)
	*a = "changed"
	if *b != PriorityKEV {
		t.Errorf("changing one result changed another: got %q, want %q", *b, PriorityKEV)
	}
}

func TestPriorityRank(t *testing.T) {
	t.Parallel()
	ordered := []*string{
		ptr(PriorityKEVRansomware),
		ptr(PriorityKEV),
		ptr(PriorityEPSSHigh),
		ptr(PriorityOther),
		nil,
	}
	for i, p := range ordered {
		if got := priorityRank(p); got != i {
			t.Errorf("priorityRank(%v) = %d, want %d", deref(p), got, i)
		}
	}
	if got := priorityRank(ptr("unknown")); got != len(priorityOrder) {
		t.Errorf("priorityRank(unknown) = %d, want %d, the rank of no tier", got, len(priorityOrder))
	}
}

func TestItemPriority(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		tiers []*string
		want  *string
	}{
		{name: "no advisories", tiers: nil, want: nil},
		{name: "only nil tiers", tiers: []*string{nil, nil}, want: nil},
		{name: "one tier", tiers: []*string{ptr(PriorityOther)}, want: ptr(PriorityOther)},
		{
			name:  "highest of a mix",
			tiers: []*string{ptr(PriorityOther), ptr(PriorityKEV), ptr(PriorityEPSSHigh)},
			want:  ptr(PriorityKEV),
		},
		{
			name:  "nil entries ignored",
			tiers: []*string{nil, ptr(PriorityEPSSHigh), nil, ptr(PriorityOther)},
			want:  ptr(PriorityEPSSHigh),
		},
		{
			name:  "ransomware is highest",
			tiers: []*string{ptr(PriorityKEV), ptr(PriorityKEVRansomware), ptr(PriorityOther)},
			want:  ptr(PriorityKEVRansomware),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := itemPriority(tt.tiers...)
			if deref(got) != deref(tt.want) {
				t.Errorf("itemPriority = %v, want %v", deref(got), deref(tt.want))
			}
		})
	}
}

func TestItemPriorityReturnsCopy(t *testing.T) {
	t.Parallel()
	tier := ptr(PriorityKEV)
	got := itemPriority(tier)
	*got = "changed"
	if *tier != PriorityKEV {
		t.Errorf("changing the item tier changed the advisory tier: got %q, want %q", *tier, PriorityKEV)
	}
}
