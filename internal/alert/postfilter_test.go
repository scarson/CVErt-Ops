// ABOUTME: Unit test of cveSummary as a post-filter target: dsl.ApplyPostFilters with cveSummary candidates.
// ABOUTME: Checks that a filter reaches the description and, when it names cve_id, the CVE ID.
package alert

import (
	"regexp"
	"testing"

	"github.com/scarson/cvert-ops/internal/alert/dsl"
)

func TestApplyPostFilters_RegexMatch(t *testing.T) {
	t.Parallel()
	candidates := []cveSummary{
		{CVEID: "CVE-1", Description: "apache http server vulnerability"},
		{CVEID: "CVE-2", Description: "windows kernel flaw"},
		{CVEID: "CVE-3", Description: "apache tomcat rce"},
	}
	filters := []dsl.PostFilter{
		{Negate: false, Pattern: regexp.MustCompile("apache")},
	}
	result := dsl.ApplyPostFilters(candidates, filters, dsl.LogicAnd)
	if len(result) != 2 {
		t.Fatalf("want 2 matches for 'apache', got %d", len(result))
	}
	for _, r := range result {
		if r.CVEID == "CVE-2" {
			t.Fatal("CVE-2 should not match 'apache'")
		}
	}

	// A filter on cve_id matches the CVE ID, not the description.
	byID := dsl.ApplyPostFilters(candidates, []dsl.PostFilter{
		{Field: "cve_id", Pattern: regexp.MustCompile("^CVE-2$")},
	}, dsl.LogicAnd)
	if len(byID) != 1 || byID[0].CVEID != "CVE-2" {
		t.Fatalf("cve_id filter kept %+v, want CVE-2 alone", byID)
	}
}
