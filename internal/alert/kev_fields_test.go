// ABOUTME: Integration tests for rules on the CISA KEV fields: the date boundary at 00:00 UTC,
// ABOUTME: CVEs with no KEV dates, and ransomware use and date added on the seeded KEV corpus.
package alert_test

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/scarson/cvert-ops/internal/testutil"
)

// TestKEVFields_DateComparisons checks rules on kev_date_added and kev_due_date
// against a CVE whose dates are stored at 00:00 UTC: gte and eq the same instant
// match, gt does not. A CVE with no KEV dates matches no date comparison, as a
// CVE with no date_published matches none on date_published.
func TestKEVFields_DateComparisons(t *testing.T) {
	t.Parallel()
	tdb := testutil.NewTestDB(t)
	ev := newTestEvaluator(t, tdb)
	ctx := context.Background()
	orgID := createTestOrg(t, tdb.DB())

	const (
		cveKEV   = "CVE-2026-95001" // added 2026-12-01, due 2026-12-22
		cveNoKEV = "CVE-2026-95002" // no KEV dates, no date_published
	)
	added := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	due := time.Date(2026, 12, 22, 0, 0, 0, 0, time.UTC)
	tdb.SeedTestCVE(t, cveKEV, "HIGH", &testutil.SeedCVEOpts{InCisaKev: true, KevDateAdded: &added, KevDueDate: &due})
	tdb.SeedTestCVE(t, cveNoKEV, "HIGH", nil)

	rule := func(field, op, value string) string {
		return `[{"field":"` + field + `","operator":"` + op + `","value":"` + value + `"}]`
	}
	tests := []struct {
		field, op, value string
		want             []string
	}{
		{"kev_date_added", "gte", "2026-12-01T00:00:00Z", []string{cveKEV}},
		{"kev_date_added", "gt", "2026-12-01T00:00:00Z", nil},
		{"kev_date_added", "eq", "2026-12-01T00:00:00Z", []string{cveKEV}},
		{"kev_date_added", "lte", "2026-12-01T00:00:00Z", []string{cveKEV}},
		{"kev_date_added", "lt", "2026-12-01T00:00:00Z", nil},
		{"kev_date_added", "neq", "2026-12-01T00:00:00Z", nil},
		{"kev_date_added", "neq", "2020-01-01T00:00:00Z", []string{cveKEV}},
		{"kev_date_added", "lt", "2030-01-01T00:00:00Z", []string{cveKEV}},
		{"kev_due_date", "gte", "2026-12-22T00:00:00Z", []string{cveKEV}},
		{"kev_due_date", "gt", "2026-12-22T00:00:00Z", nil},
		{"kev_due_date", "lt", "2026-12-23T00:00:00Z", []string{cveKEV}},
		{"kev_due_date", "neq", "2020-01-01T00:00:00Z", []string{cveKEV}},
		// Neither seeded CVE has date_published: no comparison matches a null date.
		{"date_published", "lt", "2030-01-01T00:00:00Z", nil},
		{"date_published", "neq", "2020-01-01T00:00:00Z", nil},
	}
	for _, tt := range tests {
		got := activationMatches(t, ctx, tdb, ev, orgID, "and", rule(tt.field, tt.op, tt.value))
		if !slices.Equal(got, tt.want) {
			t.Errorf("%s %s %s: matched %v, want %v", tt.field, tt.op, tt.value, got, tt.want)
		}
	}
}

// TestKEVFields_SeededCorpus checks rules on the KEV fields against the KEV records
// of the seeded corpus: the ransomware rule matches exactly the five records with
// known ransomware campaign use, and kev_date_added matches the stored calendar date.
func TestKEVFields_SeededCorpus(t *testing.T) {
	// Not parallel: the NVD golden fixtures set an environment variable.
	tdb := testutil.NewTestDB(t)
	testutil.SeedCorpus(t, tdb)
	ev := newTestEvaluator(t, tdb)
	ctx := context.Background()
	orgID := createTestOrg(t, tdb.DB())

	tests := []struct {
		name, conditions string
		want             []string // sorted by CVE ID text
	}{
		{
			"KEV with ransomware use",
			`[{"field":"in_cisa_kev","operator":"eq","value":true},{"field":"kev_ransomware_use","operator":"eq","value":true}]`,
			[]string{"CVE-2017-5638", "CVE-2018-7600", "CVE-2021-44228", "CVE-2024-23897", "CVE-2024-27198"},
		},
		{
			"KEV without ransomware use",
			`[{"field":"in_cisa_kev","operator":"eq","value":true},{"field":"kev_ransomware_use","operator":"eq","value":false}]`,
			[]string{"CVE-2022-46169", "CVE-2023-23752", "CVE-2025-14174", "CVE-2026-21510", "CVE-2026-3909"},
		},
		{
			"added on 2021-11-03",
			`[{"field":"kev_date_added","operator":"eq","value":"2021-11-03T00:00:00Z"}]`,
			[]string{"CVE-2017-5638", "CVE-2018-7600"},
		},
	}
	for _, tt := range tests {
		got := activationMatches(t, ctx, tdb, ev, orgID, "and", tt.conditions)
		if !slices.Equal(got, tt.want) {
			t.Errorf("%s: matched %v, want %v", tt.name, got, tt.want)
		}
	}
}
