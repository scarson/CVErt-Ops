// ABOUTME: Tests for CVESnapshot, the alert delivery payload for one CVE match.
// ABOUTME: Pins the exact JSON that NewCVESnapshot's output marshals to for null, zero and set fields.
package store_test

import (
	"database/sql"
	"encoding/json"
	"testing"

	"github.com/scarson/cvert-ops/internal/store"
)

func TestCVESnapshot_JSON(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name             string
		cveID            string
		severity         sql.NullString
		cvssV3           sql.NullFloat64
		cvssV4           sql.NullFloat64
		epss             sql.NullFloat64
		description      string
		exploitAvailable bool
		inCISAKEV        bool
		want             string
	}{
		{
			name:             "all fields set",
			cveID:            "CVE-2024-0001",
			severity:         sql.NullString{String: "CRITICAL", Valid: true},
			cvssV3:           sql.NullFloat64{Float64: 9.8, Valid: true},
			cvssV4:           sql.NullFloat64{Float64: 9.3, Valid: true},
			epss:             sql.NullFloat64{Float64: 0.97, Valid: true},
			description:      "Remote code execution in example",
			exploitAvailable: true,
			inCISAKEV:        true,
			want: `{"cve_id":"CVE-2024-0001","severity":"CRITICAL","cvss_v3_score":9.8,"cvss_v4_score":9.3,` +
				`"epss_score":0.97,"description_primary":"Remote code execution in example",` +
				`"exploit_available":true,"in_cisa_kev":true}`,
		},
		{
			name:             "null severity and null scores omit their keys",
			cveID:            "CVE-2024-0002",
			description:      "Described but unscored",
			exploitAvailable: true,
			inCISAKEV:        true,
			want: `{"cve_id":"CVE-2024-0002","description_primary":"Described but unscored",` +
				`"exploit_available":true,"in_cisa_kev":true}`,
		},
		{
			name:        "valid zero scores keep their keys",
			cveID:       "CVE-2024-0003",
			severity:    sql.NullString{String: "NONE", Valid: true},
			cvssV3:      sql.NullFloat64{Float64: 0, Valid: true},
			cvssV4:      sql.NullFloat64{Float64: 0, Valid: true},
			epss:        sql.NullFloat64{Float64: 0, Valid: true},
			description: "Scored zero",
			want: `{"cve_id":"CVE-2024-0003","severity":"NONE","cvss_v3_score":0,"cvss_v4_score":0,` +
				`"epss_score":0,"description_primary":"Scored zero","exploit_available":false,"in_cisa_kev":false}`,
		},
		{
			name:             "empty description omits its key",
			cveID:            "CVE-2024-0004",
			severity:         sql.NullString{String: "HIGH", Valid: true},
			cvssV3:           sql.NullFloat64{Float64: 7.5, Valid: true},
			exploitAvailable: true,
			want: `{"cve_id":"CVE-2024-0004","severity":"HIGH","cvss_v3_score":7.5,` +
				`"exploit_available":true,"in_cisa_kev":false}`,
		},
		{
			name:        "both booleans false keep their keys",
			cveID:       "CVE-2024-0005",
			severity:    sql.NullString{String: "LOW", Valid: true},
			epss:        sql.NullFloat64{Float64: 0.0123, Valid: true},
			description: "Neither exploited nor in KEV",
			want: `{"cve_id":"CVE-2024-0005","severity":"LOW","epss_score":0.0123,` +
				`"description_primary":"Neither exploited nor in KEV","exploit_available":false,"in_cisa_kev":false}`,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			snap := store.NewCVESnapshot(tc.cveID, tc.severity, tc.cvssV3, tc.cvssV4, tc.epss,
				tc.description, tc.exploitAvailable, tc.inCISAKEV)
			got, err := json.Marshal(snap)
			if err != nil {
				t.Fatalf("json.Marshal: %v", err)
			}
			if string(got) != tc.want {
				t.Errorf("json.Marshal(NewCVESnapshot(...))\n got: %s\nwant: %s", got, tc.want)
			}
		})
	}
}
