// ABOUTME: CVESnapshot is the alert delivery payload for one CVE match, shared by the evaluator and the dispatcher.
// ABOUTME: NewCVESnapshot builds it from nullable CVE columns, setting each optional field only when its column is non-null.
package store

import "database/sql"

// CVESnapshot is the alert delivery payload for a single CVE match.
type CVESnapshot struct {
	CVEID       string   `json:"cve_id"`
	Severity    *string  `json:"severity,omitempty"`
	CVSSV3Score *float64 `json:"cvss_v3_score,omitempty"`
	CVSSV4Score *float64 `json:"cvss_v4_score,omitempty"`
	EPSSScore   *float64 `json:"epss_score,omitempty"`
	Description string   `json:"description_primary,omitempty"`

	ExploitAvail bool `json:"exploit_available"`
	InCISAKEV    bool `json:"in_cisa_kev"`
}

// NewCVESnapshot builds the delivery payload for cveID. A null severity or score leaves
// its field nil, so its key is absent from the JSON; a non-null zero score is kept.
func NewCVESnapshot(
	cveID string,
	severity sql.NullString,
	cvssV3, cvssV4, epss sql.NullFloat64,
	description string,
	exploitAvailable, inCISAKEV bool,
) CVESnapshot {
	snap := CVESnapshot{
		CVEID:        cveID,
		Description:  description,
		ExploitAvail: exploitAvailable,
		InCISAKEV:    inCISAKEV,
	}
	if severity.Valid {
		snap.Severity = &severity.String
	}
	if cvssV3.Valid {
		snap.CVSSV3Score = &cvssV3.Float64
	}
	if cvssV4.Valid {
		snap.CVSSV4Score = &cvssV4.Float64
	}
	if epss.Valid {
		snap.EPSSScore = &epss.Float64
	}
	return snap
}
