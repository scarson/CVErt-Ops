// ABOUTME: CVESnapshot is the alert delivery payload for one CVE match, shared by the evaluator and the dispatcher.
// ABOUTME: NewCVESnapshot builds it from nullable CVE columns, setting each optional field only when its column is non-null.
package store

import (
	"database/sql"

	"github.com/scarson/cvert-ops/internal/check"
)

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

	MatchedPackages
}

// MatchedPackages are the packages with a version, on the watchlists of the rule or report,
// that match the CVE: at most maxMatchedPackages of them, those it affects first, and how many
// there are. Both are absent when the CVE matches no item with a version.
type MatchedPackages struct {
	Packages []MatchedPackage `json:"matched_packages,omitempty"`
	Total    int              `json:"matched_packages_total,omitempty"`
}

// maxMatchedPackages is the most packages a payload names for one CVE. A list can hold
// thousands of versions of one package.
const maxMatchedPackages = 10

// MatchedPackage is a package with a version that matches a CVE. Verdict is
// check.VerdictAffected or, with a reason, check.VerdictCannotEvaluate: the CVE names the
// package, and whether it affects the version is not known. FixedVersion is the fix that the
// version check gives, or empty.
type MatchedPackage struct {
	Ecosystem    string       `json:"ecosystem"`
	PackageName  string       `json:"package_name"`
	Version      string       `json:"version"`
	Verdict      string       `json:"verdict"`
	Reason       check.Reason `json:"reason,omitempty"`
	FixedVersion string       `json:"fixed_version,omitempty"`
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
