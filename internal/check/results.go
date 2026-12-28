// ABOUTME: The version check response: per-item results, advisories, matched ranges, counts and feed status.
// ABOUTME: JSON field names and enumeration values are design section 11's API contract.
package check

// The item status values.
const (
	StatusAffected        = "affected"
	StatusNotAffected     = "not_affected"
	StatusCannotEvaluate  = "cannot_evaluate"
	StatusUnresolved      = "unresolved"
	StatusNoAdvisoryFound = "no_advisory_found"
	StatusInvalid         = "invalid"
)

// The advisory verdict values. An advisory that does not affect the component is
// counted, not listed, so it has no verdict value.
const (
	VerdictAffected       = "affected"
	VerdictCannotEvaluate = "cannot_evaluate"
)

// The component kinds.
const (
	componentPackage = "package"
	componentProduct = "product"
)

// warningCNAProductNotMapped is the warning on a no_advisory_found CPE item that
// has no CNA name.
const warningCNAProductNotMapped = "cna_product_not_mapped"

// Results is the response to one version check request. PriorityEPSSThreshold
// is the EPSS score at or above which an affected advisory not in CISA KEV is epss_high.
// ExploitData is how fresh the KEV and EPSS data behind the priority tiers is;
// evaluation leaves it zero, and the caller sets it from ExploitDataStatus.
type Results struct {
	DataComplete          bool         `json:"data_complete"`
	Feeds                 []FeedStatus `json:"feeds"`
	PriorityEPSSThreshold float64      `json:"priority_epss_threshold"`
	ExploitData           ExploitData  `json:"exploit_data"`
	Results               []ItemResult `json:"results"`
}

// ItemResult is the answer for one request item. Reason is set only when an
// item-level rule of design section 4.7 gave the status. Priority is the
// highest tier among all the item's affected advisories, listed or not, and
// nil when it has none.
type ItemResult struct {
	Index               int        `json:"index"`
	ID                  *string    `json:"id"`
	Status              string     `json:"status"`
	Reason              *Reason    `json:"reason"`
	Priority            *string    `json:"priority"`
	Component           *Component `json:"component"`
	DataComplete        bool       `json:"data_complete"`
	Counts              Counts     `json:"counts"`
	Advisories          []Advisory `json:"advisories"`
	AdvisoriesTruncated bool       `json:"advisories_truncated"`
	Warnings            []string   `json:"warnings"`
	Error               *ItemError `json:"error"`
	// Target is set on every result when the request named a target, and on
	// none otherwise.
	Target *Target `json:"target,omitempty"`
}

// The target record dispositions: the outcome the evaluator computed for one
// grouped advisory record.
const (
	DispositionAffected       = "affected"
	DispositionNotAffected    = "not_affected"
	DispositionCannotEvaluate = "cannot_evaluate"
	DispositionRetracted      = "retracted"
)

// Target is what an item's candidate rows hold for the requested advisory or
// CVE ID. Evaluated is true only when every candidate row of the item was read
// and grouped; Records is then every grouped record whose advisory ID is the
// target or names it as its CVE (CVEIDsFor), in advisory ID order, and is
// empty otherwise. Records is never nil.
type Target struct {
	ID        string         `json:"id"`
	Evaluated bool           `json:"evaluated"`
	Records   []TargetRecord `json:"records"`
}

// TargetRecord is one grouped advisory record that matches the target, with
// the outcome the evaluator computed for it. Reason and the fix and priority
// members are those of the record's listed form (Advisory), whether or not the
// listing holds it; a retracted or not-affected record has no listed form, so
// they are nil.
type TargetRecord struct {
	AdvisoryID   string   `json:"advisory_id"`
	CVEIDs       []string `json:"cve_ids"`
	Disposition  string   `json:"disposition"`
	Reason       *Reason  `json:"reason"`
	FixedVersion *string  `json:"fixed_version"`
	FixMajor     *string  `json:"fix_major"`
	FixEcosystem *string  `json:"fix_ecosystem"`
	Priority     *string  `json:"priority"`
}

// Component is what an item was checked as: a package (ecosystem and name) or a
// product (CPE part, vendor and product), with the version as compared.
type Component struct {
	Kind      string `json:"kind"`
	Ecosystem string `json:"ecosystem,omitempty"`
	Name      string `json:"name,omitempty"`
	Part      string `json:"part,omitempty"`
	Vendor    string `json:"vendor,omitempty"`
	Product   string `json:"product,omitempty"`
	Version   string `json:"version"`
}

// Counts are of advisory records, over every advisory found for the item, listed
// or not. CannotEvaluateByReason counts each advisory that cannot be evaluated
// under its one reason, so its values sum to CannotEvaluate.
type Counts struct {
	Affected               int            `json:"affected"`
	CannotEvaluate         int            `json:"cannot_evaluate"`
	NotAffected            int            `json:"not_affected"`
	Retracted              int            `json:"retracted"`
	CannotEvaluateByReason map[Reason]int `json:"cannot_evaluate_by_reason"`
}

// Advisory is one listed advisory: one that reports the component Affected or
// cannot be evaluated. Priority is its exploitation tier, set only when it is
// Affected.
type Advisory struct {
	AdvisoryID         string         `json:"advisory_id"`
	CVEIDs             []string       `json:"cve_ids"`
	Verdict            string         `json:"verdict"`
	Reason             *Reason        `json:"reason"`
	FixedVersion       *string        `json:"fixed_version"`
	FixMajor           *string        `json:"fix_major"`
	FixEcosystem       *string        `json:"fix_ecosystem"`
	MatchedRanges      []MatchedRange `json:"matched_ranges"`
	MatchedRangesTotal int            `json:"matched_ranges_total"`
	Severity           *string        `json:"severity"`
	CVSSv3Score        *float64       `json:"cvss_v3_score"`
	EPSSScore          *float64       `json:"epss_score"`
	InCISAKEV          *bool          `json:"in_cisa_kev"`
	Priority           *string        `json:"priority"`
}

// MatchedRange is one range that contains the version. CPE is set for NVD CPE
// evidence and Ecosystem for package range evidence; an absent bound is omitted.
type MatchedRange struct {
	Evidence     string `json:"evidence"`
	CPE          string `json:"cpe,omitempty"`
	Ecosystem    string `json:"ecosystem,omitempty"`
	Introduced   string `json:"introduced"`
	Fixed        string `json:"fixed,omitempty"`
	LastAffected string `json:"last_affected,omitempty"`
}
