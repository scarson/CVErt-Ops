// ABOUTME: Shared canonical types and interfaces for CVE feed adapters.
// ABOUTME: Defines FeedAdapter, CanonicalPatch, FetchResult, and SourceMeta used by all adapters and the merge pipeline.
package feed

import (
	"context"
	"encoding/json"
	"time"
)

// Adapter is the interface implemented by every CVE feed adapter.
// Fetch returns one page of canonical patches and a cursor for the next page.
// Set LastPage = true on FetchResult to signal no more pages remain.
//
// Adapters MUST return a non-nil NextCursor on every successful Fetch call,
// including the final page. The handler persists NextCursor as the sync
// checkpoint; returning nil causes the cursor to regress to the previous
// page's value, resulting in redundant API calls on subsequent runs.
//
// An adapter that holds resources across the Fetch calls of one run, such as
// a downloaded archive, can implement io.Closer; the feed handler closes it
// when the run ends.
//
// The type name is Adapter (not FeedAdapter) to avoid the feed.FeedAdapter stutter.
type Adapter interface {
	Fetch(ctx context.Context, cursor json.RawMessage) (*FetchResult, error)
}

// FetchResult is the return value of Adapter.Fetch.
type FetchResult struct {
	// Patches is the canonical CVE data for this page.
	Patches []CanonicalPatch
	// MalformedIDs counts the page's records that are absent from Patches because their
	// CVE ID is malformed. The adapter has logged them.
	MalformedIDs int
	// Unreadable counts the page's records that are absent from Patches because the adapter
	// could not read them. The adapter has logged them. They count towards the limit of
	// records a run may leave out; those in MalformedIDs do not.
	Unreadable UnreadableRecords
	// Incomplete says why the records after Patches could not be read, such as malformed
	// JSON in the middle of a page. It is nil when the whole page was read. The handler
	// merges Patches and then fails the run, which keeps the cursor that reads this page.
	Incomplete error
	// Interrupted says why the page ends before the adapter meant it to, such as a request
	// for one more record that failed. Patches and NextCursor are a whole page all the same,
	// a shorter one: the handler stores both and then fails the run, so the next run starts
	// with the record that failed. An adapter that has read nothing returns an error instead.
	Interrupted error
	// PassedEmpty says that a page without records covers a part of the source that holds
	// none, and that NextCursor is past it. The handler then goes on to the next page. It
	// ends the run at any other page without records, so an adapter sets PassedEmpty only
	// in a walk whose pages come to an end by themselves.
	PassedEmpty bool
	// SourceMeta contains metadata about the fetch operation.
	SourceMeta SourceMeta
	// NextCursor is the opaque cursor for the next Fetch call.
	// Adapters MUST always return a non-nil NextCursor, even on the final page,
	// so the handler can persist a valid sync checkpoint. On the final page,
	// return a cursor representing the "caught up" state (e.g., for the NVD
	// adapter, the window covering effectiveNow).
	NextCursor json.RawMessage
	// LastPage signals that this is the final page of results for this run.
	// The caller should persist NextCursor but not call Fetch again.
	// Single-Fetch adapters (KEV, GHSA, MSRC) always set this to true.
	// True paginators (NVD, Red Hat, MITRE) set it on their final page, as
	// does OSV, which pages one downloaded archive.
	// The zero value (false) is safe — it means "keep paginating," so forgetting
	// to set it produces correct-but-wasteful behavior, never data loss.
	LastPage bool
}

// SourceMeta records metadata about a single fetch operation.
type SourceMeta struct {
	SourceName string
	FetchedAt  time.Time
	RequestID  string // correlation ID from upstream response headers, if any
}

// CanonicalPatch is the normalized representation of CVE data from a single
// feed source. All adapters express their output as CanonicalPatch values
// that are passed to the merge pipeline for deduplication and persistence.
//
// Pointer fields allow missing data (nil) to be distinguished from an
// intentional zero value during per-field source precedence resolution.
//
// KEVRansomwareUse, KEVDateAdded and KEVDueDate are set only by the CISA KEV
// adapter. KEVRansomwareUse is true when KEV lists the CVE's
// knownRansomwareCampaignUse as "Known" and false otherwise. KEVDateAdded and
// KEVDueDate are calendar dates, stored as 00:00 UTC on that date; nil when
// KEV's value is absent or malformed.
type CanonicalPatch struct {
	CVEID              string            `json:"cve_id"`
	SourceID           string            `json:"source_id,omitempty"`
	Status             string            `json:"status,omitempty"`
	DatePublished      *time.Time        `json:"date_published,omitempty"`
	DateModified       *time.Time        `json:"date_modified,omitempty"`
	AdvisorySummary    string            `json:"advisory_summary,omitempty"` // when the description holds the details
	DescriptionPrimary *string           `json:"description_primary,omitempty"`
	Severity           *string           `json:"severity,omitempty"`
	CVSSv3Score        *float64          `json:"cvss_v3_score,omitempty"`
	CVSSv3Vector       *string           `json:"cvss_v3_vector,omitempty"`
	CVSSv4Score        *float64          `json:"cvss_v4_score,omitempty"`
	CVSSv4Vector       *string           `json:"cvss_v4_vector,omitempty"`
	CWEIDs             []string          `json:"cwe_ids,omitempty"`
	ExploitAvailable   *bool             `json:"exploit_available,omitempty"`
	InCISAKEV          *bool             `json:"in_cisa_kev,omitempty"`
	KEVRansomwareUse   *bool             `json:"kev_ransomware_use,omitempty"`
	KEVDateAdded       *time.Time        `json:"kev_date_added,omitempty"`
	KEVDueDate         *time.Time        `json:"kev_due_date,omitempty"`
	References         []ReferenceEntry  `json:"references,omitempty"`
	AffectedPackages   []AffectedPackage `json:"affected_packages,omitempty"`
	AffectedCPEs       []AffectedCPE     `json:"affected_cpes,omitempty"`
	CPEMatches         []CPEMatch        `json:"cpe_matches,omitempty"`
	CNAAffected        []CNAAffected     `json:"cna_affected,omitempty"`
	VendorEnrichment   *VendorEnrichment `json:"vendor_enrichment,omitempty"`
	IsWithdrawn        bool              `json:"is_withdrawn,omitempty"`
	// RawPayload is the unmodified upstream JSON for this specific CVE record.
	// Stored in cve_raw_payloads for audit/debugging. Nil means no raw payload
	// is available (the merge pipeline skips the insert).
	RawPayload json.RawMessage `json:"-"` // excluded from JSON serialization and material_hash
}

// VendorEnrichment holds vendor-specific metadata that doesn't map to
// standard CanonicalPatch fields. Written to cve_vendor_enrichment by
// the merge pipeline. Only populated by vendor-specific adapters
// (KEV, MSRC, Red Hat).
type VendorEnrichment struct {
	VendorSeverity *string         `json:"vendor_severity,omitempty"`
	VendorFixState *string         `json:"vendor_fix_state,omitempty"`
	Data           json.RawMessage `json:"data"`
}

// ReferenceEntry is a single hyperlink reference associated with a CVE.
type ReferenceEntry struct {
	URL  string   `json:"url"`
	Tags []string `json:"tags,omitempty"`
}

// AffectedPackage describes a version range within a package ecosystem
// that is affected by a CVE.
type AffectedPackage struct {
	Ecosystem    string          `json:"ecosystem"`
	PackageName  string          `json:"package_name"`
	Namespace    string          `json:"namespace,omitempty"`
	RangeType    string          `json:"range_type,omitempty"`
	Introduced   string          `json:"introduced,omitempty"`
	Fixed        string          `json:"fixed,omitempty"`
	LastAffected string          `json:"last_affected,omitempty"`
	Events       json.RawMessage `json:"events,omitempty"`
}

// AffectedCPE is a CPE (Common Platform Enumeration) string associated
// with a CVE. CPENormalized is a lowercase, consistently-formatted form
// used for deduplication across sources.
type AffectedCPE struct {
	CPE           string `json:"cpe"`
	CPENormalized string `json:"cpe_normalized"`
}

// CPEMatch is one NVD configurations cpeMatch entry. NVD repeats a criteria
// string with a different range per release branch, so a CVE can hold several
// CPEMatch values for one AffectedCPE. Vulnerable is false for a "running on"
// platform that only qualifies another CPE in the configuration. CPEMatch is not
// a material_hash input.
type CPEMatch struct {
	CPE                   string `json:"cpe"`
	CPENormalized         string `json:"cpe_normalized"`
	VersionStartIncluding string `json:"version_start_including,omitempty"`
	VersionStartExcluding string `json:"version_start_excluding,omitempty"`
	VersionEndIncluding   string `json:"version_end_including,omitempty"`
	VersionEndExcluding   string `json:"version_end_excluding,omitempty"`
	Vulnerable            bool   `json:"vulnerable"`
}

// CNAAffected is one CVE 5 containers.cna.affected[] entry, with fields as the
// CNA sent them. CVE 5 requires either vendor and product, or collectionURL and
// packageName, so any of the identifying fields can be empty. DefaultStatus
// applies to versions the Versions list does not mention. PackageKey is
// ecosystem.PackageKey of the CNA's packageURL: the identity a package lookup
// uses, empty when the entry has no packageURL or the mapping refuses it.
// CNAAffected is not a material_hash input.
//
// The MSRC adapter also gives its affected products in this form: MSRC names them and
// sends no CPE. An entry of its own has the vendor Microsoft, the product name, and
// versions with an upper bound and no Version.
type CNAAffected struct {
	Vendor        string       `json:"vendor,omitempty"`
	Product       string       `json:"product,omitempty"`
	PackageName   string       `json:"package_name,omitempty"`
	CollectionURL string       `json:"collection_url,omitempty"`
	PackageKey    string       `json:"package_key,omitempty"`
	DefaultStatus string       `json:"default_status,omitempty"`
	Versions      []CNAVersion `json:"versions,omitempty"`
}

// CNAVersion is one CVE 5 versions[] element. Version is free text unless
// VersionType names a scheme. Changes lists the versions inside the range where
// Status stops applying, such as a backported fix.
type CNAVersion struct {
	Version         string             `json:"version,omitempty"`
	LessThan        string             `json:"less_than,omitempty"`
	LessThanOrEqual string             `json:"less_than_or_equal,omitempty"`
	Status          string             `json:"status,omitempty"`
	VersionType     string             `json:"version_type,omitempty"`
	Changes         []CNAVersionChange `json:"changes,omitempty"`
}

// CNAVersionChange is one CVE 5 versions[].changes[] element: from At onward
// within the enclosing range, the status is Status.
type CNAVersionChange struct {
	At     string `json:"at,omitempty"`
	Status string `json:"status,omitempty"`
}
