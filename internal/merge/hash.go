// ABOUTME: Computes the material_hash for a canonical CVE row via sha256(jcs(fields)).
// ABOUTME: Excludes EPSS score, normalizes status, severity and CVSS vectors, and sorts all slices for determinism.
package merge

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/scarson/cvert-ops/internal/check"
)

// MaterialFields contains all fields that contribute to material_hash. Any
// change to these fields triggers a new hash, which bumps date_modified_canonical
// and fires real-time alert evaluation.
//
// epss_score is explicitly excluded per PLAN.md §5.3 — EPSS changes do not
// represent a material change to the CVE record itself. The KEV date added
// and due date are not material either; they are match_inputs_hash inputs.
//
// Status takes part as "active" or "retracted" only (materialStatus), and
// Severity without its letter case.
//
// KEVRansomwareUse is omitted when false, so it adds nothing to the hash of a
// CVE without known ransomware use.
type MaterialFields struct {
	Status           string           `json:"status"`
	Severity         string           `json:"severity"`
	CVSSv3Score      *float64         `json:"cvss_v3_score,omitempty"`
	CVSSv3Vector     string           `json:"cvss_v3_vector"`
	CVSSv4Score      *float64         `json:"cvss_v4_score,omitempty"`
	CVSSv4Vector     string           `json:"cvss_v4_vector"`
	CWEIDs           []string         `json:"cwe_ids"`
	ExploitAvail     bool             `json:"exploit_available"`
	InCISAKEV        bool             `json:"in_cisa_kev"`
	KEVRansomwareUse bool             `json:"kev_ransomware_use,omitempty"`
	AffectedPkgs     []affectedPkgKey `json:"affected_packages"`
	AffectedCPEs     []string         `json:"affected_cpes"`
}

// affectedPkgKey is the minimal key used to represent a package version range
// in the material hash. Complex event arrays are not included — only the
// fields that identify a distinct affected version range. PackageName is the
// folded form, so a source's spelling does not move the hash.
type affectedPkgKey struct {
	Ecosystem    string `json:"ecosystem"`
	PackageName  string `json:"package_name"`
	Introduced   string `json:"introduced,omitempty"`
	Fixed        string `json:"fixed,omitempty"`
	LastAffected string `json:"last_affected,omitempty"`
	RangeClass   string `json:"range_class,omitempty"`
}

// ComputeMaterialHash returns the hex-encoded SHA-256 of the JCS (RFC 8785)
// serialization of f. Before hashing:
//   - Status becomes "active" or "retracted", so moving between two statuses that
//     both leave the CVE in force does not move the hash
//   - Severity is lower-cased, as every reader of cves.severity compares it
//   - CVSS vector metrics are sorted and those given as Not Defined dropped, so
//     neither metric order nor a spelled-out default moves the hash
//   - All string slice fields are sorted lexicographically
//   - affectedPkgs is sorted by every field, so ranges that tie on some fields
//     still have one order
func ComputeMaterialHash(f MaterialFields) string {
	f.Status = materialStatus(f.Status)
	f.Severity = lowerASCII(f.Severity)

	// One spelling per CVSS vector, so a source's way of writing it does not move the hash.
	f.CVSSv3Vector = normalizeCVSSVector(f.CVSSv3Vector)
	f.CVSSv4Vector = normalizeCVSSVector(f.CVSSv4Vector)

	// Sort all slice fields so hash is independent of insertion order.
	sort.Strings(f.CWEIDs)
	sort.Strings(f.AffectedCPEs)
	slices.SortFunc(f.AffectedPkgs, func(a, b affectedPkgKey) int {
		return cmp.Or(
			cmp.Compare(a.Ecosystem, b.Ecosystem),
			cmp.Compare(a.PackageName, b.PackageName),
			cmp.Compare(a.Introduced, b.Introduced),
			cmp.Compare(a.Fixed, b.Fixed),
			cmp.Compare(a.LastAffected, b.LastAffected),
			cmp.Compare(a.RangeClass, b.RangeClass),
		)
	})

	// Nil slices → empty slices so JCS produces "[]" not "null".
	if f.CWEIDs == nil {
		f.CWEIDs = []string{}
	}
	if f.AffectedCPEs == nil {
		f.AffectedCPEs = []string{}
	}
	if f.AffectedPkgs == nil {
		f.AffectedPkgs = []affectedPkgKey{}
	}

	raw, err := json.Marshal(f)
	if err != nil {
		// json.Marshal on a struct with only basic types never fails.
		panic(fmt.Sprintf("merge: marshal material fields: %v", err))
	}

	jcs, err := canonicalJSON(raw)
	if err != nil {
		// canonicalJSON fails only on input json.Marshal never produces.
		panic(fmt.Sprintf("merge: JCS transform: %v", err))
	}

	sum := sha256.Sum256(jcs)
	return hex.EncodeToString(sum[:])
}

// materialStatus returns the part of a CVE's status that is material: whether the
// CVE is retracted (PLAN.md section 5.3). Sources use many words for a CVE in
// force, such as NVD's "Awaiting Analysis" and "Analyzed" and MITRE's "PUBLISHED".
func materialStatus(status string) string {
	if check.IsRetracted(status) {
		return "retracted"
	}
	return "active"
}

// normalizeCVSSVector sorts CVSS vector metrics lexicographically after the
// version prefix, so that semantically identical vectors with different metric
// orderings produce the same hash. It drops each metric given as X (Not Defined):
// CVSS v3 and v4 define that as the same as leaving the metric out, and NVD writes
// all of them where an advisory writes none. The result is hash input only; it is
// not the spec's metric order and is never stored.
//
// CVSS v3.x vectors: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
// CVSS v4.0 vectors: "CVSS:4.0/AV:N/AC:L/..."
//
// We split on '/', drop the Not Defined segments and sort the rest (after the
// version prefix), then rejoin. This is spec-order-independent but stable.
func normalizeCVSSVector(v string) string {
	if v == "" {
		return ""
	}
	parts := strings.Split(v, "/")
	if len(parts) < 2 {
		return v
	}
	// parts[0] is the version prefix (e.g., "CVSS:3.1"). Sort the rest.
	metrics := slices.DeleteFunc(parts[1:], func(m string) bool { return strings.HasSuffix(m, ":X") })
	sort.Strings(metrics)
	return parts[0] + "/" + strings.Join(metrics, "/")
}
