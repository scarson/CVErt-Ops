// ABOUTME: Computes match_inputs_hash: the rule match inputs that are not material_hash inputs.
// ABOUTME: CNA vendor and product names, package URLs and their versions, the part:vendor:product of NVD vulnerable CPE matches (design section 7), KEV dates, description, published date and package name spellings.
package merge

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/scarson/cvert-ops/internal/check"
	"github.com/scarson/cvert-ops/internal/feed"
)

// MatchInputFields holds the resolved CVE fields ComputeMatchInputsHash reads.
type MatchInputFields struct {
	CNAAffected        []feed.CNAAffected
	CPEMatches         []feed.CPEMatch
	KEVDateAdded       *time.Time
	KEVDueDate         *time.Time
	Description        *string
	DatePublished      *time.Time
	PackageNames       []string
	UnassessedVersions map[string]string
}

func (resolved ResolvedCVE) matchInputsHash() string {
	return ComputeMatchInputsHash(MatchInputFields{
		CNAAffected:        resolved.CNAAffected,
		CPEMatches:         resolved.CPEMatches,
		KEVDateAdded:       resolved.KEVDateAdded,
		KEVDueDate:         resolved.KEVDueDate,
		Description:        resolved.DescriptionPrimary,
		DatePublished:      resolved.DatePublished,
		UnassessedVersions: resolved.UnassessedVersions,
		PackageNames:       collectPackageNames(resolved.AffectedPackages),
	})
}

// assessmentRule distinguishes verdict rules that can give different answers
// for the same statement. Pattern-only revisions leave this value alone.
const assessmentRule = 1

// matchInputs is the JSON document match_inputs_hash covers. CNA holds
// [vendor, product] pairs and CPE holds part:vendor:product keys, each list
// sorted and distinct. The KEV dates are YYYY-MM-DD and DatePublished is RFC 3339
// in UTC. PackageNames is sorted and distinct. CNAPackages is sorted and holds
// "<package key> <versions as JSON>" for each CNA row with a package key, equal ones
// included: the version check counts the ranges of every row against its limit. Every field but CNA and CPE is left out when absent, so it adds
// nothing to the hash of a CVE without it.
type matchInputs struct {
	CNA                [][2]string       `json:"cna"`
	CPE                []string          `json:"cpe"`
	KEVDateAdded       string            `json:"kev_date_added,omitempty"`
	KEVDueDate         string            `json:"kev_due_date,omitempty"`
	Description        string            `json:"description,omitempty"`
	DatePublished      string            `json:"date_published,omitempty"`
	PackageNames       []string          `json:"package_names,omitempty"`
	CNAPackages        []string          `json:"cna_packages,omitempty"`
	UnassessedVersions map[string]string `json:"unassessed_versions,omitempty"`
	AssessmentRule     int               `json:"assessment_rule,omitempty"`
}

// ComputeMatchInputsHash returns the hex-encoded SHA-256 of the JCS (RFC 8785)
// serialization of the alert rule match inputs that material_hash leaves out:
//   - package keys with statements about unassessed versions and the scope of each statement;
//   - each CNA row's vendor and product, ASCII lower-cased, a missing value as "";
//   - the CPEProductKey of each CPE match with Vulnerable set;
//   - the CISA KEV date added and due date, as UTC calendar dates. KEV dates
//     are calendar dates stored as 00:00 UTC, so the date is the whole value;
//   - the description, which description and full-text conditions read, and the
//     published date;
//   - the affected package names as stored, ASCII lower-cased. material_hash takes
//     them folded, so zope.interface and zope-interface are one PyPI package there,
//     while substring and full-text conditions tell them apart;
//   - the package key and the versions of each CNA row that has a key, which decide
//     whether a watchlist item with a version matches (PLAN.md section 9.2).
//
// A change to it re-checks the CVE against alert rules without moving
// material_hash, so rules whose match did not change do not fire again
// (MATCH-2 design section 7). The versions of the other CNA rows and of CPE matches, and every other
// field, are left out.
//
// Only ASCII A to Z are lower-cased. strings.ToLower also folds non-ASCII
// letters, such as KELVIN SIGN to "k", that PostgreSQL's lower() does not fold
// under some database character types, so a change between them could change
// a SQL match while leaving a fully lower-cased hash unchanged. Two values equal
// after ASCII lower-casing differ only in ASCII case, which every lower() folds
// alike, so this hash moves whenever the match can change.
func ComputeMatchInputsHash(f MatchInputFields) string {
	in := matchInputs{CNA: make([][2]string, 0, len(f.CNAAffected)), CPE: make([]string, 0, len(f.CPEMatches))}
	for _, a := range f.CNAAffected {
		in.CNA = append(in.CNA, [2]string{lowerASCII(a.Vendor), lowerASCII(a.Product)})
		if a.PackageKey != "" {
			versions, err := json.Marshal(a.Versions)
			if err != nil {
				// CNAVersion holds only strings and slices of them.
				panic(fmt.Sprintf("merge: marshal CNA versions: %v", err))
			}
			in.CNAPackages = append(in.CNAPackages, a.PackageKey+" "+string(versions))
		}
	}
	for _, m := range f.CPEMatches {
		if !m.Vulnerable {
			continue
		}
		// A CPE with no product component can match no product condition.
		if key := check.CPEProductKey(m.CPENormalized); key != "" {
			in.CPE = append(in.CPE, key)
		}
	}
	slices.SortFunc(in.CNA, func(a, b [2]string) int {
		return cmp.Or(cmp.Compare(a[0], b[0]), cmp.Compare(a[1], b[1]))
	})
	in.CNA = slices.Compact(in.CNA)
	slices.Sort(in.CNAPackages)
	slices.Sort(in.CPE)
	in.CPE = slices.Compact(in.CPE)
	if len(f.UnassessedVersions) > 0 {
		in.UnassessedVersions = f.UnassessedVersions
		in.AssessmentRule = assessmentRule
	}
	in.KEVDateAdded = utcDate(f.KEVDateAdded)
	in.KEVDueDate = utcDate(f.KEVDueDate)
	in.Description = derefString(f.Description)
	if f.DatePublished != nil {
		in.DatePublished = f.DatePublished.UTC().Format(time.RFC3339Nano)
	}

	for _, name := range f.PackageNames {
		in.PackageNames = append(in.PackageNames, lowerASCII(name))
	}
	slices.Sort(in.PackageNames)
	in.PackageNames = slices.Compact(in.PackageNames)

	raw, err := json.Marshal(in)
	if err != nil {
		// json.Marshal on string arrays never fails.
		panic(fmt.Sprintf("merge: marshal match inputs: %v", err))
	}
	jcs, err := canonicalJSON(raw)
	if err != nil {
		// canonicalJSON fails only on input json.Marshal never produces.
		panic(fmt.Sprintf("merge: JCS transform of match inputs: %v", err))
	}
	sum := sha256.Sum256(jcs)
	return hex.EncodeToString(sum[:])
}

// lowerASCII lower-cases ASCII A to Z and leaves every other rune as it is.
func lowerASCII(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'A' && r <= 'Z' {
			return r + ('a' - 'A')
		}
		return r
	}, s)
}

// utcDate returns t's UTC calendar date as YYYY-MM-DD, or "" for nil.
func utcDate(t *time.Time) string {
	if t == nil {
		return ""
	}
	return t.UTC().Format(time.DateOnly)
}
