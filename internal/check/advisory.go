// ABOUTME: Advisory fields that do not come from its verdict: cve_ids, KEV and EPSS from the CVE rows, and list order,
// ABOUTME: and which IDs are distribution fix advisories. Design section 6 (distro records, exploit data), section 9 (order).
package check

import (
	"cmp"
	"slices"
	"strings"
)

// CVEEnrichment is one cves row's severity and exploit data, keyed by cve_id.
// KEVRansomwareUse is CISA KEV's known use in ransomware campaigns.
type CVEEnrichment struct {
	Severity         *string
	CVSSv3Score      *float64
	InCISAKEV        bool
	KEVRansomwareUse bool
	EPSSScore        *float64
}

// distroCVEPrefixes are the distro record prefixes whose ID names exactly one
// CVE, as UBUNTU-CVE-2026-109618 names CVE-2026-109618. BELL- is BellSoft's
// Alpaquita tracker record: every BELL-CVE record in the OSV golden archive has
// the CVE of its ID as its only upstream entry and no aliases.
var distroCVEPrefixes = []string{"UBUNTU-", "DEBIAN-", "ALPINE-", "BELL-"}

// CVEIDsFor returns the CVEs an advisory record covers: a CVE record itself, the
// CVE a per-CVE distro record (UBUNTU-CVE-*, DEBIAN-CVE-*, ALPINE-CVE-*,
// BELL-CVE-*) names, and none for any other record (USN-*, DSA-*, GHSA-*), whose
// CVEs the corpus does not link. The slice is never nil.
func CVEIDsFor(advisoryID string) []string {
	if strings.HasPrefix(advisoryID, "CVE-") {
		return []string{advisoryID}
	}
	for _, prefix := range distroCVEPrefixes {
		if cve, ok := strings.CutPrefix(advisoryID, prefix); ok && strings.HasPrefix(cve, "CVE-") {
			return []string{cve}
		}
	}
	return []string{}
}

// MatchesTarget reports whether an advisory record answers a request's target:
// its ID is the target, or the CVE its ID names (CVEIDsFor) is. Both compare
// exactly; a feed's native alias for a record stored under another ID does not
// match.
func MatchesTarget(advisoryID, target string) bool {
	return advisoryID == target || slices.Contains(CVEIDsFor(advisoryID), target)
}

// MaxTargetRecords is the most records one item can hold that match one target:
// the record stored under the target's own ID, and, for a CVE ID, the per-CVE
// distro tracker record of each prefix that names it. An item groups its rows
// by advisory ID, so each ID is one record.
func MaxTargetRecords() int { return len(distroCVEPrefixes) + 1 }

// TrackerIDsFor returns the IDs of the per-CVE distro tracker records that name a
// CVE, as DEBIAN-CVE-2024-7347 names CVE-2024-7347. Those records are stored under
// their own IDs, so a reader of a CVE's distro data reads them too. Any ID that is
// not a CVE ID gives none. The slice is never nil.
func TrackerIDsFor(cveID string) []string {
	if !strings.HasPrefix(cveID, "CVE-") {
		return []string{}
	}
	ids := make([]string, 0, len(distroCVEPrefixes))
	for _, prefix := range distroCVEPrefixes {
		ids = append(ids, prefix+cveID)
	}
	return ids
}

// fixAdvisoryPrefixes are the ID prefixes of distribution fix advisories: Debian
// (DSA, DLA), Ubuntu (USN), Red Hat (RHSA), AlmaLinux (ALSA), Rocky Linux (RLSA),
// SUSE and openSUSE security updates. Matching is case-sensitive, as OSV IDs are.
var fixAdvisoryPrefixes = []string{"DSA-", "DLA-", "USN-", "RHSA-", "ALSA-", "RLSA-", "SUSE-SU-", "openSUSE-SU-"}

// IsFixAdvisory reports whether an advisory ID is a distribution fix advisory,
// whose published date is the date the fix shipped. A per-CVE tracker record
// (DEBIAN-CVE-*, UBUNTU-CVE-*, ALPINE-CVE-*, BELL-CVE-*) or a CVE record is never one: its
// published date is the CVE's, not the fix's.
func IsFixAdvisory(advisoryID string) bool {
	for _, prefix := range fixAdvisoryPrefixes {
		if strings.HasPrefix(advisoryID, prefix) {
			return true
		}
	}
	return false
}

// exploitData returns in_cisa_kev and epss_score for an advisory from its CVEs'
// rows: KEV true if any CVE is in KEV, EPSS the highest score. Each is null when
// no CVE row gives a value, which means "not known", never false.
func exploitData(cveIDs []string, enrichment map[string]CVEEnrichment) (kev *bool, epss *float64) {
	for _, id := range cveIDs {
		e, ok := enrichment[id]
		if !ok {
			continue
		}
		if kev == nil {
			kev = new(bool)
		}
		*kev = *kev || e.InCISAKEV
		if e.EPSSScore != nil && (epss == nil || *e.EPSSScore > *epss) {
			epss = e.EPSSScore
		}
	}
	return kev, epss
}

// sortAdvisories orders listed advisories by priority tier (kev_ransomware,
// kev, epss_high, other, then those with no tier, which cannot be evaluated),
// then Affected first, then those in KEV, then by CVSS v3 score and by EPSS
// score, each highest first with null last, then by advisory_id.
func sortAdvisories(advisories []Advisory) {
	slices.SortFunc(advisories, func(a, b Advisory) int {
		return cmp.Or(
			cmp.Compare(priorityRank(a.Priority), priorityRank(b.Priority)),
			descending(a.Verdict == VerdictAffected, b.Verdict == VerdictAffected),
			descending(a.InCISAKEV != nil && *a.InCISAKEV, b.InCISAKEV != nil && *b.InCISAKEV),
			descendingScore(a.CVSSv3Score, b.CVSSv3Score),
			descendingScore(a.EPSSScore, b.EPSSScore),
			strings.Compare(a.AdvisoryID, b.AdvisoryID),
		)
	})
}

// descending orders true before false.
func descending(a, b bool) int {
	switch {
	case a == b:
		return 0
	case a:
		return -1
	default:
		return 1
	}
}

// descendingScore orders the higher score first and a null score last.
func descendingScore(a, b *float64) int {
	switch {
	case a == nil && b == nil:
		return 0
	case a == nil:
		return 1
	case b == nil:
		return -1
	default:
		return cmp.Compare(*b, *a)
	}
}
