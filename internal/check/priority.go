// ABOUTME: Exploitation priority tier of an affected advisory and of an item, from KEV and EPSS data.
// ABOUTME: Tiers in descending order: KEV with ransomware use, KEV, EPSS at or above a threshold, other.
package check

// The priority tier values, highest first.
const (
	PriorityKEVRansomware = "kev_ransomware"
	PriorityKEV           = "kev"
	PriorityEPSSHigh      = "epss_high"
	PriorityOther         = "other"
)

// DefaultEPSSThreshold is the EPSS score at or above which an advisory is in the
// epss_high tier when the request gives no threshold. 0.1 is a commonly used EPSS
// operating point that keeps the high tier to a small share of scored CVEs; 0.5
// flags very few.
const DefaultEPSSThreshold = 0.1

// priorityOrder lists the tiers highest first. A tier's index is its rank.
var priorityOrder = []string{PriorityKEVRansomware, PriorityKEV, PriorityEPSSHigh, PriorityOther}

// advisoryPriority returns an advisory's tier, or nil when its verdict is not
// affected. kev_ransomware needs one CVE row that is both in KEV and marked for
// ransomware use. epss_high compares the highest EPSS score among the
// advisory's CVE rows with epssThreshold, a score equal to it counting as high.
// An advisory with no CVE rows, or none that qualifies, is other.
func advisoryPriority(verdict string, cveIDs []string, enrichment map[string]CVEEnrichment, epssThreshold float64) *string {
	if verdict != VerdictAffected {
		return nil
	}
	kev, epss := exploitData(cveIDs, enrichment)
	switch {
	case anyKEVRansomwareUse(cveIDs, enrichment):
		return new(PriorityKEVRansomware)
	case kev != nil && *kev:
		return new(PriorityKEV)
	case epss != nil && *epss >= epssThreshold:
		return new(PriorityEPSSHigh)
	default:
		return new(PriorityOther)
	}
}

// anyKEVRansomwareUse reports whether any of the CVE rows is in KEV with known
// ransomware use.
func anyKEVRansomwareUse(cveIDs []string, enrichment map[string]CVEEnrichment) bool {
	for _, id := range cveIDs {
		if e, ok := enrichment[id]; ok && e.InCISAKEV && e.KEVRansomwareUse {
			return true
		}
	}
	return false
}

// priorityRank orders tiers for listing advisories: 0 for kev_ransomware
// through 3 for other, and 4 for an advisory with no tier, so that listed
// advisories run from the most to the least urgent.
func priorityRank(p *string) int {
	if p != nil {
		for rank, tier := range priorityOrder {
			if *p == tier {
				return rank
			}
		}
	}
	return len(priorityOrder)
}

// itemPriority returns the highest of an item's advisory tiers as a new
// string, or nil when no tier is set. Nil tiers are ignored.
func itemPriority(tiers ...*string) *string {
	best := len(priorityOrder)
	for _, tier := range tiers {
		best = min(best, priorityRank(tier))
	}
	if best == len(priorityOrder) {
		return nil
	}
	return new(priorityOrder[best])
}
