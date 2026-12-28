// ABOUTME: Fix statuses of a CVE's packages and distribution releases, as the fix-status endpoint reports them.
// ABOUTME: Maps OSV affected ranges and Red Hat package fix states to a status, and picks a release's worst status.

// Package fixstatus decides, for one CVE, whether each distribution release has
// a fix. It does no database access.
package fixstatus

import "slices"

// Status is the fix status of one package, or of a release from its packages.
type Status string

// Package and release statuses. The JSON value is the string.
const (
	// StatusFixed: a fix has shipped. Its version is known, except for a Red Hat
	// fix whose package string names no version.
	StatusFixed Status = "fixed"
	// StatusFixedVersionUnknown: an OSV range has a last affected version but no
	// fixed version, or no version at all because it could not be read. The first
	// says which versions are affected, not which version fixes it, and the second
	// says neither, so this does not say whether a fix has shipped.
	StatusFixedVersionUnknown Status = "fixed_version_unknown"
	// StatusAffectedNoFix: affected from some version on, with no fixed and no last affected version
	// (an OSV range from a distribution that lists unfixed issues, or Red Hat's
	// "Affected").
	StatusAffectedNoFix Status = "affected_no_fix"
	// StatusNotAffected: Red Hat's "Not affected".
	StatusNotAffected Status = "not_affected"
	// StatusFixDeferred: Red Hat's "Fix deferred".
	StatusFixDeferred Status = "fix_deferred"
	// StatusWillNotFix: Red Hat's "Will not fix".
	StatusWillNotFix Status = "will_not_fix"
	// StatusOutOfSupport: Red Hat's "Out of support scope".
	StatusOutOfSupport Status = "out_of_support"
	// StatusUnderInvestigation: Red Hat's "Under investigation".
	StatusUnderInvestigation Status = "under_investigation"
)

// worstFirst orders the statuses from worst to best. A release's status is the
// first of its packages' statuses in this order.
var worstFirst = []Status{
	StatusAffectedNoFix,
	StatusUnderInvestigation,
	StatusFixDeferred,
	StatusWillNotFix,
	StatusOutOfSupport,
	StatusFixedVersionUnknown,
	StatusFixed,
	StatusNotAffected,
}

// redHatFixStates maps the Red Hat Security Data API's package_state fix_state
// values to statuses. Keys are matched exactly: Red Hat sends these title-case
// values, and any other spelling is an unknown state.
var redHatFixStates = map[string]Status{
	"Not affected":         StatusNotAffected,
	"Fix deferred":         StatusFixDeferred,
	"Affected":             StatusAffectedNoFix,
	"Out of support scope": StatusOutOfSupport,
	"Will not fix":         StatusWillNotFix,
	"Under investigation":  StatusUnderInvestigation,
}

// FromRange returns the status of one OSV affected range from its introduced, fixed
// and last affected versions (empty when absent). A fixed version gives fixed, a
// last affected version without one gives fixed_version_unknown, and an introduced
// version alone gives affected_no_fix. The feed adapter stores a range it could not
// read with none of the three; that states nothing about a fix, so it gives
// fixed_version_unknown, as the version check cannot evaluate it.
func FromRange(introduced, fixed, lastAffected string) Status {
	switch {
	case fixed != "":
		return StatusFixed
	case lastAffected != "", introduced == "":
		return StatusFixedVersionUnknown
	default:
		return StatusAffectedNoFix
	}
}

// FromRedHatFixState returns the status for a Red Hat package_state fix_state.
// A value Red Hat is not known to send gives affected_no_fix: package_state never
// holds a fixed package (fixes are listed in affected_release), and a state that
// cannot be read must not be shown as not affected.
func FromRedHatFixState(state string) Status {
	if s, ok := redHatFixStates[state]; ok {
		return s
	}
	return StatusAffectedNoFix
}

// StatusesWorstFirst returns every status, from worst to best, in the order
// Worst ranks them. The slice is a copy.
func StatusesWorstFirst() []Status {
	return slices.Clone(worstFirst)
}

// Worst returns the worst of the statuses in the order affected_no_fix,
// under_investigation, fix_deferred, will_not_fix, out_of_support,
// fixed_version_unknown, fixed, not_affected. A value outside that list ranks
// worst of all, so an unexpected value is never hidden behind a better one. It
// returns "" for no statuses.
func Worst(statuses []Status) Status {
	var worst Status
	worstRank := len(worstFirst)
	for _, s := range statuses {
		// slices.Index gives -1 for a value outside worstFirst.
		if rank := slices.Index(worstFirst, s); rank < worstRank {
			worst, worstRank = s, rank
		}
	}
	return worst
}
