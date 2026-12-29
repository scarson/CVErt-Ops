// ABOUTME: Lists the advisories that an item's version matches: affected, or not possible to evaluate.
// ABOUTME: Watchlist items with a version use it, so that alerts and the version check give one answer.
package check

import (
	"context"
	"maps"
	"slices"
)

// AdvisoryMatch is an advisory that an item matches. Verdict is VerdictAffected, with an
// empty Reason, or VerdictCannotEvaluate with the reason.
type AdvisoryMatch struct {
	AdvisoryID string
	Verdict    string
	Reason     Reason
}

// Matches returns, for each item, the advisories in data that Evaluate would list for it, with
// the same verdicts and reasons, in advisory ID order. A refused item matches nothing.
//
// It differs from Evaluate in what a caller that reads the rows of some CVEs needs: the list is
// not cut, and an item with more rows than Evaluate takes is still decided advisory by advisory.
// data holds one entry per key of KeysFor(items), and may hold the rows of any set of CVEs.
func Matches(ctx context.Context, items []Item, data Candidates) ([][]AdvisoryMatch, error) {
	out := make([][]AdvisoryMatch, len(items))
	err := eachMatch(ctx, items, data, nil, func(item int, match AdvisoryMatch) {
		out[item] = append(out[item], match)
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// MatchedAdvisories returns the IDs of the advisories that Matches lists for at least one
// item. It decides no advisory again once an item matches it, and keeps only the IDs: ten
// thousand items can name one package, and each of its advisories.
func MatchedAdvisories(ctx context.Context, items []Item, data Candidates) (map[string]bool, error) {
	matched := map[string]bool{}
	err := eachMatch(ctx, items, data, func(id string) bool { return matched[id] }, func(_ int, match AdvisoryMatch) {
		matched[match.AdvisoryID] = true
	})
	if err != nil {
		return nil, err
	}
	return matched, nil
}

// eachMatch calls visit with each item's index and each of its matches, in advisory ID order.
// It does not decide an advisory for which skip, when not nil, returns true.
func eachMatch(ctx context.Context, items []Item, data Candidates, skip func(id string) bool, visit func(item int, match AdvisoryMatch)) error {
	keys, uses := keysWithUses(items)
	if !candidatesMatch(keys, data) {
		return errCandidatesMismatch
	}
	m := newWorkMeter(ctx)
	for i, item := range items {
		if item.Error != nil || item.Package == nil && item.Product == nil {
			continue
		}
		advisories := rowsOf(uses[i], data).advisories
		for _, id := range slices.Sorted(maps.Keys(advisories)) {
			a := advisories[id]
			if a.retracted || skip != nil && skip(id) {
				continue
			}
			decided := decideAdvisory(m, item, id, a, DefaultLimits)
			if err := m.Err(); err != nil {
				return err
			}
			switch decided.Verdict {
			case Affected:
				visit(i, AdvisoryMatch{AdvisoryID: id, Verdict: VerdictAffected})
			case CannotEvaluate:
				visit(i, AdvisoryMatch{AdvisoryID: id, Verdict: VerdictCannotEvaluate, Reason: decided.Reason})
			}
		}
	}
	return nil
}
