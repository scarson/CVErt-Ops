// ABOUTME: Lists the advisories that an item's version matches: affected, or not possible to evaluate.
// ABOUTME: Watchlist items with a version use it, so that alerts and the version check give one answer.
package check

import (
	"cmp"
	"context"
	"fmt"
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
	err := eachMatch(newWorkMeter(ctx), items, data, false, func(item int, match AdvisoryMatch, _ decision) {
		out[item] = append(out[item], match)
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// MatchedAdvisories returns the IDs of the advisories that Matches lists for at least one
// item. It keeps only the IDs, and decides no advisory again for another version of a package
// once one matches it: ten thousand items can name one package, and each of its advisories.
func MatchedAdvisories(ctx context.Context, items []Item, data Candidates) (map[string]bool, error) {
	matched := map[string]bool{}
	err := eachMatch(newWorkMeter(ctx), items, data, true, func(_ int, match AdvisoryMatch, _ decision) {
		matched[match.AdvisoryID] = true
	})
	if err != nil {
		return nil, err
	}
	return matched, nil
}

// ItemMatch is an item, by its index, that matches an advisory. Verdict and Reason are as in
// AdvisoryMatch. FixedVersion is the fixed_version that Evaluate gives for the item, or empty.
type ItemMatch struct {
	Item         int
	Verdict      string
	Reason       Reason
	FixedVersion string
}

// MatchingItems are the items that match an advisory: the first of them, those it affects
// before those that are not possible to evaluate, and how many there are.
type MatchingItems struct {
	First []ItemMatch
	Total int
}

// ItemsByAdvisory returns the items that Matches finds for each advisory, at most limit of them
// with their fix. An advisory that no item matches has no entry. It holds no more than that in
// memory, whatever the number of items.
func ItemsByAdvisory(ctx context.Context, items []Item, data Candidates, limit int) (map[string]MatchingItems, error) {
	type found struct {
		ItemMatch
		decision
	}
	order := func(a, b found) int {
		if a.Verdict != b.Verdict {
			if a.Verdict == VerdictAffected {
				return -1
			}
			return 1
		}
		return cmp.Compare(a.Item, b.Item)
	}
	first := map[string][]found{}
	total := map[string]int{}
	m := newWorkMeter(ctx)
	err := eachMatch(m, items, data, false, func(item int, match AdvisoryMatch, decided decision) {
		id := match.AdvisoryID
		total[id]++
		f := found{ItemMatch{Item: item, Verdict: match.Verdict, Reason: match.Reason}, decided}
		at, _ := slices.BinarySearchFunc(first[id], f, order)
		if at < limit {
			kept := slices.Insert(first[id], at, f)
			first[id] = kept[:min(len(kept), limit)]
		}
	})
	if err != nil {
		return nil, err
	}
	out := make(map[string]MatchingItems, len(first))
	for id, kept := range first {
		matching := MatchingItems{Total: total[id], First: make([]ItemMatch, len(kept))}
		for i, f := range kept {
			if f.Verdict == VerdictAffected {
				f.FixedVersion, _ = PickFix(m, items[f.Item].Version, f.outcome.Candidates, fixOrder(items[f.Item]), f.outcome.Ranges, cnaReader(m, f.cna))
				if err := m.Err(); err != nil {
					return nil, err
				}
			}
			matching.First[i] = f.ItemMatch
		}
		out[id] = matching
	}
	return out, nil
}

// decision is what a match was decided from, which its fix is picked from: the outcome and the
// CNA rows of the advisory.
type decision struct {
	outcome Outcome
	cna     []CNARow
}

// eachMatch calls visit with each item's index and each of its matches, those of one item in
// advisory ID order. The items that read the same rows are taken together, so the rows are
// grouped once. With once, an advisory that an item matches is not decided for the later items
// of its group.
func eachMatch(m *workMeter, items []Item, data Candidates, once bool, visit func(item int, match AdvisoryMatch, decided decision)) error {
	keys, uses := keysWithUses(items)
	if !candidatesMatch(keys, data) {
		return errCandidatesMismatch
	}
	groups := map[string][]int{}
	for i, item := range items {
		if item.Error != nil || item.Package == nil && item.Product == nil {
			continue
		}
		key := fmt.Sprintf("%#v", uses[i])
		groups[key] = append(groups[key], i)
	}
	for _, group := range groups {
		advisories := rowsOf(uses[group[0]], data).advisories
		maps.DeleteFunc(advisories, func(_ string, a *advisoryRows) bool { return a.retracted })
		undecided := slices.Sorted(maps.Keys(advisories))
		for _, i := range group {
			if err := m.Err(); err != nil {
				return err
			}
			if len(undecided) == 0 {
				break
			}
			var rest []string
			for _, id := range undecided {
				outcome := decideAdvisory(m, items[i], id, advisories[id], DefaultLimits)
				if err := m.Err(); err != nil {
					return err
				}
				decided := decision{outcome: outcome, cna: advisories[id].cna}
				switch outcome.Verdict {
				case Affected:
					visit(i, AdvisoryMatch{AdvisoryID: id, Verdict: VerdictAffected}, decided)
				case CannotEvaluate:
					visit(i, AdvisoryMatch{AdvisoryID: id, Verdict: VerdictCannotEvaluate, Reason: outcome.Reason}, decided)
				default:
					if once {
						rest = append(rest, id)
					}
				}
			}
			if once {
				undecided = rest
			}
		}
	}
	return nil
}
