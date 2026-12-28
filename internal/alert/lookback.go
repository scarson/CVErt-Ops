// ABOUTME: Dry-run look-back: queries and counts a rule's current matches published in a window.
// ABOUTME: Buckets matches by ISO week, severity and CISA KEV, and picks the newest as samples.
package alert

import (
	"cmp"
	"context"
	"database/sql"
	"slices"
	"strings"
	"time"

	sq "github.com/Masterminds/squirrel"
	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/alert/dsl"
)

// LookbackBasis states what a look-back counts: CVEs that match the rule on current
// data and whose date_published falls in the window. CVErt Ops keeps no history of a
// CVE's past field values, so the look-back is an estimate, not a replay.
const LookbackBasis = "current_data_published_in_window"

// dryRunSampleLimit is the most CVE IDs a dry-run reports as samples, in its
// whole-corpus part and in its look-back.
const dryRunSampleLimit = 10

// isoWeek is the length of an ISO week.
const isoWeek = 7 * 24 * time.Hour

// dryRunCandidate is a candidate row of the dry-run query: the fields post-filters
// read, plus the fields the look-back aggregates.
type dryRunCandidate struct {
	cveSummary
	DatePublished sql.NullTime
	Severity      sql.NullString
	InCISAKEV     bool
}

// LookbackResult is the look-back block of a dry-run. Counts is nil when Partial is
// true: the look-back query exceeded the candidate cap, so nothing was counted.
type LookbackResult struct {
	Days    int
	Since   time.Time // start of the window, UTC; the window is [Since, now]
	Basis   string    // always LookbackBasis
	Partial bool
	Counts  *LookbackCounts
}

// LookbackCounts holds the counts of the rule's matches published in the window.
type LookbackCounts struct {
	Total      int
	PerWeek    []WeekCount // one entry per ISO week from Since's week through now's week
	BySeverity SeverityCounts
	InCISAKEV  int
	Samples    []string // up to 10 CVE IDs, newest date_published first, then cve_id descending
}

// WeekCount is the number of matches published in one ISO week.
type WeekCount struct {
	WeekStart time.Time // Monday 00:00 UTC; the API reports it as a YYYY-MM-DD date
	Count     int
}

// SeverityCounts buckets matches by lower-cased severity. A NULL or unrecognised
// severity counts as Unknown.
type SeverityCounts struct {
	Critical int
	High     int
	Medium   int
	Low      int
	None     int
	Unknown  int
}

// dryRunLookback evaluates compiled over the look-back window of days days that ends
// at now, in tx. now is the dry-run's clock reading, taken by DryRunRule before its
// first query. The candidate query adds the window, cves.date_published between since
// and now, to the rule's predicate, so CVEs published after now (feeds send future
// dates) do not count toward the candidate cap; the regex post-filters and the
// versions of watchlist items apply in Go, and aggregateLookback checks the window again. Over the candidate cap it reports partial
// with no counts (fail closed). orgID attributes a candidate-cap warning.
func (e *Evaluator) dryRunLookback(ctx context.Context, tx *sql.Tx, compiled *dsl.CompiledRule, orgID uuid.UUID, days int, now time.Time) (*LookbackResult, error) {
	since := lookbackSince(now, days)
	query, args, err := candidateSelect(compiled, nil, lookbackColumns, e.maxCandidates,
		sq.Expr("cves.date_published >= ?", since), sq.Expr("cves.date_published <= ?", now.UTC()))
	if err != nil {
		return nil, err
	}
	source := candidateQuerySource{ruleID: compiled.RuleID, orgID: orgID, path: candidatePathDryRunLookback}
	candidates, partial, err := runCandidateQuery(ctx, tx, e.log, source, e.maxCandidates, query, args,
		func(rows *sql.Rows) (dryRunCandidate, error) {
			var c dryRunCandidate
			err := rows.Scan(&c.CVEID, &c.MaterialHash, &c.Description, &c.DatePublished, &c.Severity, &c.InCISAKEV, &c.MatchesWithoutVersion)
			return c, err
		})
	if err != nil {
		return nil, err
	}
	if partial {
		return &LookbackResult{Days: days, Since: since, Basis: LookbackBasis, Partial: true}, nil
	}
	matched, err := confirmVersions(ctx, tx, compiled, dsl.ApplyPostFilters(candidates, compiled.PostFilters, compiled.Logic))
	if err != nil {
		return nil, err
	}
	return aggregateLookback(matched, days, now), nil
}

// lookbackColumns are the columns of a look-back candidate row, in the order
// dryRunLookback scans them into a dryRunCandidate.
var lookbackColumns = slices.Concat(candidateColumns, []string{
	"cves.date_published",
	"cves.severity",
	"cves.in_cisa_kev",
})

// lookbackSince returns the start of a look-back window of days days ending at now, in
// UTC, with fractional seconds dropped. The API reports since in RFC 3339 whole seconds,
// so dropping them here makes the query's bound, the window aggregateLookback counts
// and the reported since one value. The window can therefore start up to a second
// more than days days before now.
func lookbackSince(now time.Time, days int) time.Time {
	return now.UTC().Add(-time.Duration(days) * 24 * time.Hour).Truncate(time.Second)
}

// aggregateLookback counts the matched rows whose date_published lies in the window
// [lookbackSince(now, days), now]. matched must already have passed the rule's
// post-filters. Rows with a NULL date_published, or one outside the window, are not
// counted. matched is not modified. A negative days gives a window that starts after
// now, which has no weeks and counts nothing.
func aggregateLookback(matched []dryRunCandidate, days int, now time.Time) *LookbackResult {
	since := lookbackSince(now, days)
	now = now.UTC()

	firstWeek := isoWeekStart(since)
	weekCount := int(isoWeekStart(now).Sub(firstWeek)/isoWeek) + 1
	if since.After(now) {
		weekCount = 0
	}
	perWeek := make([]WeekCount, weekCount)
	for i := range perWeek {
		perWeek[i].WeekStart = firstWeek.AddDate(0, 0, 7*i)
	}

	counts := &LookbackCounts{PerWeek: perWeek}
	var inWindow []dryRunCandidate
	for _, row := range matched {
		if !row.DatePublished.Valid {
			continue
		}
		published := row.DatePublished.Time.UTC()
		if published.Before(since) || published.After(now) {
			continue
		}
		inWindow = append(inWindow, row)
		counts.Total++
		perWeek[int(isoWeekStart(published).Sub(firstWeek)/isoWeek)].Count++
		counts.BySeverity.add(row.Severity)
		if row.InCISAKEV {
			counts.InCISAKEV++
		}
	}

	slices.SortFunc(inWindow, func(a, b dryRunCandidate) int {
		if c := b.DatePublished.Time.Compare(a.DatePublished.Time); c != 0 {
			return c
		}
		return cmp.Compare(b.CVEID, a.CVEID)
	})
	counts.Samples = make([]string, 0, min(len(inWindow), dryRunSampleLimit))
	for _, row := range inWindow[:min(len(inWindow), dryRunSampleLimit)] {
		counts.Samples = append(counts.Samples, row.CVEID)
	}

	return &LookbackResult{
		Days:   days,
		Since:  since,
		Basis:  LookbackBasis,
		Counts: counts,
	}
}

// isoWeekStart returns 00:00 UTC of the Monday on or before t's UTC date.
func isoWeekStart(t time.Time) time.Time {
	t = t.UTC()
	daysSinceMonday := (int(t.Weekday()) + 6) % 7
	return time.Date(t.Year(), t.Month(), t.Day()-daysSinceMonday, 0, 0, 0, 0, time.UTC)
}

// add counts one match with the given severity. Feeds send severity in mixed case
// (implementation-pitfalls.md ARCH-46), so the comparison ignores case. It does not
// trim spaces: the rule DSL compares lower(severity), so a padded value counts as
// Unknown, as a rule condition on severity would not match it.
func (s *SeverityCounts) add(severity sql.NullString) {
	if !severity.Valid {
		s.Unknown++
		return
	}
	switch strings.ToLower(severity.String) {
	case "critical":
		s.Critical++
	case "high":
		s.High++
	case "medium":
		s.Medium++
	case "low":
		s.Low++
	case "none":
		s.None++
	default:
		s.Unknown++
	}
}
