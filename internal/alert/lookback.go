// ABOUTME: Dry-run look-back aggregation: counts a rule's current matches published in a window.
// ABOUTME: Buckets matches by ISO week, severity and CISA KEV, and picks the newest as samples.
package alert

import (
	"cmp"
	"database/sql"
	"slices"
	"strings"
	"time"
)

// LookbackBasis states what a look-back counts: CVEs that match the rule on current
// data and whose date_published falls in the window. CVErt Ops keeps no history of a
// CVE's past field values, so the look-back is an estimate, not a replay.
const LookbackBasis = "current_data_published_in_window"

// lookbackSampleLimit is the most CVE IDs a look-back reports as samples.
const lookbackSampleLimit = 10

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

// lookbackSince returns the start of a look-back window of days days ending at now, in UTC.
func lookbackSince(now time.Time, days int) time.Time {
	return now.UTC().Add(-time.Duration(days) * 24 * time.Hour)
}

// aggregateLookback counts the matched rows whose date_published lies in [since, now].
// matched must already have passed the rule's post-filters. Rows with a NULL
// date_published, or one outside the window, are not counted. matched is not modified.
func aggregateLookback(matched []dryRunCandidate, days int, since, now time.Time) *LookbackResult {
	since = since.UTC()
	now = now.UTC()

	firstWeek := isoWeekStart(since)
	weekCount := int(isoWeekStart(now).Sub(firstWeek)/(7*24*time.Hour)) + 1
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
		perWeek[int(isoWeekStart(published).Sub(firstWeek)/(7*24*time.Hour))].Count++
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
	counts.Samples = make([]string, 0, min(len(inWindow), lookbackSampleLimit))
	for _, row := range inWindow[:min(len(inWindow), lookbackSampleLimit)] {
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
// (implementation-pitfalls.md ARCH-46), so the comparison ignores case and surrounding spaces.
func (s *SeverityCounts) add(severity sql.NullString) {
	if !severity.Valid {
		s.Unknown++
		return
	}
	switch strings.ToLower(strings.TrimSpace(severity.String)) {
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
