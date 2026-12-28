// ABOUTME: Decides whether each feed a version check depends on is complete: its walk finished and it ran within 7 days.
// ABOUTME: Also names the feeds each item depends on (design section 5) and reports how fresh the KEV and EPSS data is.
package check

import (
	"encoding/json"
	"maps"
	"slices"
	"time"

	"github.com/scarson/cvert-ops/internal/ecosystem"
	"github.com/scarson/cvert-ops/internal/feed"
)

// The feeds a version check answer can depend on, by feed_sync_state.feed_name.
const (
	feedGHSA = "ghsa"
	feedNVD  = "nvd"
	feedOSV  = "osv"
)

// The exploitation data feeds the priority tiers rest on, by
// feed_sync_state.feed_name.
const (
	feedKEV  = "kev"
	feedEPSS = "epss"
)

// feedStaleAfter is how long after its last success a feed counts as incomplete,
// because "not affected" would then mean "not affected as of that run".
const feedStaleAfter = 7 * 24 * time.Hour

// exploitDataStaleAfter is how old the KEV and EPSS data may be before the
// response marks it stale. It is shorter than feedStaleAfter: KEV and EPSS both
// run daily and the priority tiers rest on their current values, so three
// missed days already leave the tiers on old data, while a completeness feed's
// answer stays true as of its last run.
const exploitDataStaleAfter = 3 * 24 * time.Hour

// FeedRow is one feed_sync_state row.
type FeedRow struct {
	Name          string
	CursorJSON    []byte
	LastSuccessAt *time.Time
}

// FeedStatus is one feed's completeness, as the response reports it.
type FeedStatus struct {
	Name          string     `json:"name"`
	Complete      bool       `json:"complete"`
	LastSuccessAt *time.Time `json:"last_success_at"`
}

// walkFinished reads, from each feed's cursor, whether a full walk has finished.
// Each mirrors the JSON key its adapter writes: the GHSA cursor's since, set
// once a sync completes; the OSV cursor's last_modified, zero until the first
// backfill completes; and the NVD cursor's caught_up.
var walkFinished = map[string]func(cursor []byte) bool{
	feedGHSA: func(cursor []byte) bool {
		var c struct {
			Since string `json:"since"`
		}
		return json.Unmarshal(cursor, &c) == nil && c.Since != ""
	},
	feedOSV: func(cursor []byte) bool {
		var c struct {
			LastModified time.Time `json:"last_modified"`
		}
		return json.Unmarshal(cursor, &c) == nil && !c.LastModified.IsZero()
	},
	feedNVD: func(cursor []byte) bool {
		var c struct {
			CaughtUp bool `json:"caught_up"`
		}
		return json.Unmarshal(cursor, &c) == nil && c.CaughtUp
	},
}

// ExploitData is how fresh the CISA KEV and EPSS data behind the priority tiers
// is. EPSSScoreDate is the UTC calendar date (YYYY-MM-DD) of the model run
// timestamp in the EPSS cursor, which the last successful EPSS run recorded.
// The feed commits scores in batches and records the cursor only when a run
// succeeds, so during a run, or after one stops partway, some stored scores can
// come from a later model run.
type ExploitData struct {
	KEVLastSuccessAt  *time.Time `json:"kev_last_success_at"`
	EPSSLastSuccessAt *time.Time `json:"epss_last_success_at"`
	EPSSScoreDate     *string    `json:"epss_score_date"`
	Stale             bool       `json:"stale"`
}

// FeedNames returns the feeds FeedStatuses reports on, sorted.
func FeedNames() []string {
	return slices.Sorted(maps.Keys(walkFinished))
}

// SyncStateNames returns the feed_sync_state rows a version check reads, sorted:
// the feeds FeedStatuses reports on and the KEV and EPSS feeds ExploitDataStatus
// reads.
func SyncStateNames() []string {
	return slices.Sorted(slices.Values(append(FeedNames(), feedKEV, feedEPSS)))
}

// ExploitDataStatus returns the freshness of the KEV and EPSS data from their
// feed_sync_state rows. The data is stale when the KEV or EPSS feed has no
// success within exploitDataStaleAfter of now, or when the EPSS cursor's
// score_date (the model run timestamp the last successful run recorded) is
// absent, cannot be read, or is older than that. The full timestamp is
// compared, not the calendar date EPSSScoreDate reports. An EPSS run that re-reads an old score file
// succeeds but keeps the old score date, so the score date decides. Rows for
// other feeds are ignored.
func ExploitDataStatus(rows []FeedRow, now time.Time) ExploitData {
	var (
		data      ExploitData
		scoreTime time.Time
	)
	for _, row := range rows {
		switch row.Name {
		case feedKEV:
			data.KEVLastSuccessAt = row.LastSuccessAt
		case feedEPSS:
			data.EPSSLastSuccessAt = row.LastSuccessAt
			scoreTime = epssScoreTime(row.CursorJSON)
			if !scoreTime.IsZero() {
				date := scoreTime.UTC().Format(time.DateOnly)
				data.EPSSScoreDate = &date
			}
		}
	}
	fresh := func(at *time.Time) bool { return at != nil && now.Sub(*at) <= exploitDataStaleAfter }
	data.Stale = !fresh(data.KEVLastSuccessAt) || !fresh(data.EPSSLastSuccessAt) ||
		scoreTime.IsZero() || !fresh(&scoreTime)
	return data
}

// epssScoreTime reads the score_date the EPSS adapter writes in its cursor, the
// timestamp as the score file gave it, with the parser the adapter accepts it
// with (a timestamp with no zone is UTC). It returns the zero time when the
// cursor has none or it cannot be read.
func epssScoreTime(cursor []byte) time.Time {
	var c struct {
		ScoreDate string `json:"score_date"`
	}
	if json.Unmarshal(cursor, &c) != nil {
		return time.Time{}
	}
	return feed.ParseTime(c.ScoreDate)
}

// FeedStatuses returns the status of ghsa, osv and nvd, each present. A feed is
// complete when its walk has finished and its last success is no more than 7
// days before now. A feed with no row, a cursor that cannot be read, or no
// success is incomplete. Rows for other feeds are ignored.
func FeedStatuses(rows []FeedRow, now time.Time) map[string]FeedStatus {
	statuses := make(map[string]FeedStatus, len(walkFinished))
	for name := range walkFinished {
		statuses[name] = FeedStatus{Name: name}
	}
	for _, row := range rows {
		finished, ok := walkFinished[row.Name]
		if !ok {
			continue
		}
		statuses[row.Name] = FeedStatus{
			Name:          row.Name,
			Complete:      row.LastSuccessAt != nil && now.Sub(*row.LastSuccessAt) <= feedStaleAfter && finished(row.CursorJSON),
			LastSuccessAt: row.LastSuccessAt,
		}
	}
	return statuses
}

// feedsFor returns the feeds an item's answer depends on, sorted by name: OSV
// alone for a distro package, which only OSV holds and which reads no CNA rows;
// GHSA, OSV and NVD (for CNA package rows) for any other package; NVD for a CPE.
// An invalid item depends on none.
func feedsFor(item Item) []string {
	switch {
	case item.Package != nil && ecosystem.IsDistro(item.Package.Ecosystem):
		return []string{feedOSV}
	case item.Package != nil:
		return []string{feedGHSA, feedNVD, feedOSV}
	case item.Product != nil:
		return []string{feedNVD}
	}
	return nil
}
