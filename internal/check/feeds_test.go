// ABOUTME: Tests feed completeness (a finished walk and a success within 7 days) and KEV and EPSS freshness (3 days).
// ABOUTME: Completeness cursors are marshalled from the adapters' own Cursor types, so a renamed JSON key fails here.
package check

import (
	"encoding/json"
	"maps"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/scarson/cvert-ops/internal/feed/ghsa"
	"github.com/scarson/cvert-ops/internal/feed/nvd"
	"github.com/scarson/cvert-ops/internal/feed/osv"
)

var feedNow = time.Date(2026, 11, 10, 12, 0, 0, 0, time.UTC)

func marshalCursor(t *testing.T, cursor any) []byte {
	t.Helper()
	b, err := json.Marshal(cursor)
	if err != nil {
		t.Fatalf("marshal %+v: %v", cursor, err)
	}
	return b
}

func ago(d time.Duration) *time.Time {
	at := feedNow.Add(-d)
	return &at
}

// finishedCursors returns, for each feed, a cursor whose walk has finished.
func finishedCursors(t *testing.T) map[string][]byte {
	return map[string][]byte{
		ghsa.SourceName: marshalCursor(t, ghsa.Cursor{Since: "2026-11-09T00:00:00Z"}),
		osv.SourceName:  marshalCursor(t, osv.Cursor{LastModified: feedNow.Add(-time.Hour)}),
		nvd.SourceName:  marshalCursor(t, nvd.Cursor{CaughtUp: true}),
	}
}

func TestFeedStatusesWalkFinished(t *testing.T) {
	t.Parallel()
	finished := finishedCursors(t)
	tests := []struct {
		name   string
		feed   string
		cursor []byte
		want   bool
	}{
		{"GHSA with since", ghsa.SourceName, finished[ghsa.SourceName], true},
		{"GHSA without since", ghsa.SourceName, marshalCursor(t, ghsa.Cursor{After: "page2"}), false},
		{"OSV with last_modified", osv.SourceName, finished[osv.SourceName], true},
		{"OSV during its first backfill", osv.SourceName, marshalCursor(t, osv.Cursor{After: "a.json", Snapshot: feedNow}), false},
		{"NVD caught up", nvd.SourceName, finished[nvd.SourceName], true},
		{"NVD walking", nvd.SourceName, marshalCursor(t, nvd.Cursor{WindowStart: feedNow, StartIndex: 2000}), false},
		{"unparseable cursor", nvd.SourceName, []byte(`{"caught_up":`), false},
		{"empty cursor", ghsa.SourceName, nil, false},
		{"JSON null cursor", osv.SourceName, []byte(`null`), false},
		{"OSV last_modified that is not a time", osv.SourceName, []byte(`{"last_modified":"soon"}`), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := FeedStatuses([]FeedRow{{Name: tt.feed, CursorJSON: tt.cursor, LastSuccessAt: ago(time.Hour)}}, feedNow)
			if got[tt.feed].Complete != tt.want {
				t.Errorf("complete = %v, want %v (cursor %s)", got[tt.feed].Complete, tt.want, tt.cursor)
			}
		})
	}
}

func TestFeedStatusesStaleness(t *testing.T) {
	t.Parallel()
	cursor := finishedCursors(t)[nvd.SourceName]
	tests := []struct {
		name        string
		lastSuccess *time.Time
		want        bool
	}{
		{"an hour ago", ago(time.Hour), true},
		{"exactly 7 days ago", ago(7 * 24 * time.Hour), true},
		{"just over 7 days ago", ago(7*24*time.Hour + time.Second), false},
		{"never succeeded", nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := FeedStatuses([]FeedRow{{Name: nvd.SourceName, CursorJSON: cursor, LastSuccessAt: tt.lastSuccess}}, feedNow)
			want := FeedStatus{Name: nvd.SourceName, Complete: tt.want, LastSuccessAt: tt.lastSuccess}
			if !reflect.DeepEqual(got[nvd.SourceName], want) {
				t.Errorf("status = %+v, want %+v", got[nvd.SourceName], want)
			}
		})
	}
}

// TestFeedStatusesListsEveryCheckFeed checks that ghsa, osv and nvd always
// appear, incomplete when they have no row, and that other feeds do not.
func TestFeedStatusesListsEveryCheckFeed(t *testing.T) {
	t.Parallel()
	got := FeedStatuses([]FeedRow{
		{Name: "kev", CursorJSON: []byte(`{}`), LastSuccessAt: ago(time.Hour)},
		{Name: osv.SourceName, CursorJSON: finishedCursors(t)[osv.SourceName], LastSuccessAt: ago(time.Hour)},
	}, feedNow)
	want := map[string]FeedStatus{
		"ghsa": {Name: "ghsa"},
		"osv":  {Name: "osv", Complete: true, LastSuccessAt: ago(time.Hour)},
		"nvd":  {Name: "nvd"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("FeedStatuses = %+v, want %+v", got, want)
	}
}

// TestFeedNames checks that FeedNames are the feeds FeedStatuses reports on,
// sorted.
func TestFeedNames(t *testing.T) {
	t.Parallel()
	if got, want := FeedNames(), []string{"ghsa", "nvd", "osv"}; !reflect.DeepEqual(got, want) {
		t.Errorf("FeedNames() = %v, want %v", got, want)
	}
	statuses := FeedStatuses(nil, feedNow)
	if got := slices.Sorted(maps.Keys(statuses)); !reflect.DeepEqual(got, FeedNames()) {
		t.Errorf("FeedStatuses reports on %v, FeedNames() = %v", got, FeedNames())
	}
	names := FeedNames()
	names[0] = "changed"
	if FeedNames()[0] != "ghsa" {
		t.Error("FeedNames returned a slice the caller can change")
	}
}

// TestSyncStateNames checks that the store reads the rows of every feed
// FeedStatuses reports on and of the two exploit feeds, sorted.
func TestSyncStateNames(t *testing.T) {
	t.Parallel()
	if got, want := SyncStateNames(), []string{"epss", "ghsa", "kev", "nvd", "osv"}; !reflect.DeepEqual(got, want) {
		t.Errorf("SyncStateNames() = %v, want %v", got, want)
	}
	for _, name := range FeedNames() {
		if !slices.Contains(SyncStateNames(), name) {
			t.Errorf("SyncStateNames() lacks %s, which FeedStatuses reports on", name)
		}
	}
	names := SyncStateNames()
	names[0] = "changed"
	if SyncStateNames()[0] != "epss" {
		t.Error("SyncStateNames returned a slice the caller can change")
	}
}

// epssCursor is an EPSS cursor holding scoreDate, with the JSON keys of
// epss.Cursor, which this package cannot import: the EPSS adapter depends on it.
func epssCursor(scoreDate string) []byte {
	return []byte(`{"score_date":"` + scoreDate + `","model_version":"v2025.03.14"}`)
}

// kevCursor is a KEV cursor as the KEV adapter writes it. ExploitDataStatus
// does not read it.
var kevCursor = []byte(`{"catalog_version":"2026.11.09","date_released":"2026-11-09T18:00:00.000Z"}`)

func dateOf(s string) *string { return &s }

func TestExploitDataStatus(t *testing.T) {
	t.Parallel()
	const threeDays = 3 * 24 * time.Hour
	kevRow := func(lastSuccess *time.Time) FeedRow {
		return FeedRow{Name: "kev", CursorJSON: kevCursor, LastSuccessAt: lastSuccess}
	}
	epssRow := func(cursor []byte, lastSuccess *time.Time) FeedRow {
		return FeedRow{Name: "epss", CursorJSON: cursor, LastSuccessAt: lastSuccess}
	}
	// feedNow is 2026-11-10T12:00:00Z.
	freshEPSS := epssRow(epssCursor("2026-11-10T00:00:00Z"), ago(time.Hour))
	fresh := ExploitData{KEVLastSuccessAt: ago(time.Hour), EPSSLastSuccessAt: ago(time.Hour), EPSSScoreDate: dateOf("2026-11-10")}

	tests := []struct {
		name string
		rows []FeedRow
		want ExploitData
	}{
		{"both fresh", []FeedRow{kevRow(ago(time.Hour)), freshEPSS}, fresh},
		{"no rows", nil, ExploitData{Stale: true}},
		{"KEV never succeeded", []FeedRow{kevRow(nil), freshEPSS},
			ExploitData{EPSSLastSuccessAt: ago(time.Hour), EPSSScoreDate: dateOf("2026-11-10"), Stale: true}},
		{"KEV has no row", []FeedRow{freshEPSS},
			ExploitData{EPSSLastSuccessAt: ago(time.Hour), EPSSScoreDate: dateOf("2026-11-10"), Stale: true}},
		{"KEV succeeded exactly 3 days ago", []FeedRow{kevRow(ago(threeDays)), freshEPSS},
			ExploitData{KEVLastSuccessAt: ago(threeDays), EPSSLastSuccessAt: ago(time.Hour), EPSSScoreDate: dateOf("2026-11-10")}},
		{"KEV succeeded just over 3 days ago", []FeedRow{kevRow(ago(threeDays + time.Second)), freshEPSS},
			ExploitData{KEVLastSuccessAt: ago(threeDays + time.Second), EPSSLastSuccessAt: ago(time.Hour),
				EPSSScoreDate: dateOf("2026-11-10"), Stale: true}},
		{"EPSS never succeeded", []FeedRow{kevRow(ago(time.Hour)), epssRow(epssCursor("2026-11-10T00:00:00Z"), nil)},
			ExploitData{KEVLastSuccessAt: ago(time.Hour), EPSSScoreDate: dateOf("2026-11-10"), Stale: true}},
		{"EPSS has no row", []FeedRow{kevRow(ago(time.Hour))},
			ExploitData{KEVLastSuccessAt: ago(time.Hour), Stale: true}},
		{"EPSS succeeded exactly 3 days ago", []FeedRow{kevRow(ago(time.Hour)),
			epssRow(epssCursor("2026-11-10T00:00:00Z"), ago(threeDays))},
			ExploitData{KEVLastSuccessAt: ago(time.Hour), EPSSLastSuccessAt: ago(threeDays), EPSSScoreDate: dateOf("2026-11-10")}},
		{"EPSS succeeded just over 3 days ago", []FeedRow{kevRow(ago(time.Hour)),
			epssRow(epssCursor("2026-11-10T00:00:00Z"), ago(threeDays+time.Second))},
			ExploitData{KEVLastSuccessAt: ago(time.Hour), EPSSLastSuccessAt: ago(threeDays + time.Second),
				EPSSScoreDate: dateOf("2026-11-10"), Stale: true}},
		// A successful EPSS run that re-reads an old score file keeps the old
		// score date in its cursor.
		{"scores from a model run just over 3 days old", []FeedRow{kevRow(ago(time.Hour)),
			epssRow(epssCursor("2026-11-07T11:59:59Z"), ago(time.Hour))},
			ExploitData{KEVLastSuccessAt: ago(time.Hour), EPSSLastSuccessAt: ago(time.Hour), EPSSScoreDate: dateOf("2026-11-07"), Stale: true}},
		{"scores from a model run exactly 3 days old", []FeedRow{kevRow(ago(time.Hour)),
			epssRow(epssCursor("2026-11-07T12:00:00Z"), ago(time.Hour))},
			ExploitData{KEVLastSuccessAt: ago(time.Hour), EPSSLastSuccessAt: ago(time.Hour), EPSSScoreDate: dateOf("2026-11-07")}},
		{"score date reported as its UTC date", []FeedRow{kevRow(ago(time.Hour)),
			epssRow(epssCursor("2026-11-10T01:00:00+05:00"), ago(time.Hour))},
			ExploitData{KEVLastSuccessAt: ago(time.Hour), EPSSLastSuccessAt: ago(time.Hour), EPSSScoreDate: dateOf("2026-11-09")}},
		// The EPSS adapter accepts any layout feed.ParseTime reads and stores the
		// score date as the file gave it.
		{"score date with no zone, read as UTC", []FeedRow{kevRow(ago(time.Hour)),
			epssRow(epssCursor("2026-11-10T00:00:00"), ago(time.Hour))}, fresh},
		{"score date with no time", []FeedRow{kevRow(ago(time.Hour)),
			epssRow(epssCursor("2026-11-10"), ago(time.Hour))}, fresh},
		{"EPSS cursor without a score date", []FeedRow{kevRow(ago(time.Hour)), epssRow([]byte(`{}`), ago(time.Hour))},
			ExploitData{KEVLastSuccessAt: ago(time.Hour), EPSSLastSuccessAt: ago(time.Hour), Stale: true}},
		{"empty score date", []FeedRow{kevRow(ago(time.Hour)), epssRow(epssCursor(""), ago(time.Hour))},
			ExploitData{KEVLastSuccessAt: ago(time.Hour), EPSSLastSuccessAt: ago(time.Hour), Stale: true}},
		{"score date that is not a time", []FeedRow{kevRow(ago(time.Hour)), epssRow(epssCursor("soon"), ago(time.Hour))},
			ExploitData{KEVLastSuccessAt: ago(time.Hour), EPSSLastSuccessAt: ago(time.Hour), Stale: true}},
		{"unparseable EPSS cursor", []FeedRow{kevRow(ago(time.Hour)), epssRow([]byte(`{"score_date":`), ago(time.Hour))},
			ExploitData{KEVLastSuccessAt: ago(time.Hour), EPSSLastSuccessAt: ago(time.Hour), Stale: true}},
		{"JSON null EPSS cursor", []FeedRow{kevRow(ago(time.Hour)), epssRow([]byte(`null`), ago(time.Hour))},
			ExploitData{KEVLastSuccessAt: ago(time.Hour), EPSSLastSuccessAt: ago(time.Hour), Stale: true}},
		{"no EPSS cursor", []FeedRow{kevRow(ago(time.Hour)), epssRow(nil, ago(time.Hour))},
			ExploitData{KEVLastSuccessAt: ago(time.Hour), EPSSLastSuccessAt: ago(time.Hour), Stale: true}},
		{"other feeds' rows ignored", []FeedRow{
			{Name: "nvd", CursorJSON: epssCursor("2026-01-01T00:00:00Z"), LastSuccessAt: ago(30 * 24 * time.Hour)},
			kevRow(ago(time.Hour)), freshEPSS,
			{Name: "ghsa", LastSuccessAt: nil},
		}, fresh},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := ExploitDataStatus(tt.rows, feedNow); !reflect.DeepEqual(got, tt.want) {
				t.Errorf("ExploitDataStatus = %s, want %s", describeExploitData(got), describeExploitData(tt.want))
			}
		})
	}
}

// describeExploitData shows e with its pointers followed.
func describeExploitData(e ExploitData) string {
	b, err := json.Marshal(e)
	if err != nil {
		return err.Error()
	}
	return string(b)
}

func TestExploitDataJSON(t *testing.T) {
	t.Parallel()
	b, err := json.Marshal([]ExploitData{
		{KEVLastSuccessAt: ago(0), EPSSLastSuccessAt: ago(time.Hour), EPSSScoreDate: dateOf("2026-11-10")},
		{Stale: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := `[{"kev_last_success_at":"2026-11-10T12:00:00Z","epss_last_success_at":"2026-11-10T11:00:00Z",` +
		`"epss_score_date":"2026-11-10","stale":false},` +
		`{"kev_last_success_at":null,"epss_last_success_at":null,"epss_score_date":null,"stale":true}]`
	if string(b) != want {
		t.Errorf("JSON = %s, want %s", b, want)
	}
}

func TestFeedStatusJSON(t *testing.T) {
	t.Parallel()
	b, err := json.Marshal([]FeedStatus{
		{Name: "osv", Complete: true, LastSuccessAt: ago(0)},
		{Name: "nvd"},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := `[{"name":"osv","complete":true,"last_success_at":"2026-11-10T12:00:00Z"},` +
		`{"name":"nvd","complete":false,"last_success_at":null}]`
	if string(b) != want {
		t.Errorf("JSON = %s, want %s", b, want)
	}
}

// TestFeedsFor checks design section 5's dependency table.
func TestFeedsFor(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		item Item
		want []string
	}{
		{"distro package", Item{Package: &PackageRef{Ecosystem: "Ubuntu:26.04:LTS", Name: "php8.5"}}, []string{"osv"}},
		{"distro package without a release", Item{Package: &PackageRef{Ecosystem: "Wolfi", Name: "php"}}, []string{"osv"}},
		{"other package", Item{Package: &PackageRef{Ecosystem: "npm", Name: "fastify"}}, []string{"ghsa", "nvd", "osv"}},
		{"CPE", Item{Product: &ProductRef{Part: "a", Vendor: "nodejs", Product: "node.js"}}, []string{"nvd"}},
		{"invalid", Item{Error: &ItemError{Code: "invalid_form"}}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := feedsFor(tt.item); !reflect.DeepEqual(got, tt.want) {
				t.Errorf("feedsFor = %v, want %v", got, tt.want)
			}
		})
	}
}
