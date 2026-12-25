// ABOUTME: Integration tests for the watchlists of a digest report over HTTP: ownership, clearing, and deleted lists.
// ABOUTME: Also checks that a PATCH of unchanged schedule values keeps the next run, and what the audit record holds.
package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/testutil"
)

// watchlist creates a watchlist in org and returns its ID.
func (a *reportAPI) watchlist(t *testing.T, orgID uuid.UUID, name string) string {
	t.Helper()
	wl, err := a.db.CreateWatchlist(context.Background(), orgID, uuid.NullUUID{}, name, sql.NullString{})
	if err != nil {
		t.Fatalf("CreateWatchlist: %v", err)
	}
	return wl.ID.String()
}

func (a *reportAPI) deleteWatchlist(t *testing.T, id string) {
	t.Helper()
	if err := a.db.DeleteWatchlist(context.Background(), uuid.MustParse(a.orgID), uuid.MustParse(id)); err != nil {
		t.Fatalf("DeleteWatchlist: %v", err)
	}
}

func TestReportWatchlists(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	_, ts := newRegisterServer(t, db, "open")
	a := newReportAPI(t, db, ts)
	org := uuid.MustParse(a.orgID)
	otherOrg := db.MustCreateOrg(t, context.Background(), "OtherWatchlistOrg")

	first, second := a.watchlist(t, org, "First"), a.watchlist(t, org, "Second")
	foreign := a.watchlist(t, otherOrg.ID, "Foreign")
	deleted := a.watchlist(t, org, "Deleted")
	a.deleteWatchlist(t, deleted)

	const notOwned = "one or more watchlists do not exist in this organization, or one is listed twice"
	refused := []struct{ name, ids, message string }{
		{"another org's list", `["` + foreign + `"]`, notOwned},
		{"another org's list beside an own one", `["` + first + `","` + foreign + `"]`, notOwned},
		{"deleted list", `["` + deleted + `"]`, notOwned},
		{"no such list", `["` + uuid.NewString() + `"]`, notOwned},
		{"repeated list", `["` + first + `","` + first + `"]`, notOwned},
		{"list repeated in upper case", `["` + first + `","` + strings.ToUpper(first) + `"]`, notOwned},
		{"invalid UUID", `["bad"]`, "invalid watchlist_id: bad"},
	}
	for _, tc := range refused {
		t.Run("create with "+tc.name, func(t *testing.T) {
			body := fmt.Sprintf(`{"name":%q,"scheduled_time":"09:00","watchlist_ids":%s}`, tc.name, tc.ids)
			requireOneProblem(t, a.create(t, body, http.StatusUnprocessableEntity), "body.watchlist_ids", tc.message)
		})
		t.Run("patch to "+tc.name, func(t *testing.T) {
			created := a.createWith(t, "Patched to "+tc.name, `,"watchlist_ids":["`+first+`"]`)
			body := fmt.Sprintf(`{"name":"Renamed","watchlist_ids":%s}`, tc.ids)
			requireOneProblem(t, a.patch(t, created.ID, body, http.StatusUnprocessableEntity), "body.watchlist_ids", tc.message)
			if got := decodeReport(t, a.get(t, created.ID)); got.Name != created.Name || !slices.Equal(got.WatchlistIDs, created.WatchlistIDs) {
				t.Errorf("report after a refused PATCH = %q %v, want %q %v", got.Name, got.WatchlistIDs, created.Name, created.WatchlistIDs)
			}
		})
	}

	accepted := []struct {
		name, ids string
		want      []string
	}{
		{"own lists", `["` + first + `","` + second + `"]`, []string{first, second}},
		{"no list", `[]`, []string{}},
	}
	for _, tc := range accepted {
		t.Run("create with "+tc.name, func(t *testing.T) {
			created := a.createWith(t, tc.name, `,"watchlist_ids":`+tc.ids)
			if got := decodeReport(t, a.get(t, created.ID)).WatchlistIDs; !slices.Equal(got, tc.want) {
				t.Errorf("watchlist_ids = %v, want %v", got, tc.want)
			}
		})
		t.Run("patch to "+tc.name, func(t *testing.T) {
			created := a.createWith(t, "Patched to "+tc.name, `,"watchlist_ids":["`+second+`"]`)
			a.patch(t, created.ID, `{"watchlist_ids":`+tc.ids+`}`, http.StatusOK)
			if got := decodeReport(t, a.get(t, created.ID)).WatchlistIDs; !slices.Equal(got, tc.want) {
				t.Errorf("watchlist_ids = %v, want %v", got, tc.want)
			}
		})
	}

	// null is a field left out: no list on create, the stored ones on PATCH.
	t.Run("null", func(t *testing.T) {
		if got := a.createWith(t, "Created with null", `,"watchlist_ids":null`).WatchlistIDs; got == nil || len(got) != 0 {
			t.Errorf("watchlist_ids after a create with null = %#v, want an empty array", got)
		}
		created := a.createWith(t, "Patched to null", `,"watchlist_ids":["`+first+`"]`)
		if got := decodeReport(t, a.patch(t, created.ID, `{"watchlist_ids":null}`, http.StatusOK)).WatchlistIDs; !slices.Equal(got, []string{first}) {
			t.Errorf("watchlist_ids after a PATCH with null = %v, want the stored %v", got, first)
		}
	})

	// A PATCH without watchlist_ids keeps the stored lists and does not check them, so a
	// report can be renamed or paused after one of its lists was deleted.
	t.Run("rename after a list was deleted", func(t *testing.T) {
		list := a.watchlist(t, org, "Short-lived")
		created := a.createWith(t, "Before", `,"watchlist_ids":["`+list+`"]`)
		a.deleteWatchlist(t, list)
		got := decodeReport(t, a.patch(t, created.ID, `{"name":"After","status":"paused"}`, http.StatusOK))
		if got.Name != "After" || got.Status != "paused" || !slices.Equal(got.WatchlistIDs, []string{list}) {
			t.Errorf("report = %q %s %v, want After, paused, with its list kept", got.Name, got.Status, got.WatchlistIDs)
		}
	})
}

// TestPatchReport_UnchangedScheduleKeepsNextRun sends schedule fields with the values the
// report has, as a client that sends its whole form does. The next run must stay: while a
// run is due, recalculating it would skip that run.
func TestPatchReport_UnchangedScheduleKeepsNextRun(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	_, ts := newRegisterServer(t, db, "open")
	a := newReportAPI(t, db, ts)
	const weekly = `,"frequency":"weekly","weekday":"monday"`
	due := time.Now().UTC().Add(-time.Minute).Truncate(time.Second)

	for _, tc := range []struct{ name, before, patch string }{
		{"whole weekly schedule", weekly, `{"scheduled_time":"09:00:00","timezone":"America/New_York","frequency":"weekly","weekday":"monday","status":"active"}`},
		{"whole daily schedule", "", `{"scheduled_time":"09:00:00","timezone":"America/New_York","frequency":"daily"}`},
		{"time without seconds", "", `{"scheduled_time":"09:00"}`},
		{"time zone", "", `{"timezone":"America/New_York"}`},
		{"frequency", weekly, `{"frequency":"weekly"}`},
		{"weekday", weekly, `{"weekday":"monday"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			created := a.createWith(t, tc.name, tc.before)
			if _, err := db.DB().ExecContext(context.Background(),
				`UPDATE scheduled_reports SET next_run_at = $2 WHERE id = $1`, created.ID, due); err != nil {
				t.Fatalf("make report due: %v", err)
			}
			got := decodeReport(t, a.patch(t, created.ID, tc.patch, http.StatusOK))
			if want := due.Format(time.RFC3339); got.NextRunAt != want {
				t.Errorf("next_run_at = %s, want it unchanged (%s)", got.NextRunAt, want)
			}
			if got.ScheduledTime != created.ScheduledTime || got.Timezone != created.Timezone || got.Frequency != created.Frequency ||
				!reflect.DeepEqual(got.Weekday, created.Weekday) {
				t.Errorf("schedule = %+v, want that of %+v", got, created)
			}
		})
	}
}

// TestReport_AuditStates changes one field that decides what a digest holds or whether it
// is sent, and checks that the audit entry shows the change.
func TestReport_AuditStates(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	_, ts, aw := newAuditServer(t, db)
	a := newReportAPI(t, db, ts)
	org := uuid.MustParse(a.orgID)
	list := a.watchlist(t, org, "Audited")

	decode := func(t *testing.T, state json.RawMessage) map[string]any {
		t.Helper()
		var members map[string]any
		if err := json.Unmarshal(state, &members); err != nil {
			t.Fatalf("decode audit state %s: %v", state, err)
		}
		return members
	}
	created := a.createWith(t, "Audited", "")
	a.patch(t, created.ID, `{"watchlist_ids":["`+list+`"],"severity_threshold":"high","send_on_empty":false,"ai_summary":true}`, http.StatusOK)
	aw.Flush()

	before := map[string]any{"watchlist_ids": []any{}, "severity_threshold": nil, "send_on_empty": true, "ai_summary": false}
	after := map[string]any{"watchlist_ids": []any{list}, "severity_threshold": "high", "send_on_empty": false, "ai_summary": true}
	create := findAuditEntry(t, db, org, "report", "create")
	update := findAuditEntry(t, db, org, "report", "update")
	if create == nil || update == nil {
		t.Fatalf("audit entries: create %v, update %v, want both", create, update)
	}
	for _, tc := range []struct {
		label string
		state json.RawMessage
		want  map[string]any
	}{
		{"create", create.NewState, before},
		{"update, old", update.OldState, before},
		{"update, new", update.NewState, after},
	} {
		got := decode(t, tc.state)
		for key, want := range tc.want {
			if v, ok := got[key]; !ok || !reflect.DeepEqual(v, want) {
				t.Errorf("%s: %s = %v (present %v), want %v", tc.label, key, v, ok, want)
			}
		}
	}
}
