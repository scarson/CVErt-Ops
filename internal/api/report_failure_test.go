// ABOUTME: Integration test for the last failed digest run of a report over HTTP.
// ABOUTME: Every operation that returns a report gives the time and the cause, and leaves both out when no run failed.
package api

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
)

func TestReportLastFailure(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	db := testutil.NewTestDB(t)
	_, ts := newRegisterServer(t, db, "open")
	a := newReportAPI(t, db, ts)
	orgID := uuid.MustParse(a.orgID)
	healthy, failing := a.createWith(t, "Healthy", ""), a.createWith(t, "Failing", "")

	stored, err := db.GetScheduledReport(ctx, orgID, uuid.MustParse(failing.ID))
	if err != nil || stored == nil {
		t.Fatalf("GetScheduledReport = %v, %v", stored, err)
	}
	if err := db.RecordDigestFailure(ctx, orgID, stored.ID, stored.UpdatedAt, store.DigestFailureTimeout); err != nil {
		t.Fatalf("RecordDigestFailure: %v", err)
	}
	stored, err = db.GetScheduledReport(ctx, orgID, stored.ID)
	if err != nil || stored == nil {
		t.Fatalf("GetScheduledReport = %v, %v", stored, err)
	}
	want := `{"at":"` + stored.LastFailureAt.Time.Format(time.RFC3339) + `","cause":"timeout"}`

	requireFailure := func(what string, body []byte, want string) {
		t.Helper()
		var members map[string]json.RawMessage
		if err := json.Unmarshal(body, &members); err != nil {
			t.Fatalf("%s: decode %s: %v", what, body, err)
		}
		if got := string(members["last_failure"]); got != want {
			t.Errorf("%s: last_failure = %q, want %q", what, got, want)
		}
	}
	requireFailure("get", a.get(t, failing.ID), want)
	requireFailure("get of a healthy report", a.get(t, healthy.ID), "")
	requireFailure("patch", a.patch(t, failing.ID, `{"name":"Still failing"}`, http.StatusOK), want)

	resp := doListReports(t, ctx, ts, a.token, a.orgID)
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	var list struct {
		Items []json.RawMessage `json:"items"`
	}
	if err := json.Unmarshal(readReportBody(t, resp, http.StatusOK), &list); err != nil {
		t.Fatalf("decode list: %v", err)
	}
	if len(list.Items) != 2 {
		t.Fatalf("list has %d reports, want 2", len(list.Items))
	}
	for _, item := range list.Items {
		if decodeReport(t, item).ID == failing.ID {
			requireFailure("list", item, want)
		} else {
			requireFailure("list, healthy report", item, "")
		}
	}
}
