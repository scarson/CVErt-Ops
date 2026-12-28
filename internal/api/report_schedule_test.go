// ABOUTME: Integration tests for the schedule of a digest report over HTTP: frequency, weekday, time and time zone.
// ABOUTME: Covers the accepted and refused combinations, the recalculated next run, name conflicts and the audit record.
package api

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// reportAPI calls the report routes of one org as its owner.
type reportAPI struct {
	db    *testutil.TestDB
	ts    *httptest.Server
	token string
	orgID string
}

func newReportAPI(t *testing.T, db *testutil.TestDB, ts *httptest.Server) *reportAPI {
	t.Helper()
	ctx := context.Background()
	reg := doRegister(t, ctx, ts, "reports@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "reports@example.com", "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec // G104
	// The tests send more requests than the default rate allows at once.
	if _, err := db.DB().ExecContext(ctx,
		`UPDATE organizations SET tier_overrides = '{"api_rate_limit": 100000}' WHERE id = $1`, reg.OrgID); err != nil {
		t.Fatalf("raise rate limit: %v", err)
	}
	return &reportAPI{db: db, ts: ts, token: cookieValue(loginResp, "access_token"), orgID: reg.OrgID}
}

// readReportBody returns resp's body after checking its status.
func readReportBody(t *testing.T, resp *http.Response, want int) []byte {
	t.Helper()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	if resp.StatusCode != want {
		t.Fatalf("status = %d, want %d (body %s)", resp.StatusCode, want, body)
	}
	return body
}

func (a *reportAPI) create(t *testing.T, body string, want int) []byte {
	t.Helper()
	resp := doCreateReport(t, context.Background(), a.ts, a.token, a.orgID, body)
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	return readReportBody(t, resp, want)
}

func (a *reportAPI) patch(t *testing.T, id, body string, want int) []byte {
	t.Helper()
	resp := doPatchReport(t, context.Background(), a.ts, a.token, a.orgID, id, body)
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	return readReportBody(t, resp, want)
}

func (a *reportAPI) get(t *testing.T, id string) []byte {
	t.Helper()
	resp := doGetReport(t, context.Background(), a.ts, a.token, a.orgID, id)
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	return readReportBody(t, resp, http.StatusOK)
}

// createWith creates a report at 09:00 New York time with extra JSON members, such as
// `,"frequency":"daily"`.
func (a *reportAPI) createWith(t *testing.T, name, extra string) reportEntry {
	t.Helper()
	body := fmt.Sprintf(`{"name":%q,"scheduled_time":"09:00","timezone":"America/New_York"%s}`, name, extra)
	return decodeReport(t, a.create(t, body, http.StatusCreated))
}

func decodeReport(t *testing.T, body []byte) reportEntry {
	t.Helper()
	var r reportEntry
	if err := json.Unmarshal(body, &r); err != nil {
		t.Fatalf("decode report %s: %v", body, err)
	}
	return r
}

// requireSchedule checks a report body's frequency and weekday (absent when daily), and
// that its next run is the first one after now that the body's own schedule allows.
func requireSchedule(t *testing.T, body []byte, frequency, weekday string) {
	t.Helper()
	r := decodeReport(t, body)
	if r.Frequency != frequency {
		t.Errorf("frequency = %q, want %q", r.Frequency, frequency)
	}
	var members map[string]json.RawMessage
	if err := json.Unmarshal(body, &members); err != nil {
		t.Fatalf("decode members: %v", err)
	}
	if weekday == "" {
		if raw, ok := members["weekday"]; ok {
			t.Errorf("weekday = %s, want it absent", raw)
		}
	} else if r.Weekday == nil || *r.Weekday != weekday {
		t.Errorf("weekday = %s, want %q", members["weekday"], weekday)
	}

	loc, err := time.LoadLocation(r.Timezone)
	if err != nil {
		t.Fatalf("LoadLocation(%q): %v", r.Timezone, err)
	}
	next, err := time.Parse(time.RFC3339, r.NextRunAt)
	if err != nil {
		t.Fatalf("parse next_run_at %q: %v", r.NextRunAt, err)
	}
	local := next.In(loc)
	if got := local.Format("15:04:05"); got != r.ScheduledTime {
		t.Errorf("next_run_at %s is %s in %s, want %s", r.NextRunAt, got, r.Timezone, r.ScheduledTime)
	}
	period := 24 * time.Hour
	if weekday != "" {
		period *= 7
		if !strings.EqualFold(local.Weekday().String(), weekday) {
			t.Errorf("next_run_at %s is a %s in %s, want %s", r.NextRunAt, local.Weekday(), r.Timezone, weekday)
		}
	}
	// A clock change can make a period an hour longer.
	if wait := time.Until(next); wait <= 0 || wait > period+time.Hour {
		t.Errorf("next_run_at %s is %v away, want within one period (%v)", r.NextRunAt, wait, period)
	}
}

func TestCreateReport_Schedule(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	_, ts := newRegisterServer(t, db, "open")
	a := newReportAPI(t, db, ts)

	accepted := []struct {
		name, extra        string
		frequency, weekday string
	}{
		{"no frequency", "", "daily", ""},
		{"null frequency and weekday", `,"frequency":null,"weekday":null`, "daily", ""},
		{"daily", `,"frequency":"daily"`, "daily", ""},
		{"weekly", `,"frequency":"weekly","weekday":"monday"`, "weekly", "monday"},
	}
	for _, tc := range accepted {
		t.Run(tc.name, func(t *testing.T) {
			created := a.createWith(t, tc.name, tc.extra)
			requireSchedule(t, a.get(t, created.ID), tc.frequency, tc.weekday)
		})
	}

	refused := []struct {
		name, extra       string
		location, message string
	}{
		{"weekly without a weekday", `,"frequency":"weekly"`, "body.weekday", "weekday is required for a weekly report"},
		{"daily with a weekday", `,"frequency":"daily","weekday":"monday"`, "body.weekday", "weekday applies only to a weekly report"},
		{"weekday without a frequency", `,"weekday":"monday"`, "body.weekday", "weekday applies only to a weekly report"},
		{"unknown frequency", `,"frequency":"monthly"`, "body.frequency", "frequency must be daily or weekly"},
		{"empty frequency", `,"frequency":""`, "body.frequency", "frequency must be daily or weekly"},
		{"unknown weekday", `,"frequency":"weekly","weekday":"mon"`, "body.weekday", "weekday must be monday, tuesday, wednesday, thursday, friday, saturday, or sunday"},
		{"weekday in another case", `,"frequency":"weekly","weekday":"Monday"`, "body.weekday", "weekday must be monday, tuesday, wednesday, thursday, friday, saturday, or sunday"},
		{"empty weekday", `,"frequency":"weekly","weekday":""`, "body.weekday", "weekday must be monday, tuesday, wednesday, thursday, friday, saturday, or sunday"},
	}
	for _, tc := range refused {
		t.Run(tc.name, func(t *testing.T) {
			body := fmt.Sprintf(`{"name":%q,"scheduled_time":"09:00","timezone":"UTC"%s}`, tc.name, tc.extra)
			requireOneProblem(t, a.create(t, body, http.StatusUnprocessableEntity), tc.location, tc.message)
		})
	}
	// Postgres would round the second of these times to 24:00:00, which no run can have.
	for _, at := range []string{"09:00:30.5", "23:59:59.9999999", "09:00:30,5"} {
		t.Run("time "+at, func(t *testing.T) {
			body := fmt.Sprintf(`{"name":%q,"scheduled_time":%q,"timezone":"UTC"}`, "time "+at, at)
			requireOneProblem(t, a.create(t, body, http.StatusUnprocessableEntity), "body.scheduled_time",
				fmt.Sprintf("scheduled_time must be HH:MM or HH:MM:SS, got %q", at))
		})
	}
	var stored int
	if err := db.DB().QueryRowContext(context.Background(), `SELECT count(*) FROM scheduled_reports`).Scan(&stored); err != nil {
		t.Fatalf("count reports: %v", err)
	}
	if stored != len(accepted) {
		t.Errorf("%d reports stored, want the %d accepted", stored, len(accepted))
	}
}

// refusedTimezones are names time.LoadLocation accepts that are not IANA time zones. Local
// and localtime are the server's own zone.
var refusedTimezones = []string{"Local", "localtime", "posixrules", "Factory", "./UTC", "America//New_York"}

func TestCreateReport_Timezone(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	_, ts := newRegisterServer(t, db, "open")
	a := newReportAPI(t, db, ts)

	accepted := []struct{ name, member, want string }{
		{"omitted", "", "UTC"},
		{"empty", `,"timezone":""`, "UTC"},
		{"white space", `,"timezone":" \t"`, "UTC"},
		{"alias", `,"timezone":"Asia/Calcutta"`, "Asia/Calcutta"},
	}
	for _, tc := range accepted {
		t.Run(tc.name, func(t *testing.T) {
			body := fmt.Sprintf(`{"name":%q,"scheduled_time":"09:00"%s}`, tc.name, tc.member)
			created := decodeReport(t, a.create(t, body, http.StatusCreated))
			if created.Timezone != tc.want {
				t.Errorf("timezone = %q, want %q", created.Timezone, tc.want)
			}
			requireSchedule(t, a.get(t, created.ID), "daily", "")
		})
	}
	for _, zone := range refusedTimezones {
		t.Run("refused "+zone, func(t *testing.T) {
			body := fmt.Sprintf(`{"name":%q,"scheduled_time":"09:00","timezone":%q}`, "refused "+zone, zone)
			requireOneProblem(t, a.create(t, body, http.StatusUnprocessableEntity), "body.timezone", "invalid timezone")
		})
	}
}

// TestPatchReport_Timezone checks that a PATCH refuses a blank time zone, which has no
// default there, and the names create refuses.
func TestPatchReport_Timezone(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	_, ts := newRegisterServer(t, db, "open")
	a := newReportAPI(t, db, ts)
	created := a.createWith(t, "Zoned", "")
	before := a.get(t, created.ID)

	for _, zone := range append([]string{"", " "}, refusedTimezones...) {
		t.Run(fmt.Sprintf("refused %q", zone), func(t *testing.T) {
			body := fmt.Sprintf(`{"timezone":%q}`, zone)
			requireOneProblem(t, a.patch(t, created.ID, body, http.StatusUnprocessableEntity), "body.timezone", "invalid timezone")
			if after := a.get(t, created.ID); string(after) != string(before) {
				t.Errorf("report after a refused PATCH = %s, want it unchanged: %s", after, before)
			}
		})
	}
	if got := decodeReport(t, a.patch(t, created.ID, `{"timezone":"US/Pacific"}`, http.StatusOK)); got.Timezone != "US/Pacific" {
		t.Errorf("timezone = %q, want US/Pacific", got.Timezone)
	}
}

// requireOneProblem checks that a problem body has one error, at location with message.
func requireOneProblem(t *testing.T, body []byte, location, message string) {
	t.Helper()
	var p struct {
		Errors []struct {
			Location string `json:"location"`
			Message  string `json:"message"`
		} `json:"errors"`
	}
	if err := json.Unmarshal(body, &p); err != nil {
		t.Fatalf("decode problem %s: %v", body, err)
	}
	if len(p.Errors) != 1 || p.Errors[0].Location != location || p.Errors[0].Message != message {
		t.Errorf("errors = %+v, want one at %s: %s", p.Errors, location, message)
	}
}

func TestPatchReport_Schedule(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	_, ts := newRegisterServer(t, db, "open")
	a := newReportAPI(t, db, ts)
	const weekly = `,"frequency":"weekly","weekday":"monday"`
	// Stands for a next_run_at that a digest run set: no schedule here gives it, so a
	// report still has it only when the PATCH did not recalculate.
	marker := time.Date(2099, 1, 1, 12, 34, 56, 0, time.UTC)
	setNextRun := func(t *testing.T, id string) {
		t.Helper()
		if _, err := db.DB().ExecContext(context.Background(),
			`UPDATE scheduled_reports SET next_run_at = $2 WHERE id = $1`, id, marker); err != nil {
			t.Fatalf("set next_run_at: %v", err)
		}
	}

	recalculated := []struct {
		name, before, patch string
		frequency, weekday  string
	}{
		{"weekly to daily", weekly, `{"frequency":"daily"}`, "daily", ""},
		{"weekly to another weekday", weekly, `{"weekday":"friday"}`, "weekly", "friday"},
		{"weekly to weekly on another weekday", weekly, `{"frequency":"weekly","weekday":"friday"}`, "weekly", "friday"},
		{"weekly to weekly at another time", weekly, `{"frequency":"weekly","scheduled_time":"18:30"}`, "weekly", "monday"},
		{"weekly at another time", weekly, `{"scheduled_time":"18:30"}`, "weekly", "monday"},
		{"weekly in another time zone", weekly, `{"timezone":"Asia/Tokyo"}`, "weekly", "monday"},
		{"weekly with everything changed", weekly, `{"frequency":"weekly","weekday":"sunday","scheduled_time":"23:15","timezone":"Pacific/Auckland"}`, "weekly", "sunday"},
		{"daily to weekly", "", `{"frequency":"weekly","weekday":"friday"}`, "weekly", "friday"},
		{"daily at another time", "", `{"scheduled_time":"18:30"}`, "daily", ""},
		{"daily to daily in another time zone", "", `{"frequency":"daily","scheduled_time":"09:00","timezone":"Asia/Tokyo"}`, "daily", ""},
		{"daily in another time zone", "", `{"timezone":"Asia/Tokyo"}`, "daily", ""},
	}
	for _, tc := range recalculated {
		t.Run(tc.name, func(t *testing.T) {
			created := a.createWith(t, tc.name, tc.before)
			setNextRun(t, created.ID)
			requireSchedule(t, a.patch(t, created.ID, tc.patch, http.StatusOK), tc.frequency, tc.weekday)
			requireSchedule(t, a.get(t, created.ID), tc.frequency, tc.weekday)
		})
	}

	t.Run("weekly unpaused", func(t *testing.T) {
		created := a.createWith(t, "weekly unpaused", weekly)
		setNextRun(t, created.ID)
		paused := decodeReport(t, a.patch(t, created.ID, `{"status":"paused"}`, http.StatusOK))
		if want := marker.Format(time.RFC3339); paused.NextRunAt != want {
			t.Errorf("next_run_at after pausing = %s, want it unchanged (%s)", paused.NextRunAt, want)
		}
		requireSchedule(t, a.patch(t, created.ID, `{"status":"active"}`, http.StatusOK), "weekly", "monday")
	})
	// A client that sends its whole form unpauses with the schedule the report has.
	t.Run("weekly unpaused with its schedule", func(t *testing.T) {
		created := a.createWith(t, "weekly unpaused with its schedule", weekly)
		a.patch(t, created.ID, `{"status":"paused"}`, http.StatusOK)
		setNextRun(t, created.ID)
		requireSchedule(t, a.patch(t, created.ID,
			`{"status":"active","scheduled_time":"09:00:00","timezone":"America/New_York","frequency":"weekly","weekday":"monday"}`, http.StatusOK), "weekly", "monday")
	})

	// A PATCH that leaves the schedule alone keeps next_run_at.
	t.Run("other fields", func(t *testing.T) {
		created := a.createWith(t, "other fields", weekly)
		setNextRun(t, created.ID)
		got := decodeReport(t, a.patch(t, created.ID,
			`{"name":"other fields renamed","severity_threshold":"high","send_on_empty":false,"status":"active"}`, http.StatusOK))
		if want := marker.Format(time.RFC3339); got.NextRunAt != want {
			t.Errorf("next_run_at = %s, want it unchanged (%s)", got.NextRunAt, want)
		}
		if got.Name != "other fields renamed" || got.SendOnEmpty || got.Frequency != "weekly" || got.Weekday == nil || *got.Weekday != "monday" {
			t.Errorf("report = %+v, want the renamed weekly report on monday with send_on_empty false", got)
		}
	})

	const weekdayList = "weekday must be monday, tuesday, wednesday, thursday, friday, saturday, or sunday"
	refused := []struct {
		name, before, patch string
		location, message   string
	}{
		{"daily to weekly without a weekday", "", `{"frequency":"weekly"}`, "body.weekday", "weekday is required for a weekly report"},
		{"weekday on a daily report", "", `{"weekday":"friday"}`, "body.weekday", "weekday applies only to a weekly report"},
		{"weekly to daily with a weekday", weekly, `{"frequency":"daily","weekday":"monday"}`, "body.weekday", "weekday applies only to a weekly report"},
		{"patch to an unknown frequency", weekly, `{"frequency":"monthly"}`, "body.frequency", "frequency must be daily or weekly"},
		{"patch to an empty frequency", weekly, `{"frequency":""}`, "body.frequency", "frequency must be daily or weekly"},
		{"patch to an unknown weekday", weekly, `{"weekday":"Friday"}`, "body.weekday", weekdayList},
		{"patch to an empty weekday", weekly, `{"weekday":""}`, "body.weekday", weekdayList},
		{"patch to a time that does not parse", weekly, `{"scheduled_time":"9am","weekday":"friday"}`, "body.scheduled_time", `scheduled_time must be HH:MM or HH:MM:SS, got "9am"`},
		{"patch to a time with a fraction", weekly, `{"scheduled_time":"23:59:59.9999999"}`, "body.scheduled_time", `scheduled_time must be HH:MM or HH:MM:SS, got "23:59:59.9999999"`},
		{"patch to a blank name", weekly, `{"name":" \t","weekday":"friday"}`, "body.name", "name must not be empty"},
	}
	for _, tc := range refused {
		t.Run(tc.name, func(t *testing.T) {
			created := a.createWith(t, tc.name, tc.before)
			setNextRun(t, created.ID)
			before := a.get(t, created.ID)
			requireOneProblem(t, a.patch(t, created.ID, tc.patch, http.StatusUnprocessableEntity), tc.location, tc.message)
			if after := a.get(t, created.ID); string(after) != string(before) {
				t.Errorf("report after a refused PATCH = %s, want it unchanged: %s", after, before)
			}
		})
	}
}

// patchUntilLockWait sends a PATCH in the background and returns once waiters PATCHes wait
// for the report's row lock.
func (a *reportAPI) patchUntilLockWait(t *testing.T, ctx context.Context, id, body string, waiters int) <-chan lockedResponse {
	t.Helper()
	return sendUntilLockWait(t, ctx, a.db, a.ts, http.MethodPatch, "/api/v1/orgs/"+a.orgID+"/reports/"+id, body,
		[]*http.Cookie{requestCookie("access_token", a.token)}, "ScheduledReport", waiters)
}

// TestPatchReport_ConcurrentPatchesKeepEachOthersFields sends two PATCHes of different
// fields while the report's row is locked. Both are applied, whichever runs first, and the
// next run is that of the schedule they add up to.
func TestPatchReport_ConcurrentPatchesKeepEachOthersFields(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	_, ts := newRegisterServer(t, db, "open")
	a := newReportAPI(t, db, ts)
	ctx := context.Background()
	created := a.createWith(t, "Shared", "")

	tx := holdLock(t, ctx, db, "SELECT 1 FROM scheduled_reports WHERE id = $1 FOR UPDATE", created.ID)
	var responses []<-chan lockedResponse
	for i, body := range []string{
		`{"name":"Renamed","severity_threshold":"high","timezone":"Asia/Tokyo"}`,
		`{"send_on_empty":false,"scheduled_time":"18:30","frequency":"weekly","weekday":"friday"}`,
	} {
		responses = append(responses, a.patchUntilLockWait(t, ctx, created.ID, body, i+1))
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit: %v", err)
	}
	for _, r := range responses {
		if resp := receiveResponse(t, r); resp.StatusCode != http.StatusOK {
			t.Errorf("patch: got %d, want 200 (body %s)", resp.StatusCode, resp.body)
		}
	}

	body := a.get(t, created.ID)
	requireSchedule(t, body, "weekly", "friday")
	got := decodeReport(t, body)
	if got.Name != "Renamed" || got.SeverityThreshold == nil || *got.SeverityThreshold != "high" || got.SendOnEmpty ||
		got.Timezone != "Asia/Tokyo" || got.ScheduledTime != "18:30:00" {
		t.Errorf("report = %s, want the changes of both PATCHes", body)
	}
}

// TestPatchReport_ChecksTheScheduleStoredWhenItWrites covers a PATCH of a weekly report's
// weekday that waits for a writer making the report daily. A daily report has no weekday.
func TestPatchReport_ChecksTheScheduleStoredWhenItWrites(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	_, ts := newRegisterServer(t, db, "open")
	a := newReportAPI(t, db, ts)
	ctx := context.Background()
	created := a.createWith(t, "Switched", `,"frequency":"weekly","weekday":"monday"`)

	tx := holdLock(t, ctx, db, "UPDATE scheduled_reports SET frequency = 'daily', weekday = NULL WHERE id = $1", created.ID)
	patched := a.patchUntilLockWait(t, ctx, created.ID, `{"weekday":"friday"}`, 1)
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit: %v", err)
	}
	resp := receiveResponse(t, patched)
	if resp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("patch: got %d, want 422 (body %s)", resp.StatusCode, resp.body)
	}
	requireOneProblem(t, resp.body, "body.weekday", "weekday applies only to a weekly report")
	if got := decodeReport(t, a.get(t, created.ID)); got.Frequency != "daily" || got.Weekday != nil {
		t.Errorf("report after a refused PATCH = %s, weekday %v, want daily without a weekday", got.Frequency, got.Weekday)
	}
}

// TestPatchReport_ScheduleDuringDigestRun changes a report's time to one that passes while
// a digest run holds the report. The PATCH takes effect after the run, so its next run is
// the day after: the time that has passed would make the report due again at once.
func TestPatchReport_ScheduleDuringDigestRun(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	_, ts := newRegisterServer(t, db, "open")
	a := newReportAPI(t, db, ts)
	ctx := context.Background()
	created := decodeReport(t, a.create(t, `{"name":"Held","scheduled_time":"09:00","timezone":"UTC"}`, http.StatusCreated))
	if _, err := db.DB().ExecContext(ctx,
		`UPDATE scheduled_reports SET next_run_at = now() - interval '1 minute' WHERE id = $1`, created.ID); err != nil {
		t.Fatalf("make report due: %v", err)
	}

	var slot time.Time
	var patched <-chan lockedResponse
	claimed, err := db.RunDueDigest(ctx, nil, func(run *store.DigestRun) error {
		if err := run.Claim(ctx); err != nil {
			return err
		}
		slot = time.Now().UTC().Truncate(time.Second).Add(3 * time.Second)
		patched = a.patchUntilLockWait(t, ctx, created.ID, fmt.Sprintf(`{"scheduled_time":%q}`, slot.Format("15:04:05")), 1)
		time.Sleep(time.Until(slot.Add(time.Millisecond))) // the slot has to pass on the clock the handler reads
		return run.Advance(ctx, time.Now(), slot.Add(24*time.Hour), nil)
	})
	if err != nil || claimed == nil {
		t.Fatalf("RunDueDigest = %v, %v, want the report claimed", claimed, err)
	}
	if resp := receiveResponse(t, patched); resp.StatusCode != http.StatusOK {
		t.Fatalf("patch: got %d, want 200 (body %s)", resp.StatusCode, resp.body)
	}
	if got, want := decodeReport(t, a.get(t, created.ID)).NextRunAt, slot.Add(24*time.Hour).Format(time.RFC3339); got != want {
		t.Errorf("next_run_at = %s, want %s", got, want)
	}
}

// TestPatchReport_OverlappingDigestRun renames a report while a digest run holds it. The
// rename must keep the next_run_at the run sets: with the earlier one, the report would be
// due again and its digest sent twice.
func TestPatchReport_OverlappingDigestRun(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	_, ts := newRegisterServer(t, db, "open")
	a := newReportAPI(t, db, ts)
	ctx := context.Background()

	created := a.createWith(t, "Overlapped", `,"frequency":"weekly","weekday":"monday"`)
	if _, err := db.DB().ExecContext(ctx,
		`UPDATE scheduled_reports SET next_run_at = now() - interval '1 minute' WHERE id = $1`, created.ID); err != nil {
		t.Fatalf("make report due: %v", err)
	}

	advanced := time.Now().UTC().Add(7 * 24 * time.Hour).Truncate(time.Second)
	var patched <-chan lockedResponse
	claimed, err := db.RunDueDigest(ctx, nil, func(run *store.DigestRun) error {
		if err := run.Claim(ctx); err != nil {
			return err
		}
		patched = a.patchUntilLockWait(t, ctx, created.ID, `{"name":"Renamed"}`, 1)
		return run.Advance(ctx, time.Now(), advanced, nil)
	})
	if err != nil || claimed == nil {
		t.Fatalf("RunDueDigest = %v, %v, want the report claimed", claimed, err)
	}
	if resp := receiveResponse(t, patched); resp.StatusCode != http.StatusOK {
		t.Fatalf("patch: got %d, want 200 (body %s)", resp.StatusCode, resp.body)
	}
	got := decodeReport(t, a.get(t, created.ID))
	if want := advanced.Format(time.RFC3339); got.Name != "Renamed" || got.NextRunAt != want {
		t.Errorf("report = %q, next run %s; want Renamed, next run %s", got.Name, got.NextRunAt, want)
	}
}

func TestPatchReport_NameInUse(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	_, ts := newRegisterServer(t, db, "open")
	a := newReportAPI(t, db, ts)

	a.createWith(t, "Taken", "")
	other := a.createWith(t, "Other", "")
	body := a.patch(t, other.ID, `{"name":"Taken","frequency":"weekly","weekday":"monday"}`, http.StatusConflict)
	var problem struct {
		Detail string `json:"detail"`
	}
	if err := json.Unmarshal(body, &problem); err != nil {
		t.Fatalf("decode problem: %v", err)
	}
	if problem.Detail != "a report with this name already exists" {
		t.Errorf("detail = %q, want the message create gives", problem.Detail)
	}
	if got := decodeReport(t, a.get(t, other.ID)); got.Name != "Other" || got.Frequency != "daily" {
		t.Errorf("report after a refused rename = %q %s, want Other daily", got.Name, got.Frequency)
	}
}

func TestReportSchedule_AuditRecord(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	_, ts, aw := newAuditServer(t, db)
	a := newReportAPI(t, db, ts)
	orgID := uuid.MustParse(a.orgID)

	// requireState checks the members of an audit state that describe the schedule.
	requireState := func(t *testing.T, label string, state json.RawMessage, want map[string]string) {
		t.Helper()
		var got map[string]any
		if err := json.Unmarshal(state, &got); err != nil {
			t.Fatalf("%s: decode %s: %v", label, state, err)
		}
		for _, key := range []string{"scheduled_time", "timezone", "frequency", "weekday"} {
			v, ok := got[key]
			if wantV, wanted := want[key]; ok != wanted || (wanted && v != wantV) {
				t.Errorf("%s: %s = %v (present %v), want %q (present %v)", label, key, v, ok, wantV, wanted)
			}
		}
	}

	weekly := map[string]string{"scheduled_time": "09:00:00", "timezone": "America/New_York", "frequency": "weekly", "weekday": "monday"}
	daily := map[string]string{"scheduled_time": "09:00:00", "timezone": "Asia/Tokyo", "frequency": "daily"}
	created := a.createWith(t, "Audited", `,"frequency":"weekly","weekday":"monday"`)
	a.patch(t, created.ID, `{"frequency":"daily","timezone":"Asia/Tokyo"}`, http.StatusOK)
	aw.Flush()

	create := findAuditEntry(t, db, orgID, "report", "create")
	update := findAuditEntry(t, db, orgID, "report", "update")
	if create == nil || update == nil {
		t.Fatalf("audit entries: create %v, update %v, want both", create, update)
	}
	requireState(t, "create", create.NewState, weekly)
	requireState(t, "update, old", update.OldState, weekly)
	requireState(t, "update, new", update.NewState, daily)
}
