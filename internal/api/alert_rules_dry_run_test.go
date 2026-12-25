// ABOUTME: Integration and unit tests for the alert-rule dry-run endpoints' request bodies and responses.
// ABOUTME: Covers the look-back request and its 422 locations, and the look-back block's JSON shape.
package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/scarson/cvert-ops/internal/alert"
	"github.com/scarson/cvert-ops/internal/feed"
	"github.com/scarson/cvert-ops/internal/merge"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// dryRunFixture is a server with the alert evaluator wired in and Alice, the owner of
// her org, signed in.
type dryRunFixture struct {
	srv   *Server
	ts    *httptest.Server
	db    *testutil.TestDB
	orgID string
	token string
}

func newDryRunFixture(t *testing.T) *dryRunFixture {
	t.Helper()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newRegisterServer(t, db, "open")
	cache := alert.NewRuleCache()
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	srv.alertCache = cache
	srv.alertEvaluator = alert.New(db.DB(), db.Store, cache, log, 0)

	reg := doRegister(t, ctx, ts, "alice@example.com", "test-password-1234")
	// The enterprise tier's API rate limit lets a test send a few dozen requests at once.
	if err := db.UpdateOrgTier(ctx, mustParseUUID(t, reg.OrgID), "enterprise"); err != nil {
		t.Fatalf("set tier: %v", err)
	}
	login := doLogin(t, ctx, ts, "alice@example.com", "test-password-1234")
	defer login.Body.Close() //nolint:errcheck,gosec // G104
	return &dryRunFixture{srv: srv, ts: ts, db: db, orgID: reg.OrgID, token: cookieValue(login, "access_token")}
}

// post sends a POST to path under Alice's org with the given session token and body
// ("" sends no body), and returns the status, headers and response body.
func (f *dryRunFixture) post(t *testing.T, token, path, body string) (int, http.Header, []byte) {
	t.Helper()
	return f.postToOrg(t, token, f.orgID, path, body)
}

// postToOrg is post to path under the org orgID.
func (f *dryRunFixture) postToOrg(t *testing.T, token, orgID, path, body string) (int, http.Header, []byte) {
	t.Helper()
	return f.postWith(t, f.ts.Client(), token, orgID, path, body)
}

// postWith is postToOrg sent with client.
func (f *dryRunFixture) postWith(t *testing.T, client *http.Client, token, orgID, path, body string) (int, http.Header, []byte) {
	t.Helper()
	return f.do(t, client, http.MethodPost, token, orgID, path, body)
}

// send sends a request as Alice under her org, and returns the status and response body.
func (f *dryRunFixture) send(t *testing.T, method, path, body string) (int, []byte) {
	t.Helper()
	status, _, respBody := f.do(t, f.ts.Client(), method, f.token, f.orgID, path, body)
	return status, respBody
}

func (f *dryRunFixture) do(t *testing.T, client *http.Client, method, token, orgID, path, body string) (int, http.Header, []byte) {
	t.Helper()
	var reader io.Reader
	if body != "" {
		reader = bytes.NewBufferString(body)
	}
	req, err := http.NewRequestWithContext(t.Context(), method, f.ts.URL+"/api/v1/orgs/"+orgID+path, reader)
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Cookie", "access_token="+token)
	req.Header.Set("X-Requested-By", "CVErt-Ops")
	resp, err := client.Do(req) //nolint:gosec // G704: httptest server URL
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close() //nolint:errcheck
	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read %s %s: %v", method, path, err)
	}
	return resp.StatusCode, resp.Header, respBody
}

// mustPost is post that fails the test unless the status is want.
func (f *dryRunFixture) mustPost(t *testing.T, path, body string, want int) []byte {
	t.Helper()
	status, _, respBody := f.post(t, f.token, path, body)
	if status != want {
		t.Fatalf("POST %s %s: got %d, want %d (body %s)", path, body, status, want, respBody)
	}
	return respBody
}

// createRule creates rule (a create body for a draft rule) in Alice's org and returns its ID.
func (f *dryRunFixture) createRule(t *testing.T, rule string) string {
	t.Helper()
	return decodeID(t, f.mustPost(t, "/alert-rules", rule, http.StatusCreated))
}

// dryRunCVE is a CVE the dry-run tests ingest through the merge pipeline.
type dryRunCVE struct {
	id        string
	published *time.Time // nil ingests no date_published
	severity  *string
	score     float64
	kev       bool
}

// ingestDryRunCVEs ingests cves through the merge pipeline as NVD records.
func ingestDryRunCVEs(t *testing.T, db *testutil.TestDB, cves []dryRunCVE) {
	t.Helper()
	for _, c := range cves {
		desc := "dry-run fixture " + c.id
		score, kev := c.score, c.kev
		if err := merge.Ingest(context.Background(), db.Store, feed.CanonicalPatch{
			CVEID: c.id, SourceID: c.id, Status: "Published", DescriptionPrimary: &desc,
			DatePublished: c.published, Severity: c.severity, CVSSv3Score: &score, InCISAKEV: &kev,
		}, "nvd"); err != nil {
			t.Fatalf("merge.Ingest(%s): %v", c.id, err)
		}
	}
}

// seedLookbackCVEs ingests the CVEs the look-back tests count. Relative to the time of
// the call, with highScoreRule (cvss_v3_score >= 7.0): two match and are published in a
// 30-day look-back (CVE-2026-90001 newest, critical and in CISA KEV; CVE-2026-90002,
// high); three match but are outside it (published 200 days ago, no date_published,
// published in the future); one in the window does not match.
func seedLookbackCVEs(t *testing.T, db *testutil.TestDB) {
	t.Helper()
	now := time.Now().UTC()
	at := func(d time.Duration) *time.Time { v := now.Add(d); return &v }
	sev := func(s string) *string { return &s }
	day := 24 * time.Hour
	ingestDryRunCVEs(t, db, []dryRunCVE{
		{id: "CVE-2026-90001", published: at(-2 * day), severity: sev("CRITICAL"), score: 9.8, kev: true},
		{id: "CVE-2026-90002", published: at(-10 * day), severity: sev("high"), score: 8.0},
		{id: "CVE-2026-90003", published: at(-200 * day), severity: sev("MEDIUM"), score: 7.5},
		{id: "CVE-2026-90004", severity: sev("HIGH"), score: 7.2},
		{id: "CVE-2026-90005", published: at(5 * day), severity: sev("LOW"), score: 7.1},
		{id: "CVE-2026-90006", published: at(-1 * day), severity: sev("MEDIUM"), score: 5.0},
	})
}

// highScoreRule is a create body for a rule matching cvss_v3_score >= 7.0.
const highScoreRule = `{"name":"High score","logic":"and","conditions":[{"field":"cvss_v3_score","operator":"gte","value":7.0}],"enabled":false}`

// dryRunBody is a dry-run response as a client decodes it.
type dryRunBody struct {
	MatchCount          int           `json:"match_count"`
	CandidatesEvaluated int           `json:"candidates_evaluated"`
	Partial             bool          `json:"partial"`
	SampleCVEs          []string      `json:"sample_cves"`
	Lookback            *lookbackBody `json:"lookback"`
}

type lookbackBody struct {
	Days       int             `json:"days"`
	Since      string          `json:"since"`
	Basis      string          `json:"basis"`
	Partial    bool            `json:"partial"`
	Total      int             `json:"total"`
	PerWeek    []weekCountBody `json:"per_week"`
	BySeverity map[string]int  `json:"by_severity"`
	InCISAKEV  int             `json:"in_cisa_kev"`
	Samples    []string        `json:"samples"`
}

type weekCountBody struct {
	WeekStart string `json:"week_start"`
	Count     int    `json:"count"`
}

func decodeDryRun(t *testing.T, raw []byte) dryRunBody {
	t.Helper()
	var out dryRunBody
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("decode dry-run %s: %v", raw, err)
	}
	return out
}

// jsonMembers returns the member names of a JSON object.
func jsonMembers(t *testing.T, raw []byte) []string {
	t.Helper()
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("decode object %s: %v", raw, err)
	}
	names := make([]string, 0, len(m))
	for k := range m {
		names = append(names, k)
	}
	slices.Sort(names)
	return names
}

// problemLocations returns the errors[].location values of a problem response.
func problemLocations(t *testing.T, raw []byte) []string {
	t.Helper()
	var problem struct {
		Errors []struct {
			Location string `json:"location"`
		} `json:"errors"`
	}
	if err := json.Unmarshal(raw, &problem); err != nil {
		t.Fatalf("decode problem %s: %v", raw, err)
	}
	locs := make([]string, 0, len(problem.Errors))
	for _, e := range problem.Errors {
		locs = append(locs, e.Location)
	}
	return locs
}

// checkLookback checks a 30-day look-back over seedLookbackCVEs' CVEs, requested
// between before and after.
func checkLookback(t *testing.T, lb *lookbackBody, before, after time.Time) {
	t.Helper()
	if lb == nil {
		t.Fatal("lookback missing")
	}
	if lb.Days != 30 || lb.Basis != alert.LookbackBasis || lb.Partial {
		t.Errorf("lookback days/basis/partial = %d/%q/%v, want 30/%q/false", lb.Days, lb.Basis, lb.Partial, alert.LookbackBasis)
	}
	since, err := time.Parse(time.RFC3339, lb.Since)
	if err != nil {
		t.Fatalf("since %q is not RFC 3339: %v", lb.Since, err)
	}
	if _, offset := since.Zone(); offset != 0 || lb.Since[len(lb.Since)-1] != 'Z' {
		t.Errorf("since = %q, want UTC with a Z suffix", lb.Since)
	}
	// since is the request's time less the window, with fractional seconds dropped.
	window := 30 * 24 * time.Hour
	if since.Before(before.Add(-window).Truncate(time.Second)) || since.After(after.Add(-window)) {
		t.Errorf("since = %s, want within [%s, %s]", since, before.Add(-window), after.Add(-window))
	}
	if lb.Total != 2 {
		t.Errorf("total = %d, want 2", lb.Total)
	}
	if want := []string{"CVE-2026-90001", "CVE-2026-90002"}; !slices.Equal(lb.Samples, want) {
		t.Errorf("samples = %v, want %v", lb.Samples, want)
	}
	wantSeverity := map[string]int{"critical": 1, "high": 1, "medium": 0, "low": 0, "none": 0, "unknown": 0}
	if !reflect.DeepEqual(lb.BySeverity, wantSeverity) {
		t.Errorf("by_severity = %v, want %v", lb.BySeverity, wantSeverity)
	}
	if lb.InCISAKEV != 1 {
		t.Errorf("in_cisa_kev = %d, want 1", lb.InCISAKEV)
	}

	// One entry per ISO week, Monday UTC, from since's week through the current week.
	now := since.Add(window)
	firstMonday := since.AddDate(0, 0, -((int(since.Weekday()) + 6) % 7))
	lastMonday := now.AddDate(0, 0, -((int(now.Weekday()) + 6) % 7))
	var wantWeeks []string
	for d := firstMonday; !d.After(lastMonday); d = d.AddDate(0, 0, 7) {
		wantWeeks = append(wantWeeks, d.Format(time.DateOnly))
	}
	gotWeeks := make([]string, 0, len(lb.PerWeek))
	sum := 0
	for _, w := range lb.PerWeek {
		gotWeeks = append(gotWeeks, w.WeekStart)
		sum += w.Count
	}
	if !slices.Equal(gotWeeks, wantWeeks) {
		t.Errorf("per_week weeks = %v, want %v", gotWeeks, wantWeeks)
	}
	if sum != lb.Total {
		t.Errorf("per_week counts sum to %d, want total %d", sum, lb.Total)
	}
}

// TestDryRun_SavedRuleLookback checks the saved-rule dry-run with and without a look-back
// body: no body and an empty object answer without a lookback member, and a look-back
// adds it without changing the whole-corpus members.
func TestDryRun_SavedRuleLookback(t *testing.T) {
	t.Parallel()
	f := newDryRunFixture(t)
	seedLookbackCVEs(t, f.db)
	path := "/alert-rules/" + f.createRule(t, highScoreRule) + "/dry-run"

	wantMembers := []string{"candidates_evaluated", "match_count", "partial", "sample_cves"}
	noBody := f.mustPost(t, path, "", http.StatusOK)
	for name, body := range map[string]string{"no body": "", "empty object": `{}`, "whitespace": " \n", "null look-back": `{"lookback_days":null}`} {
		raw := f.mustPost(t, path, body, http.StatusOK)
		if got := jsonMembers(t, raw); !slices.Equal(got, wantMembers) {
			t.Errorf("%s: members = %v, want %v", name, got, wantMembers)
		}
		if !reflect.DeepEqual(decodeDryRun(t, raw), decodeDryRun(t, noBody)) {
			t.Errorf("%s: response %s, want the no-body response %s", name, raw, noBody)
		}
	}
	plain := decodeDryRun(t, noBody)
	if plain.MatchCount != 5 {
		t.Errorf("match_count = %d, want 5", plain.MatchCount)
	}

	before := time.Now()
	raw := f.mustPost(t, path, `{"lookback_days":30}`, http.StatusOK)
	after := time.Now()
	withLookback := decodeDryRun(t, raw)
	if withLookback.MatchCount != plain.MatchCount || !slices.Equal(withLookback.SampleCVEs, plain.SampleCVEs) ||
		withLookback.CandidatesEvaluated != plain.CandidatesEvaluated || withLookback.Partial != plain.Partial {
		t.Errorf("whole-corpus members with a look-back = %+v, want those without one %+v", withLookback, plain)
	}
	checkLookback(t, withLookback.Lookback, before, after)
}

// TestDryRun_SavedRuleLookbackRefused checks the saved-rule dry-run's 422 and 400 answers
// to a look-back body it cannot use.
func TestDryRun_SavedRuleLookbackRefused(t *testing.T) {
	t.Parallel()
	f := newDryRunFixture(t)
	path := "/alert-rules/" + f.createRule(t, highScoreRule) + "/dry-run"

	for _, tc := range []struct {
		body    string
		status  int
		wantLoc string
	}{
		{`{"lookback_days":0}`, http.StatusUnprocessableEntity, "body.lookback_days"},
		{`{"lookback_days":366}`, http.StatusUnprocessableEntity, "body.lookback_days"},
		{`{"lookback_days":-1}`, http.StatusUnprocessableEntity, "body.lookback_days"},
		// Integers beyond Go's int range are out of range too, not undecodable.
		{`{"lookback_days":99999999999999999999}`, http.StatusUnprocessableEntity, "body.lookback_days"},
		{`{"lookback_days":-99999999999999999999}`, http.StatusUnprocessableEntity, "body.lookback_days"},
		// An integer written with a fraction or an exponent is an integer, in range or not.
		{`{"lookback_days":1e400}`, http.StatusUnprocessableEntity, "body.lookback_days"},
		{`{"lookback_days":-1e400}`, http.StatusUnprocessableEntity, "body.lookback_days"},
		{`{"lookback_days":1e99999999999999999999}`, http.StatusUnprocessableEntity, "body.lookback_days"},
		{`{"lookback_days":36.6e1}`, http.StatusUnprocessableEntity, "body.lookback_days"},
		{`{"lookback_days":0.0}`, http.StatusUnprocessableEntity, "body.lookback_days"},
		{`{"lookback_days":-0.5e1}`, http.StatusUnprocessableEntity, "body.lookback_days"},
		{`{"lookback_days":30,"window":7}`, http.StatusUnprocessableEntity, "body.window"},
		{`{"lookback_days":`, http.StatusBadRequest, "body"},
		{`{"lookback_days":"30"}`, http.StatusBadRequest, "body"},
		{`{"lookback_days":1.5}`, http.StatusBadRequest, "body"},
		{`{"lookback_days":30.000000000000000000001}`, http.StatusBadRequest, "body"},
		{`{"lookback_days":1e-400}`, http.StatusBadRequest, "body"},
		{`{"lookback_days":12345678901234567890.5}`, http.StatusBadRequest, "body"},
		{`{"lookback_days":true}`, http.StatusBadRequest, "body"},
	} {
		status, _, raw := f.post(t, f.token, path, tc.body)
		if status != tc.status {
			t.Errorf("%s: got %d, want %d (body %s)", tc.body, status, tc.status, raw)
			continue
		}
		if got := problemLocations(t, raw); !slices.Equal(got, []string{tc.wantLoc}) {
			t.Errorf("%s: locations = %v, want [%s]", tc.body, got, tc.wantLoc)
		}
	}
	for days, want := range map[string]int{"1": 1, "365": 365, "30.0": 30, "3e1": 30, "3.0E+1": 30, "300e-1": 30} {
		lb := decodeDryRun(t, f.mustPost(t, path, `{"lookback_days":`+days+`}`, http.StatusOK)).Lookback
		if lb == nil || lb.Days != want {
			t.Errorf("lookback_days %s: lookback = %+v, want days %d", days, lb, want)
		}
	}
}

// TestDryRunResponse_LookbackShape checks the look-back block's JSON members: a partial
// look-back carries no counts, and a counted one carries every count, with empty lists
// written as [].
func TestDryRunResponse_LookbackShape(t *testing.T) {
	since := time.Date(2026, 9, 11, 7, 30, 0, 0, time.FixedZone("UTC-4", -4*3600))
	encode := func(result *alert.DryRunResult) []byte {
		rec := httptest.NewRecorder()
		writeJSON(rec, http.StatusOK, dryRunResponseFrom(result))
		return rec.Body.Bytes()
	}
	lookbackOf := func(t *testing.T, raw []byte) []byte {
		t.Helper()
		var m map[string]json.RawMessage
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatalf("decode %s: %v", raw, err)
		}
		lb, ok := m["lookback"]
		if !ok {
			t.Fatalf("no lookback member in %s", raw)
		}
		return lb
	}

	t.Run("no look-back", func(t *testing.T) {
		raw := encode(&alert.DryRunResult{MatchCount: 1, CandidatesEvaluated: 1, SampleCVEs: []string{"CVE-2026-1"}})
		if got, want := jsonMembers(t, raw), []string{"candidates_evaluated", "match_count", "partial", "sample_cves"}; !slices.Equal(got, want) {
			t.Errorf("members = %v, want %v (body %s)", got, want, raw)
		}
	})

	t.Run("partial", func(t *testing.T) {
		raw := encode(&alert.DryRunResult{
			Partial: true, CandidatesEvaluated: 5001,
			Lookback: &alert.LookbackResult{Days: 90, Since: since, Basis: alert.LookbackBasis, Partial: true},
		})
		lb := lookbackOf(t, raw)
		if got, want := jsonMembers(t, lb), []string{"basis", "days", "partial", "since"}; !slices.Equal(got, want) {
			t.Errorf("partial lookback members = %v, want %v (body %s)", got, want, lb)
		}
		var got struct {
			Days    int    `json:"days"`
			Since   string `json:"since"`
			Basis   string `json:"basis"`
			Partial bool   `json:"partial"`
		}
		if err := json.Unmarshal(lb, &got); err != nil {
			t.Fatalf("decode lookback: %v", err)
		}
		if got.Days != 90 || got.Since != "2026-09-11T11:30:00Z" || got.Basis != alert.LookbackBasis || !got.Partial {
			t.Errorf("partial lookback = %+v, want days 90, since 2026-09-11T11:30:00Z, basis %q, partial", got, alert.LookbackBasis)
		}
		if got := decodeDryRun(t, raw).SampleCVEs; got == nil {
			t.Error("sample_cves is null, want []")
		}
	})

	t.Run("counted, empty", func(t *testing.T) {
		raw := encode(&alert.DryRunResult{
			Lookback: &alert.LookbackResult{Days: 1, Since: since, Basis: alert.LookbackBasis,
				Counts: &alert.LookbackCounts{}},
		})
		lb := lookbackOf(t, raw)
		want := []string{"basis", "by_severity", "days", "in_cisa_kev", "partial", "per_week", "samples", "since", "total"}
		if got := jsonMembers(t, lb); !slices.Equal(got, want) {
			t.Errorf("counted lookback members = %v, want %v (body %s)", got, want, lb)
		}
		var got struct {
			PerWeek    json.RawMessage `json:"per_week"`
			Samples    json.RawMessage `json:"samples"`
			BySeverity json.RawMessage `json:"by_severity"`
			Partial    bool            `json:"partial"`
		}
		if err := json.Unmarshal(lb, &got); err != nil {
			t.Fatalf("decode lookback: %v", err)
		}
		if string(got.PerWeek) != "[]" || string(got.Samples) != "[]" {
			t.Errorf("per_week = %s, samples = %s, want [] and []", got.PerWeek, got.Samples)
		}
		if gotSev, wantSev := jsonMembers(t, got.BySeverity), []string{"critical", "high", "low", "medium", "none", "unknown"}; !slices.Equal(gotSev, wantSev) {
			t.Errorf("by_severity members = %v, want %v", gotSev, wantSev)
		}
		if got.Partial {
			t.Error("partial = true, want false")
		}
	})

	t.Run("counted", func(t *testing.T) {
		monday := time.Date(2026, 9, 7, 0, 0, 0, 0, time.UTC)
		raw := encode(&alert.DryRunResult{
			Lookback: &alert.LookbackResult{Days: 7, Since: since, Basis: alert.LookbackBasis,
				Counts: &alert.LookbackCounts{
					Total:      3,
					PerWeek:    []alert.WeekCount{{WeekStart: monday, Count: 1}, {WeekStart: monday.AddDate(0, 0, 7), Count: 2}},
					BySeverity: alert.SeverityCounts{Critical: 1, High: 1, Unknown: 1},
					InCISAKEV:  2,
					Samples:    []string{"CVE-2026-3", "CVE-2026-2", "CVE-2026-1"},
				}},
		})
		got := decodeDryRun(t, raw).Lookback
		want := &lookbackBody{
			Days: 7, Since: "2026-09-11T11:30:00Z", Basis: alert.LookbackBasis, Total: 3,
			PerWeek:    []weekCountBody{{"2026-09-07", 1}, {"2026-09-14", 2}},
			BySeverity: map[string]int{"critical": 1, "high": 1, "medium": 0, "low": 0, "none": 0, "unknown": 1},
			InCISAKEV:  2,
			Samples:    []string{"CVE-2026-3", "CVE-2026-2", "CVE-2026-1"},
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("lookback = %+v, want %+v", got, want)
		}
	})
}
