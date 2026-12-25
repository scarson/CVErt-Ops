// ABOUTME: Integration tests for the unsaved-rule dry-run endpoint, the dry-run route order and the dry-run slot limit.
// ABOUTME: Checks each 422 location, cross-org refusals, that no alert_events are written, and the 503 when every slot is taken.
package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/alert"
)

// highScoreConditions is highScoreRule's logic and conditions, as an unsaved dry-run body.
const highScoreConditions = `"logic":"and","conditions":[{"field":"cvss_v3_score","operator":"gte","value":7.0}]`

// alertEventCount returns the number of alert_events rows in every org.
func alertEventCount(t *testing.T, f *dryRunFixture) int {
	t.Helper()
	var n int
	if err := f.db.DB().QueryRowContext(context.Background(), `SELECT count(*) FROM alert_events`).Scan(&n); err != nil {
		t.Fatalf("count alert_events: %v", err)
	}
	return n
}

// TestDryRunUnsaved_MatchesSavedRule checks that the unsaved endpoint answers a rule as
// the saved endpoint answers the same rule saved, for a viewer too, and writes no
// alert_events.
func TestDryRunUnsaved_MatchesSavedRule(t *testing.T) {
	t.Parallel()
	f := newDryRunFixture(t)
	ctx := context.Background()
	seedLookbackCVEs(t, f.db)
	savedPath := "/alert-rules/" + f.createRule(t, highScoreRule) + "/dry-run"

	eventsBefore := alertEventCount(t, f)
	saved := decodeDryRun(t, f.mustPost(t, savedPath, `{"lookback_days":30}`, http.StatusOK))
	before := time.Now()
	unsaved := decodeDryRun(t, f.mustPost(t, "/alert-rules/dry-run", `{`+highScoreConditions+`,"lookback_days":30}`, http.StatusOK))
	after := time.Now()
	if saved.Lookback == nil || unsaved.Lookback == nil {
		t.Fatalf("lookback missing: saved %+v, unsaved %+v", saved.Lookback, unsaved.Lookback)
	}
	checkLookback(t, unsaved.Lookback, before, after)

	// since and per_week depend on the time of each request; checkLookback covered them.
	saved.Lookback.Since, unsaved.Lookback.Since = "", ""
	saved.Lookback.PerWeek, unsaved.Lookback.PerWeek = nil, nil
	if !sameJSON(t, saved, unsaved) {
		t.Errorf("unsaved dry-run = %+v, want the saved rule's %+v", unsaved, saved)
	}
	if unsaved.MatchCount != 5 {
		t.Errorf("match_count = %d, want 5", unsaved.MatchCount)
	}

	for _, extra := range []string{"", `,"lookback_days":null`} {
		plain := f.mustPost(t, "/alert-rules/dry-run", `{`+highScoreConditions+extra+`}`, http.StatusOK)
		if got, want := jsonMembers(t, plain), []string{"candidates_evaluated", "match_count", "partial", "sample_cves"}; !slices.Equal(got, want) {
			t.Errorf("members with body extra %q = %v, want %v", extra, got, want)
		}
	}

	// Bob, a viewer in Alice's org, may dry-run an unsaved rule.
	bob := doRegister(t, ctx, f.ts, "bob@example.com", "test-password-5678")
	if err := f.db.CreateOrgMember(ctx, mustParseUUID(t, f.orgID), mustParseUUID(t, bob.UserID), "viewer"); err != nil {
		t.Fatalf("add Bob as viewer: %v", err)
	}
	bobLogin := doLogin(t, ctx, f.ts, "bob@example.com", "test-password-5678")
	defer bobLogin.Body.Close() //nolint:errcheck,gosec // G104
	status, _, raw := f.post(t, cookieValue(bobLogin, "access_token"), "/alert-rules/dry-run", `{`+highScoreConditions+`}`)
	if status != http.StatusOK || decodeDryRun(t, raw).MatchCount != 5 {
		t.Errorf("viewer dry-run: got %d %s, want 200 with match_count 5", status, raw)
	}

	if got := alertEventCount(t, f); got != eventsBefore {
		t.Errorf("alert_events rows = %d after the dry-runs, want %d", got, eventsBefore)
	}
}

// sameJSON reports whether a and b encode to the same JSON.
func sameJSON(t *testing.T, a, b any) bool {
	t.Helper()
	ja, errA := json.Marshal(a)
	jb, errB := json.Marshal(b)
	if errA != nil || errB != nil {
		t.Fatalf("encode: %v, %v", errA, errB)
	}
	return string(ja) == string(jb)
}

// TestDryRunUnsaved_Refused checks every 422 location of the unsaved endpoint, which
// group answers first, and the cross-org watchlist and org refusals.
func TestDryRunUnsaved_Refused(t *testing.T) {
	t.Parallel()
	f := newDryRunFixture(t)
	ctx := context.Background()
	aliceWatchlist := decodeID(t, f.mustPost(t, "/watchlists", `{"name":"Alice Watchlist"}`, http.StatusCreated))

	// Bob owns an org of his own, with a watchlist.
	bob := doRegister(t, ctx, f.ts, "bob@example.com", "test-password-5678")
	bobOrg, err := f.db.CreateOrg(ctx, "Bob Org")
	if err != nil {
		t.Fatalf("create Bob's org: %v", err)
	}
	if err := f.db.CreateOrgMember(ctx, bobOrg.ID, mustParseUUID(t, bob.UserID), "owner"); err != nil {
		t.Fatalf("add Bob to his org: %v", err)
	}
	bobLogin := doLogin(t, ctx, f.ts, "bob@example.com", "test-password-5678")
	defer bobLogin.Body.Close() //nolint:errcheck,gosec // G104
	bobToken := cookieValue(bobLogin, "access_token")
	status, _, raw := f.postToOrg(t, bobToken, bobOrg.ID.String(), "/watchlists", `{"name":"Bob Watchlist"}`)
	if status != http.StatusCreated {
		t.Fatalf("create Bob's watchlist: got %d %s", status, raw)
	}
	bobWatchlist := decodeID(t, raw)

	const scoreCond = `{"field":"cvss_v3_score","operator":"gte","value":7.0}`
	const regexCond = `{"field":"description_primary","operator":"regex","value":"fixture.*"}`
	body := func(logic, conditions, watchlists, extra string) string {
		parts := []string{}
		if logic != "" {
			parts = append(parts, `"logic":`+logic)
		}
		if conditions != "" {
			parts = append(parts, `"conditions":`+conditions)
		}
		if watchlists != "" {
			parts = append(parts, `"watchlist_ids":`+watchlists)
		}
		if extra != "" {
			parts = append(parts, extra)
		}
		return "{" + strings.Join(parts, ",") + "}"
	}
	valid := "[" + scoreCond + "]"

	// An owned watchlist followed by 50 malformed IDs: only the first 10 malformed
	// indexes, 1 through 10, are reported.
	malformedIDs := []string{`"` + aliceWatchlist + `"`}
	var firstMalformed []string
	for i := 1; i <= 50; i++ {
		malformedIDs = append(malformedIDs, `"bad-`+strconv.Itoa(i)+`"`)
		if i <= 10 {
			firstMalformed = append(firstMalformed, "body.watchlist_ids["+strconv.Itoa(i)+"]")
		}
	}
	manyMalformed := "[" + strings.Join(malformedIDs, ",") + "]"

	// 500 conditions, each invalid: the condition limit is reported alone.
	manyInvalid := make([]string, 500)
	for i := range manyInvalid {
		manyInvalid[i] = `{"field":"nope","operator":"eq","value":1}`
	}
	tooManyInvalid := "[" + strings.Join(manyInvalid, ",") + "]"

	// One condition listing 10,000 invalid severities: 5 of them are reported, and one
	// more error counts the rest.
	invalidSeverities := make([]string, 10_000)
	for i := range invalidSeverities {
		invalidSeverities[i] = `"bogus-` + strconv.Itoa(i) + `"`
	}
	manyInvalidValues := `[{"field":"severity","operator":"in","value":[` + strings.Join(invalidSeverities, ",") + `]}]`
	invalidValueLocs := slices.Repeat([]string{"body.conditions[0].severity"}, 6)

	for _, tc := range []struct {
		name     string
		body     string
		status   int
		wantLocs []string
	}{
		{"look-back of 0 days", body(`"and"`, valid, "", `"lookback_days":0`), 422, []string{"body.lookback_days"}},
		{"look-back of 366 days", body(`"and"`, valid, "", `"lookback_days":366`), 422, []string{"body.lookback_days"}},
		{"look-back beyond the int range", body(`"and"`, valid, "", `"lookback_days":99999999999999999999`), 422, []string{"body.lookback_days"}},
		{"look-back below the int range", body(`"and"`, valid, "", `"lookback_days":-99999999999999999999`), 422, []string{"body.lookback_days"}},
		{"look-back with an exponent beyond the int range", body(`"and"`, valid, "", `"lookback_days":1e400`), 422, []string{"body.lookback_days"}},
		{"look-back of 366 with a fraction and an exponent", body(`"and"`, valid, "", `"lookback_days":36.6e1`), 422, []string{"body.lookback_days"}},
		{"fractional look-back", body(`"and"`, valid, "", `"lookback_days":1.5`), 400, []string{"body"}},
		{"fractional look-back with an exponent", body(`"and"`, valid, "", `"lookback_days":1e-400`), 400, []string{"body"}},
		{"look-back as a string", body(`"and"`, valid, "", `"lookback_days":"30"`), 400, []string{"body"}},
		{"look-back answers first", body(`"xor"`, `[{"field":"nope","operator":"eq","value":1}]`, `["bad"]`, `"lookback_days":-1`),
			422, []string{"body.lookback_days"}},
		{"malformed watchlist IDs", body(`"and"`, valid, `["not-a-uuid","`+aliceWatchlist+`","bad"]`, ""),
			422, []string{"body.watchlist_ids[0]", "body.watchlist_ids[2]"}},
		{"watchlist IDs answer before logic", body(`"xor"`, valid, `["bad"]`, ""), 422, []string{"body.watchlist_ids[0]"}},
		{"unknown logic", body(`"xor"`, valid, "", ""), 422, []string{"body.logic"}},
		{"missing logic", body("", valid, "", ""), 422, []string{"body.logic"}},
		{"logic answers before conditions", body(`"xor"`, `[{"field":"nope","operator":"eq","value":1}]`, "", ""),
			422, []string{"body.logic"}},
		{"unknown field", body(`"and"`, `[`+scoreCond+`,{"field":"nope","operator":"eq","value":1}]`, "", ""),
			422, []string{"body.conditions[1].nope"}},
		{"invalid operator", body(`"and"`, `[{"field":"cvss_v3_score","operator":"contains","value":7}]`, "", ""),
			422, []string{"body.conditions[0].cvss_v3_score"}},
		{"empty field name", body(`"and"`, `[{"field":"","operator":"eq","value":1}]`, "", ""),
			422, []string{"body.conditions[0]"}},
		{"unknown condition key", body(`"and"`, `[{"field":"cvss_v3_score","operator":"gte","value":7,"bogus":1}]`, "", ""),
			422, []string{"body.conditions[0].bogus"}},
		{"wrong-typed operator in condition 1", body(`"and"`, `[`+scoreCond+`,{"field":"severity","operator":5,"value":"high"}]`, "", ""),
			422, []string{"body.conditions[1].operator"}},
		{"wrong-typed field in condition 1", body(`"and"`, `[`+scoreCond+`,{"field":["severity"],"operator":"eq","value":"high"}]`, "", ""),
			422, []string{"body.conditions[1].field"}},
		{"condition 1 not an object", body(`"and"`, `[`+scoreCond+`,5]`, "", ""),
			422, []string{"body.conditions[1]"}},
		// A value is raw JSON to the decoder; Validate refuses its type, under the condition's field.
		{"wrong-typed value in condition 1", body(`"and"`, `[`+scoreCond+`,{"field":"severity","operator":"in","value":5}]`, "", ""),
			422, []string{"body.conditions[1].severity"}},
		{"space after a CVE ID", body(`"and"`, `[`+scoreCond+`,{"field":"cve_id","operator":"eq","value":"CVE-2024-3094 "}]`, "", ""),
			422, []string{"body.conditions[1].cve_id"}},
		{"conditions not an array", body(`"and"`, `{"field":"severity"}`, "", ""), 422, []string{"body.conditions"}},
		{"no conditions", body(`"and"`, `[]`, "", ""), 422, []string{"body.conditions"}},
		{"missing conditions", body(`"and"`, "", "", ""), 422, []string{"body.conditions"}},
		{"regex without narrowing", body(`"and"`, "["+regexCond+"]", "", ""), 422, []string{"body.conditions"}},
		{"conditions answer before ownership", body(`"and"`, `[{"field":"nope","operator":"eq","value":1}]`, `["`+bobWatchlist+`"]`, ""),
			422, []string{"body.conditions[0].nope"}},
		{"another org's watchlist", body(`"and"`, valid, `["`+bobWatchlist+`"]`, ""), 422, []string{"body.watchlist_ids"}},
		{"own and another org's watchlist", body(`"and"`, valid, `["`+aliceWatchlist+`","`+bobWatchlist+`"]`, ""),
			422, []string{"body.watchlist_ids"}},
		{"no such watchlist", body(`"and"`, valid, `["`+uuid.NewString()+`"]`, ""), 422, []string{"body.watchlist_ids"}},
		{"unknown body member", body(`"and"`, valid, "", `"name":"x"`), 422, []string{"body.name"}},
		{"malformed JSON", `{"logic":`, 400, []string{"body"}},
		{"many malformed watchlist IDs", body(`"and"`, valid, manyMalformed, ""), 422, firstMalformed},
		{"500 invalid conditions", body(`"and"`, tooManyInvalid, "", ""), 422, []string{"body.conditions"}},
		{"10,000 invalid values in one condition", body(`"and"`, manyInvalidValues, "", ""), 422, invalidValueLocs},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status, _, raw := f.post(t, f.token, "/alert-rules/dry-run", tc.body)
			if status != tc.status {
				t.Fatalf("got %d, want %d (body %s)", status, tc.status, raw)
			}
			if got := problemLocations(t, raw); !slices.Equal(got, tc.wantLocs) {
				t.Errorf("locations = %v, want %v (body %s)", got, tc.wantLocs, raw)
			}
		})
	}

	// An integer look-back written with a fraction or an exponent is accepted.
	for days, want := range map[string]int{"30.0": 30, "3e1": 30} {
		lb := decodeDryRun(t, f.mustPost(t, "/alert-rules/dry-run", body(`"and"`, valid, "", `"lookback_days":`+days), http.StatusOK)).Lookback
		if lb == nil || lb.Days != want {
			t.Errorf("lookback_days %s: lookback = %+v, want days %d", days, lb, want)
		}
	}

	// Accepted: a warning does not block, and an owned watchlist narrows a regex rule.
	for name, b := range map[string]string{
		"warning only":  body(`"and"`, `[`+scoreCond+`,{"field":"description_primary","operator":"contains","value":"ab"}]`, "", ""),
		"own watchlist": body(`"and"`, "["+regexCond+"]", `["`+aliceWatchlist+`","`+aliceWatchlist+`"]`, ""),
	} {
		if status, _, raw := f.post(t, f.token, "/alert-rules/dry-run", b); status != http.StatusOK {
			t.Errorf("%s: got %d, want 200 (body %s)", name, status, raw)
		}
	}

	// Bob is not a member of Alice's org.
	status, _, raw = f.post(t, bobToken, "/alert-rules/dry-run", body(`"and"`, valid, "", ""))
	if status != http.StatusForbidden {
		t.Errorf("Bob on Alice's org: got %d, want 403 (body %s)", status, raw)
	}
}

// TestDryRun_RouteOrder checks that .../alert-rules/dry-run reaches the unsaved-rule
// handler, not the {id} routes, and that .../alert-rules/{id}/dry-run still reaches the
// saved-rule handler.
func TestDryRun_RouteOrder(t *testing.T) {
	t.Parallel()
	f := newDryRunFixture(t)

	// The {id} routes would answer 400 "invalid id"; the unsaved handler checks logic.
	raw := f.mustPost(t, "/alert-rules/dry-run", `{}`, http.StatusUnprocessableEntity)
	if got := problemLocations(t, raw); !slices.Equal(got, []string{"body.logic"}) {
		t.Errorf("unsaved dry-run with {}: locations = %v, want [body.logic] (body %s)", got, raw)
	}
	raw = f.mustPost(t, "/alert-rules/"+uuid.NewString()+"/dry-run", "", http.StatusNotFound)
	var problem struct {
		Detail string `json:"detail"`
	}
	if err := json.Unmarshal(raw, &problem); err != nil || problem.Detail != "not found" {
		t.Errorf("saved dry-run of a missing rule: got %s, want the saved handler's 404 \"not found\"", raw)
	}
}

// TestDryRun_ConcurrencyLimit checks that both dry-run endpoints answer 503 with
// Retry-After and problem type dry_run_busy when every dry-run slot is taken, and
// run once one is free.
func TestDryRun_ConcurrencyLimit(t *testing.T) {
	t.Parallel()
	f := newDryRunFixture(t)
	savedPath := "/alert-rules/" + f.createRule(t, highScoreRule) + "/dry-run"
	unsavedBody := `{` + highScoreConditions + `}`

	// A watchlist of another org. The unsaved dry-run reads watchlist ownership while
	// it holds a slot, so with every slot taken it answers 503 without the read; the
	// read would answer 422 at body.watchlist_ids.
	ctx := context.Background()
	otherOrg, err := f.db.CreateOrg(ctx, "Other Org")
	if err != nil {
		t.Fatalf("create other org: %v", err)
	}
	otherWatchlist, err := f.db.CreateWatchlist(ctx, otherOrg.ID, uuid.NullUUID{}, "Other Watchlist", sql.NullString{})
	if err != nil {
		t.Fatalf("create other org's watchlist: %v", err)
	}
	crossOrgBody := `{` + highScoreConditions + `,"watchlist_ids":["` + otherWatchlist.ID.String() + `"]}`

	if got := cap(f.srv.dryRunSem); got != 2 {
		t.Fatalf("dry-run slots = %d, want 2", got)
	}
	for range cap(f.srv.dryRunSem) {
		f.srv.dryRunSem <- struct{}{}
	}
	for name, call := range map[string][2]string{
		"saved":                          {savedPath, `{"lookback_days":30}`},
		"unsaved":                        {"/alert-rules/dry-run", unsavedBody},
		"unsaved, other org's watchlist": {"/alert-rules/dry-run", crossOrgBody},
	} {
		status, header, raw := f.post(t, f.token, call[0], call[1])
		if status != http.StatusServiceUnavailable || header.Get("Retry-After") != "1" {
			t.Errorf("%s with every slot taken: got %d, Retry-After %q (body %s), want 503 and Retry-After 1",
				name, status, header.Get("Retry-After"), raw)
		}
		var problem struct {
			Type   string `json:"type"`
			Detail string `json:"detail"`
		}
		if err := json.Unmarshal(raw, &problem); err != nil || !strings.Contains(problem.Detail, "dry-run slots") ||
			problem.Type != problemTypeDryRunBusy {
			t.Errorf("%s with every slot taken: problem %s, want type %s and a detail naming the dry-run slots",
				name, raw, problemTypeDryRunBusy)
		}
	}

	// A refused body is answered before a slot is needed.
	raw := f.mustPost(t, savedPath, `{"lookback_days":0}`, http.StatusUnprocessableEntity)
	if got := problemLocations(t, raw); !slices.Equal(got, []string{"body.lookback_days"}) {
		t.Errorf("refused body with every slot taken: locations = %v, want [body.lookback_days]", got)
	}

	<-f.srv.dryRunSem
	f.mustPost(t, savedPath, "", http.StatusOK)
	f.mustPost(t, "/alert-rules/dry-run", unsavedBody, http.StatusOK)
	raw = f.mustPost(t, "/alert-rules/dry-run", crossOrgBody, http.StatusUnprocessableEntity)
	if got := problemLocations(t, raw); !slices.Equal(got, []string{"body.watchlist_ids"}) {
		t.Errorf("other org's watchlist with a slot free: locations = %v, want [body.watchlist_ids]", got)
	}
	// The handlers give their slot back before they write the response
	// (TestDryRun_SlotHeldOnlyWhileEvaluating), so it is free once the client has it.
	if got := len(f.srv.dryRunSem); got != 1 {
		t.Errorf("slots taken after the dry-runs = %d, want 1 (the test's own)", got)
	}
}

// TestDryRun_SlotHeldOnlyWhileEvaluating calls both dry-run handlers directly with a
// writer that blocks while the response is written. A client that reads the response
// slowly must not hold one of the few server-wide dry-run slots, and because the
// server sets no write timeout, the handler bounds the write itself.
func TestDryRun_SlotHeldOnlyWhileEvaluating(t *testing.T) {
	t.Parallel()
	f := newDryRunFixture(t)
	orgID := mustParseUUID(t, f.orgID)
	ruleID := f.createRule(t, highScoreRule)

	// The subtests share the server's slots, so they run one after the other.
	for _, tc := range []struct {
		name    string
		path    string
		body    string
		handler http.HandlerFunc
	}{
		{"saved", "/alert-rules/" + ruleID + "/dry-run", `{"lookback_days":30}`, f.srv.dryRunHandler},
		{"unsaved", "/alert-rules/dry-run", `{` + highScoreConditions + `,"lookback_days":30}`, f.srv.dryRunUnsavedRuleHandler},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rctx := chi.NewRouteContext()
			rctx.URLParams.Add("id", ruleID)
			ctx := context.WithValue(context.WithValue(t.Context(), ctxOrgID, orgID), chi.RouteCtxKey, rctx)
			req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/v1/orgs/"+f.orgID+tc.path, strings.NewReader(tc.body))
			w := &blockingWriter{header: http.Header{}, writing: make(chan struct{}), release: make(chan struct{})}

			start := time.Now()
			done := make(chan struct{})
			go func() {
				defer close(done)
				tc.handler(w, req)
			}()
			select {
			case <-w.writing:
			case <-time.After(30 * time.Second):
				t.Fatal("the handler did not write a response")
			}
			if n := len(f.srv.dryRunSem); n != 0 {
				t.Errorf("%d slots held while the response was written, want 0", n)
			}
			close(w.release)
			<-done
			end := time.Now()

			if w.code != http.StatusOK {
				t.Fatalf("got %d, want 200: %s", w.code, w.body.String())
			}
			if len(w.deadlines) != 1 || w.wroteNoDeadline {
				t.Fatalf("write deadlines = %v, written before one was set = %v; want one deadline, set before the first Write",
					w.deadlines, w.wroteNoDeadline)
			}
			if d := w.deadlines[0]; d.Before(start.Add(dryRunWriteTimeout)) || d.After(end.Add(dryRunWriteTimeout)) {
				t.Errorf("write deadline %v is not %v after the handler ran (%v to %v)", d, dryRunWriteTimeout, start, end)
			}
		})
	}
}

// TestDryRun_SlotReleasedOnPanic checks that a dry-run whose evaluation panics gives
// its slot back.
func TestDryRun_SlotReleasedOnPanic(t *testing.T) {
	t.Parallel()
	srv := &Server{dryRunSem: make(chan struct{}, maxConcurrentDryRuns)}
	func() {
		defer func() {
			if recover() == nil {
				t.Error("the evaluation's panic did not reach the caller")
			}
		}()
		_, _ = srv.runDryRun(func() (*alert.DryRunResult, error) { panic("evaluation failed") })
	}()
	if n := len(srv.dryRunSem); n != 0 {
		t.Errorf("%d slots held after the panic, want 0", n)
	}
}

// TestConditionValueErrors_SameOnEachRoute checks that a condition value of the wrong type is
// answered with one text at one place by each route that takes a rule or a saved search.
func TestConditionValueErrors_SameOnEachRoute(t *testing.T) {
	t.Parallel()
	f := newDryRunFixture(t)
	type problemError struct {
		Message  string `json:"message"`
		Location string `json:"location"`
	}
	for _, tc := range []struct{ field, rest, message string }{
		{"cvss_v3_score", `"operator":"gt","value":"high"`, "value must be a number, not a string"},
		{"severity", `"operator":"in","value":["high",7]`, "value[1] must be a string, not a number"},
		{"in_cisa_kev", `"operator":"eq"`, "value is missing"},
		{"date_published", `"operator":"gte","value":"2026-12-01"`,
			`value "2026-12-01" must be a valid RFC 3339 time, such as 2026-12-01T00:00:00Z`},
	} {
		query := `"logic":"and","conditions":[{"field":"cve_id","operator":"eq","value":"CVE-2026-0001"},{"field":"` + tc.field + `",` + tc.rest + `}]`
		location := ".conditions[1]." + tc.field
		for _, route := range []struct{ path, body, base string }{
			{"/alert-rules", `{"name":"Refused","watchlist_ids":[],` + query + `}`, "body"},
			{"/alert-rules/dry-run", `{` + query + `}`, "body"},
			{"/saved-searches", `{"name":"Refused","query_json":{` + query + `}}`, "body.query_json"},
		} {
			var p struct {
				Errors []problemError `json:"errors"`
			}
			if err := json.Unmarshal(f.mustPost(t, route.path, route.body, http.StatusUnprocessableEntity), &p); err != nil {
				t.Fatalf("%s: decode: %v", route.path, err)
			}
			want := []problemError{{Message: tc.message, Location: route.base + location}}
			if !slices.Equal(p.Errors, want) {
				t.Errorf("%s: errors = %+v, want %+v", route.path, p.Errors, want)
			}
		}

		var v validateRuleResponse
		if err := json.Unmarshal(f.mustPost(t, "/alert-rules/validate", `{"watchlist_ids":[],`+query+`}`, http.StatusOK), &v); err != nil {
			t.Fatalf("validate: decode: %v", err)
		}
		if want := []dslErrorEntry{{Index: 1, Field: tc.field, Message: tc.message, Severity: "error"}}; v.Valid || !slices.Equal(v.Errors, want) {
			t.Errorf("validate: %+v, want the one error %+v", v, want)
		}
	}
}
