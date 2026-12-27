// ABOUTME: Integration tests for the usage accounting that every AI handler shares: quota
// ABOUTME: charges and refunds, unusable answers, caching, and clients that disconnect.
package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-chi/chi/v5/middleware"
	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/ai"
	"github.com/scarson/cvert-ops/internal/alert/dsl"
	"github.com/scarson/cvert-ops/internal/config"
	"github.com/scarson/cvert-ops/internal/feed"
	"github.com/scarson/cvert-ops/internal/testutil"
)

const (
	validDSLAnswer     = `{"logic":"and","conditions":[{"field":"severity","operator":"in","value":["critical"]}]}`
	validSummaryAnswer = "A buffer overflow in libfoo lets a remote attacker run code."
	// aiPrompt marks the nl_search query of the tests.
	aiPrompt = "critical libfoo bugs"
	// The token counts of every scriptedLLM answer.
	scriptedInputTokens, scriptedOutputTokens = 7, 3
)

// scriptedLLM is an LLM client whose answer to every call, of either feature, is the text
// and the error that answer returns.
type scriptedLLM struct {
	calls        atomic.Int32
	answer       func(ctx context.Context) (string, error)
	noOutput     bool                               // the calls have no output tokens
	summaryInput atomic.Pointer[ai.CVESummaryInput] // of the latest summary request
}

func (l *scriptedLLM) outputTokens() int {
	if l.noOutput {
		return 0
	}
	return scriptedOutputTokens
}

func (l *scriptedLLM) GenerateStructuredQuery(ctx context.Context, _ string) (ai.GenerateResult, error) {
	l.calls.Add(1)
	text, err := l.answer(ctx)
	return ai.GenerateResult{QueryJSON: json.RawMessage(text), InputTokens: scriptedInputTokens, OutputTokens: l.outputTokens()}, err
}

func (l *scriptedLLM) Summarize(ctx context.Context, input ai.CVESummaryInput) (ai.SummarizeResult, error) {
	l.calls.Add(1)
	l.summaryInput.Store(&input)
	text, err := l.answer(ctx)
	return ai.SummarizeResult{Summary: text, InputTokens: scriptedInputTokens, OutputTokens: l.outputTokens()}, err
}

// aiFeatureCase is one AI feature as the shared tests drive it. request's n selects the
// input, so requests with different n never share a cache entry.
type aiFeatureCase struct {
	name          string
	promptVersion string
	validAnswer   string
	setLimit      func(cfg *config.Config, limit int)
	request       func(ctx context.Context, orgID uuid.UUID, n int) *http.Request
}

var aiFeatureCases = []aiFeatureCase{nlSearchCase, summarizeCase}

var (
	nlSearchCase = aiFeatureCase{
		name:          "nl_search",
		promptVersion: ai.QueryPromptVersion(),
		validAnswer:   validDSLAnswer,
		setLimit:      func(cfg *config.Config, limit int) { cfg.AINLSearchLimitFree = limit },
		request: func(ctx context.Context, orgID uuid.UUID, n int) *http.Request {
			r := httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/v1/orgs/"+orgID.String()+"/ai/nl-search",
				strings.NewReader(fmt.Sprintf(`{"query":"%s %d"}`, aiPrompt, n)))
			r.Header.Set("Content-Type", "application/json")
			return r
		},
	}
	summarizeCase = aiFeatureCase{
		name:          "summarize",
		promptVersion: ai.SummaryPromptVersion(),
		validAnswer:   validSummaryAnswer,
		setLimit:      func(cfg *config.Config, limit int) { cfg.AISummarizeLimitFree = limit },
		request: func(ctx context.Context, orgID uuid.UUID, n int) *http.Request {
			return httptest.NewRequestWithContext(ctx, http.MethodPost,
				"/api/v1/orgs/"+orgID.String()+"/ai/summarize/"+aiTestCVE(n), nil)
		},
	}
)

// aiTestCVE is the CVE ID that a summarize request with input n names.
func aiTestCVE(n int) string { return fmt.Sprintf("CVE-2024-%04d", 7000+n) }

// aiUsageEnv is one org of an AI test server with a scripted LLM client.
type aiUsageEnv struct {
	db      *testutil.TestDB
	srv     *Server
	handler http.Handler
	llm     *scriptedLLM
	feature aiFeatureCase
	orgID   uuid.UUID
	token   string
}

// newAIUsageEnv returns an AI test server on a database of its own, with one org and an LLM
// client that answers feature's requests with its valid answer.
func newAIUsageEnv(t *testing.T, feature aiFeatureCase) *aiUsageEnv {
	t.Helper()
	ctx := context.Background()
	db := testutil.NewTestDB(t)
	for n := range 12 {
		db.SeedTestCVE(t, aiTestCVE(n), "critical", nil)
	}
	llm := &scriptedLLM{answer: func(context.Context) (string, error) { return feature.validAnswer, nil }}
	srv, ts := newAITestServerWithLLM(t, db, llm)
	reg := doRegister(t, ctx, ts, "ai-usage@example.com", "test-password-1234")
	login := doLogin(t, ctx, ts, "ai-usage@example.com", "test-password-1234")
	defer login.Body.Close() //nolint:errcheck,gosec
	return &aiUsageEnv{
		db: db, srv: srv, handler: ts.Config.Handler, llm: llm, feature: feature,
		orgID: uuid.MustParse(reg.OrgID), token: cookieValue(login, "access_token"),
	}
}

// forEachAIFeature runs test once for each AI feature, on a database of its own.
func forEachAIFeature(t *testing.T, test func(t *testing.T, e *aiUsageEnv)) {
	t.Helper()
	for _, feature := range aiFeatureCases {
		t.Run(feature.name, func(t *testing.T) {
			t.Parallel()
			test(t, newAIUsageEnv(t, feature))
		})
	}
}

// send serves one AI request with input n and returns when the handler has returned, so
// everything the handler records is then in the database.
func (e *aiUsageEnv) send(ctx context.Context, n int) *httptest.ResponseRecorder {
	req := e.feature.request(ctx, e.orgID, n)
	req.Header.Set("Cookie", "access_token="+e.token)
	req.Header.Set("X-Requested-By", "CVErt-Ops")
	rec := httptest.NewRecorder()
	e.handler.ServeHTTP(rec, req)
	return rec
}

// wantUsage checks the feature's usage counters, summed over the days they cover.
func (e *aiUsageEnv) wantUsage(t *testing.T, count, inputTokens, outputTokens int) {
	t.Helper()
	var gotCount, gotIn, gotOut int
	if err := e.db.DB().QueryRowContext(context.Background(),
		`SELECT COALESCE(SUM(count), 0), COALESCE(SUM(input_tokens), 0), COALESCE(SUM(output_tokens), 0)
		 FROM ai_usage_counters WHERE org_id = $1 AND feature = $2`,
		e.orgID, e.feature.name).Scan(&gotCount, &gotIn, &gotOut); err != nil {
		t.Fatalf("read ai_usage_counters: %v", err)
	}
	if gotCount != count || gotIn != inputTokens || gotOut != outputTokens {
		t.Errorf("usage = %d requests, %d input and %d output tokens; want %d, %d and %d",
			gotCount, gotIn, gotOut, count, inputTokens, outputTokens)
	}
}

// aiLogRow is what the tests check of an ai_request_log row.
type aiLogRow struct {
	status, errorType         string
	inputTokens, outputTokens int
}

// wantLog checks the org's request log rows for the feature, oldest first. A token count that
// is NULL reads as -1.
func (e *aiUsageEnv) wantLog(t *testing.T, want ...aiLogRow) {
	t.Helper()
	rows, err := e.db.DB().QueryContext(context.Background(),
		`SELECT status, COALESCE(error_type, ''), COALESCE(input_tokens, -1), COALESCE(output_tokens, -1)
		 FROM ai_request_log WHERE org_id = $1 AND feature = $2 ORDER BY created_at`, e.orgID, e.feature.name)
	if err != nil {
		t.Fatalf("read ai_request_log: %v", err)
	}
	defer rows.Close() //nolint:errcheck // read-only query in a test
	var got []aiLogRow
	for rows.Next() {
		var r aiLogRow
		if err := rows.Scan(&r.status, &r.errorType, &r.inputTokens, &r.outputTokens); err != nil {
			t.Fatalf("scan ai_request_log: %v", err)
		}
		got = append(got, r)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("read ai_request_log: %v", err)
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("ai_request_log = %+v, want %+v", got, want)
	}
}

// wantCacheEntries checks how many responses the org has cached for the feature.
func (e *aiUsageEnv) wantCacheEntries(t *testing.T, want int) {
	t.Helper()
	var got int
	if err := e.db.DB().QueryRowContext(context.Background(),
		`SELECT count(*) FROM ai_cache WHERE org_id = $1 AND feature = $2`, e.orgID, e.feature.name).Scan(&got); err != nil {
		t.Fatalf("read ai_cache: %v", err)
	}
	if got != want {
		t.Errorf("ai_cache holds %d entries, want %d", got, want)
	}
}

// wantCalls checks how many requests have reached the LLM.
func (e *aiUsageEnv) wantCalls(t *testing.T, want int32) {
	t.Helper()
	if got := e.llm.calls.Load(); got != want {
		t.Errorf("the LLM was called %d times, want %d", got, want)
	}
}

// wantStatus checks a response's status and, for an error, that it is an RFC 9457 problem.
func wantStatus(t *testing.T, rec *httptest.ResponseRecorder, want int) {
	t.Helper()
	if rec.Code != want {
		t.Fatalf("status = %d, want %d; body: %s", rec.Code, want, rec.Body)
	}
	if want >= 400 {
		if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/problem+json") {
			t.Errorf("Content-Type = %q, want application/problem+json", ct)
		}
	}
}

var llmFailureRow = aiLogRow{"error", "llm_failure", scriptedInputTokens, scriptedOutputTokens}

// TestAIUsage_UnusableAnswerIsChargedAndNotCached covers answers without text for which the
// model wrote tokens: its thinking, which the vendor bills.
func TestAIUsage_UnusableAnswerIsChargedAndNotCached(t *testing.T) {
	t.Parallel()
	forEachAIFeature(t, func(t *testing.T, e *aiUsageEnv) {
		ctx := context.Background()
		unusable := []string{"", " \n\t"}
		if e.feature.name == "nl_search" {
			unusable = append(unusable, "null")
		}
		var logged []aiLogRow
		for i, text := range unusable {
			e.llm.answer = func(context.Context) (string, error) { return text, nil }
			wantStatus(t, e.send(ctx, 0), http.StatusServiceUnavailable)
			logged = append(logged, llmFailureRow)
			e.wantLog(t, logged...)
			e.wantCacheEntries(t, 0)
			e.wantUsage(t, i+1, (i+1)*scriptedInputTokens, (i+1)*scriptedOutputTokens)
		}

		// The same input reaches the LLM again, and a usable answer is served and cached.
		e.llm.answer = func(context.Context) (string, error) { return e.feature.validAnswer, nil }
		wantStatus(t, e.send(ctx, 0), http.StatusOK)
		wantStatus(t, e.send(ctx, 0), http.StatusOK)
		e.wantCalls(t, int32(len(unusable))+1) //nolint:gosec // G115: a handful of cases
		e.wantCacheEntries(t, 1)
	})
}

// TestAIUsage_FailedCallKeepsItsTokenCounts covers a failed call with and without output: one
// for which the model wrote tokens stays charged, any other is refunded.
func TestAIUsage_FailedCallKeepsItsTokenCounts(t *testing.T) {
	t.Parallel()
	forEachAIFeature(t, func(t *testing.T, e *aiUsageEnv) {
		e.llm.answer = func(context.Context) (string, error) {
			return "", errors.New("gemini: the answer stopped early (SAFETY)")
		}
		rec := e.send(context.Background(), 0)
		wantStatus(t, rec, http.StatusServiceUnavailable)
		if strings.Contains(rec.Body.String(), "SAFETY") {
			t.Errorf("the response names the provider's reason: %s", rec.Body)
		}
		e.wantUsage(t, 1, scriptedInputTokens, scriptedOutputTokens)

		e.llm.noOutput = true
		wantStatus(t, e.send(context.Background(), 0), http.StatusServiceUnavailable)
		e.wantUsage(t, 1, 2*scriptedInputTokens, scriptedOutputTokens)
		e.wantLog(t, llmFailureRow, aiLogRow{"error", "llm_failure", scriptedInputTokens, 0})
		e.wantCacheEntries(t, 0)
	})
}

// TestAIUsage_UnreadAnswerIsCharged covers a call whose response the server could not read: it
// has no token counts, and the vendor may bill it.
func TestAIUsage_UnreadAnswerIsCharged(t *testing.T) {
	t.Parallel()
	forEachAIFeature(t, func(t *testing.T, e *aiUsageEnv) {
		e.llm.noOutput = true
		e.llm.answer = func(context.Context) (string, error) {
			return "", fmt.Errorf("gemini: %w", ai.ErrAnswerUnread)
		}
		wantStatus(t, e.send(context.Background(), 0), http.StatusServiceUnavailable)
		e.wantUsage(t, 1, scriptedInputTokens, 0)
		e.wantCacheEntries(t, 0)
	})
}

// TestAIUsage_MissingModelIsNamedAsSuch covers a configured model that the vendor does not
// have: the caller learns that the server's setting is wrong, not that the service is down.
func TestAIUsage_MissingModelIsNamedAsSuch(t *testing.T) {
	t.Parallel()
	forEachAIFeature(t, func(t *testing.T, e *aiUsageEnv) {
		e.llm.noOutput = true
		e.llm.answer = func(context.Context) (string, error) {
			return "", fmt.Errorf("gemini: %w", ai.ErrModelNotFound)
		}
		rec := e.send(context.Background(), 0)
		wantStatus(t, rec, http.StatusServiceUnavailable)
		if _, detail := problemDetail(t, rec.Body.Bytes()); detail != "the AI model set on this server is not available; its operator has to set another one" {
			t.Errorf("detail = %q, want it to name the model setting", detail)
		}
		e.wantUsage(t, 0, scriptedInputTokens, 0)
		e.wantCacheEntries(t, 0)
	})
}

// TestAIUsage_CutAnswerIsRefusedAndCharged covers an answer that reached its token limit: the
// caller is told so, and pays for it, so that questions whose answers never end cannot go past
// the daily limit.
func TestAIUsage_CutAnswerIsRefusedAndCharged(t *testing.T) {
	t.Parallel()
	forEachAIFeature(t, func(t *testing.T, e *aiUsageEnv) {
		ctx := context.Background()
		e.feature.setLimit(e.srv.cfg, 2)
		e.llm.answer = func(context.Context) (string, error) {
			return "", fmt.Errorf("gemini: %w", ai.ErrAnswerCut)
		}
		for range 2 {
			rec := e.send(ctx, 0)
			wantStatus(t, rec, http.StatusBadGateway)
			if _, detail := problemDetail(t, rec.Body.Bytes()); !strings.Contains(detail, "too long and was cut off") {
				t.Errorf("detail = %q, want it to say that the answer was cut off", detail)
			}
		}
		wantStatus(t, e.send(ctx, 0), http.StatusTooManyRequests)
		e.wantCalls(t, 2)
		cut := aiLogRow{"error", "answer_cut", scriptedInputTokens, scriptedOutputTokens}
		e.wantLog(t, cut, cut)
		e.wantUsage(t, 2, 2*scriptedInputTokens, 2*scriptedOutputTokens)
		e.wantCacheEntries(t, 0)
	})
}

func TestAIUsage_CachedEmptyAnswerIsNotServed(t *testing.T) {
	t.Parallel()
	forEachAIFeature(t, func(t *testing.T, e *aiUsageEnv) {
		ctx := context.Background()
		wantStatus(t, e.send(ctx, 0), http.StatusOK)
		e.wantCalls(t, 1)

		empty := `""`
		if e.feature.name == "nl_search" {
			empty = `null`
		}
		if _, err := e.db.DB().ExecContext(ctx, `UPDATE ai_cache SET response = $1::jsonb WHERE org_id = $2`, empty, e.orgID); err != nil {
			t.Fatalf("empty the cached response: %v", err)
		}
		rec := e.send(ctx, 0)
		wantStatus(t, rec, http.StatusOK)
		e.wantCalls(t, 2)
		if !strings.Contains(rec.Body.String(), `"cached":false`) {
			t.Errorf("body = %s, want an answer that is not from the cache", rec.Body)
		}

		// The answer replaced the empty entry.
		rec = e.send(ctx, 0)
		wantStatus(t, rec, http.StatusOK)
		e.wantCalls(t, 2)
		if !strings.Contains(rec.Body.String(), `"cached":true`) {
			t.Errorf("body = %s, want the cached answer", rec.Body)
		}
	})
}

// invalidQueryAnswers are nl_search answers that are JSON but no valid query, each with the
// error type it is logged as. aiPromptEcho stands where the model can repeat the user's words.
var invalidQueryAnswers = []struct{ name, answer, errorType string }{
	{"unknown logic", `{"logic":"` + aiPromptEcho + `","conditions":[{"field":"severity","operator":"eq","value":"high"}]}`, "dsl_parse"},
	{"unknown key", `{"logic":"and","conditions":[{"field":"severity","operator":"eq","value":"high","` + aiPromptEcho + `":1}]}`, "dsl_parse"},
	{"no conditions", `{"logic":"and","conditions":[]}`, "dsl_parse"},
	{"unknown field", `{"logic":"and","conditions":[{"field":"` + aiPromptEcho + `","operator":"eq","value":"high"}]}`, "dsl_validate"},
	{"unknown operator", `{"logic":"and","conditions":[{"field":"severity","operator":"` + aiPromptEcho + `","value":"high"}]}`, "dsl_validate"},
	{"null in a list", `{"logic":"and","conditions":[{"field":"cve_id","operator":"in","value":["` + aiPromptEcho + `",null]}]}`, "dsl_validate"},
	{"empty list", `{"logic":"or","conditions":[{"field":"cwe_ids","operator":"contains_all","value":[]},{"field":"description_primary","operator":"contains","value":"` + aiPromptEcho + `"}]}`, "dsl_validate"},
	{"null for a list", `{"logic":"and","conditions":[{"field":"affected.ecosystem","operator":"not_in","value":null}]}`, "dsl_validate"},
	{"null for a condition", `{"logic":"and","conditions":[null]}`, "dsl_parse"},
	{"unknown value", `{"logic":"and","conditions":[{"field":"severity","operator":"eq","value":"` + aiPromptEcho + `"}]}`, "dsl_validate"},
	{"too many text searches", textSearchAnswer(dsl.MaxTextSearches + 1), "dsl_validate"},
}

// textSearchAnswer is an nl_search answer with n text search conditions.
func textSearchAnswer(n int) string {
	condition := `{"field":"description_primary","operator":"contains","value":"` + aiPromptEcho + `"}`
	return `{"logic":"or","conditions":[` + strings.Repeat(condition+",", n-1) + condition + `]}`
}

// aiPromptEcho is a word of the user's that a generated query repeats.
const aiPromptEcho = "zz-acme-payroll-server"

// liftLimits lets a test send more requests than the tier's daily AI quota and API rate allow.
func (e *aiUsageEnv) liftLimits(t *testing.T) {
	t.Helper()
	e.feature.setLimit(e.srv.cfg, -1)
	if _, err := e.db.DB().ExecContext(t.Context(),
		`UPDATE organizations SET tier_overrides = '{"api_rate_limit": -1}' WHERE id = $1`, e.orgID); err != nil {
		t.Fatalf("lift the API rate limit: %v", err)
	}
}

func TestAIUsage_InvalidQueryIsChargedAndNotCached(t *testing.T) {
	t.Parallel()
	e := newAIUsageEnv(t, nlSearchCase)
	ctx := context.Background()
	e.liftLimits(t)
	var logged []aiLogRow
	for i, tc := range invalidQueryAnswers {
		e.llm.answer = func(context.Context) (string, error) { return tc.answer, nil }
		rec := e.send(ctx, 0)
		wantStatus(t, rec, http.StatusBadGateway)
		if strings.Contains(rec.Body.String(), aiPromptEcho) {
			t.Errorf("%s: the response quotes the query: %s", tc.name, rec.Body)
		}
		logged = append(logged, aiLogRow{"error", tc.errorType, scriptedInputTokens, scriptedOutputTokens})
		e.wantLog(t, logged...)
		e.wantCacheEntries(t, 0)
		e.wantUsage(t, i+1, (i+1)*scriptedInputTokens, (i+1)*scriptedOutputTokens)
	}

	// A retry asks the LLM again, and a valid query is served and cached.
	e.llm.answer = func(context.Context) (string, error) { return validDSLAnswer, nil }
	wantStatus(t, e.send(ctx, 0), http.StatusOK)
	wantStatus(t, e.send(ctx, 0), http.StatusOK)
	e.wantCalls(t, int32(len(invalidQueryAnswers))+1) //nolint:gosec // G115: a handful of cases
	e.wantCacheEntries(t, 1)
}

// TestAIUsage_TextSearchLimit sends generated queries on both sides of the limit on text searches.
// The answer above it tells the user what to change, since only the question can be reworded.
func TestAIUsage_TextSearchLimit(t *testing.T) {
	t.Parallel()
	e := newAIUsageEnv(t, nlSearchCase)
	ctx := context.Background()
	e.llm.answer = func(context.Context) (string, error) { return textSearchAnswer(dsl.MaxTextSearches + 1), nil }
	rec := e.send(ctx, 0)
	wantStatus(t, rec, http.StatusBadGateway)
	const want = `"detail":"the generated query has more than 10 text search conditions; ask for fewer words or package names at a time"`
	if !strings.Contains(rec.Body.String(), want) {
		t.Errorf("body = %s, want %s", rec.Body, want)
	}
	e.llm.answer = func(context.Context) (string, error) { return textSearchAnswer(dsl.MaxTextSearches), nil }
	wantStatus(t, e.send(ctx, 0), http.StatusOK)
	e.wantCalls(t, 2)
}

// TestAIUsage_LogsDoNotQuoteTheQuery checks what the server logs of a generated query that it
// cannot run: the kind of failure and the query's length, and nothing that the query says. It
// replaces the default logger, so it does not run in parallel.
func TestAIUsage_LogsDoNotQuoteTheQuery(t *testing.T) {
	logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)
	e := newAIUsageEnv(t, nlSearchCase)
	e.liftLimits(t)

	for _, tc := range invalidQueryAnswers {
		logs.Reset()
		e.llm.answer = func(context.Context) (string, error) { return tc.answer, nil }
		wantStatus(t, e.send(context.Background(), 0), http.StatusBadGateway)
		if strings.Contains(logs.String(), aiPromptEcho) {
			t.Errorf("%s: the log quotes the query: %s", tc.name, logs)
		}
		records := logs.JSONRecords(t, "msg", "ai: invalid answer")
		if len(records) != 1 {
			t.Fatalf("%s: %d records of the invalid answer, want 1; log: %s", tc.name, len(records), logs)
		}
		if got := records[0]; got["error_type"] != tc.errorType || got["response_bytes"] != float64(len(tc.answer)) {
			t.Errorf("%s: logged %v, want error_type %s and response_bytes %d", tc.name, got, tc.errorType, len(tc.answer))
		}
	}
}

// TestAIUsage_SpaceAroundAGeneratedValue requires a generated query with a space beside a
// value to run without it. The user cannot correct the model's answer, so a refusal would
// leave nothing to do but reword the question.
func TestAIUsage_SpaceAroundAGeneratedValue(t *testing.T) {
	t.Parallel()
	e := newAIUsageEnv(t, nlSearchCase)
	e.llm.answer = func(context.Context) (string, error) {
		return `{"logic":"and","conditions":[{"field":"cve_id","operator":"in","value":["` + aiTestCVE(3) + ` "]}]}`, nil
	}
	for _, cached := range []bool{false, true} {
		rec := e.send(context.Background(), 0)
		wantStatus(t, rec, http.StatusOK)
		var body struct {
			InterpretedQuery json.RawMessage `json:"interpreted_query"`
			Results          []struct {
				CVEID string `json:"cve_id"`
			} `json:"results"`
			Cached bool `json:"cached"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("decode: %v", err)
		}
		if len(body.Results) != 1 || body.Results[0].CVEID != aiTestCVE(3) || body.Cached != cached {
			t.Errorf("got %+v, want %s and cached %v", body, aiTestCVE(3), cached)
		}
		if query := string(body.InterpretedQuery); !strings.Contains(query, `"`+aiTestCVE(3)+`"`) {
			t.Errorf("interpreted_query = %s, want the value that was searched for", query)
		}
	}
}

// TestAIUsage_CachedInvalidQueryIsNotServed covers a cached query that the DSL's rules refuse,
// as one stored under other rules can be.
func TestAIUsage_CachedInvalidQueryIsNotServed(t *testing.T) {
	t.Parallel()
	e := newAIUsageEnv(t, nlSearchCase)
	ctx := context.Background()
	wantStatus(t, e.send(ctx, 0), http.StatusOK)
	if _, err := e.db.DB().ExecContext(ctx, `UPDATE ai_cache SET response = $1::jsonb WHERE org_id = $2`,
		invalidQueryAnswers[3].answer, e.orgID); err != nil {
		t.Fatalf("replace the cached response: %v", err)
	}
	wantStatus(t, e.send(ctx, 0), http.StatusOK)
	e.wantCalls(t, 2)
	wantStatus(t, e.send(ctx, 0), http.StatusOK)
	e.wantCalls(t, 2)
}

// TestAIUsage_AnswersCarryTheirPromptVersion checks the version that a feature caches and logs
// its answers under, and that an answer of another prompt version is not served.
func TestAIUsage_AnswersCarryTheirPromptVersion(t *testing.T) {
	t.Parallel()
	forEachAIFeature(t, func(t *testing.T, e *aiUsageEnv) {
		ctx := context.Background()
		wantStatus(t, e.send(ctx, 0), http.StatusOK)
		for _, table := range []string{"ai_cache", "ai_request_log"} {
			var got string
			if err := e.db.DB().QueryRowContext(ctx, `SELECT prompt_version FROM `+table+` WHERE org_id = $1`, e.orgID).Scan(&got); err != nil {
				t.Fatalf("read %s: %v", table, err)
			}
			if got != e.feature.promptVersion {
				t.Errorf("%s has prompt version %q, want %q, the version of the feature's prompt", table, got, e.feature.promptVersion)
			}
		}
		if _, err := e.db.DB().ExecContext(ctx, `UPDATE ai_cache SET prompt_version = 'other' WHERE org_id = $1`, e.orgID); err != nil {
			t.Fatalf("change the cached prompt version: %v", err)
		}
		wantStatus(t, e.send(ctx, 0), http.StatusOK)
		e.wantCalls(t, 2)
	})
}

// TestAIUsage_AnswerOfAnotherModelIsNotServed checks that a change of model asks the LLM
// again, and that the answers of both models stay cached. The request log keeps one input
// hash for one input, whatever the model.
func TestAIUsage_AnswerOfAnotherModelIsNotServed(t *testing.T) {
	t.Parallel()
	forEachAIFeature(t, func(t *testing.T, e *aiUsageEnv) {
		ctx := context.Background()
		first := e.srv.cfg.GeminiModel
		for i, model := range []string{first, "another-model", first, "another-model"} {
			e.srv.cfg.GeminiModel = model
			rec := e.send(ctx, 0)
			wantStatus(t, rec, http.StatusOK)
			if want := fmt.Sprintf(`"cached":%t`, i >= 2); !strings.Contains(rec.Body.String(), want) {
				t.Errorf("request %d, model %s: body = %s, want %s", i+1, model, rec.Body, want)
			}
		}
		e.wantCalls(t, 2)
		e.wantCacheEntries(t, 2)
		var inputs int
		if err := e.db.DB().QueryRowContext(ctx, `SELECT count(DISTINCT input_hash) FROM ai_request_log WHERE org_id = $1`, e.orgID).Scan(&inputs); err != nil {
			t.Fatalf("read ai_request_log: %v", err)
		}
		if inputs != 1 {
			t.Errorf("the request log has %d input hashes for one input, want 1", inputs)
		}
	})
}

// TestAIUsage_FailingQueryIsNotKept covers a valid generated query that the database cannot
// run, both when the LLM has just written it and when it comes from the cache: the search
// fails, and the next one asks the LLM again.
func TestAIUsage_FailingQueryIsNotKept(t *testing.T) {
	t.Parallel()
	e := newAIUsageEnv(t, nlSearchCase)
	ctx := context.Background()
	rename := func(from, to string) {
		t.Helper()
		if _, err := e.db.DB().ExecContext(ctx, fmt.Sprintf(`ALTER TABLE cves RENAME COLUMN %s TO %s`, from, to)); err != nil {
			t.Fatalf("rename the column: %v", err)
		}
	}
	queryFailed := aiLogRow{"error", "query_exec", scriptedInputTokens, scriptedOutputTokens}
	answered := aiLogRow{"success", "", scriptedInputTokens, scriptedOutputTokens}

	rename("severity", "renamed")
	wantStatus(t, e.send(ctx, 0), http.StatusInternalServerError)
	e.wantCacheEntries(t, 0)
	e.wantUsage(t, 1, scriptedInputTokens, scriptedOutputTokens)
	rename("renamed", "severity")
	wantStatus(t, e.send(ctx, 0), http.StatusOK)
	wantStatus(t, e.send(ctx, 1), http.StatusOK)
	e.wantCalls(t, 3)
	e.wantCacheEntries(t, 2)

	rename("severity", "renamed")
	wantStatus(t, e.send(ctx, 0), http.StatusInternalServerError)
	e.wantCalls(t, 3)
	e.wantCacheEntries(t, 1) // the answer to the other search stays
	rename("renamed", "severity")
	wantStatus(t, e.send(ctx, 0), http.StatusOK)
	e.wantCalls(t, 4)
	e.wantLog(t, queryFailed, answered, answered, aiLogRow{"error", "query_exec", 0, 0}, answered)
}

// TestSummarizeHandler_AffectedPackages checks that a summary request names the packages the
// merge stored, each once, and that a change to them asks for another summary.
func TestSummarizeHandler_AffectedPackages(t *testing.T) {
	t.Parallel()
	e := newAIUsageEnv(t, summarizeCase)
	ctx := context.Background()
	ranges := []feed.AffectedPackage{
		{Ecosystem: "npm", PackageName: "libfoo", RangeType: "SEMVER", Introduced: "0", Fixed: "1.2.0"},
		{Ecosystem: "npm", PackageName: "libfoo", RangeType: "SEMVER", Introduced: "2.0.0", Fixed: "2.1.0"},
	}
	summarize := func(wantCalls int32, wantPackages ...string) {
		t.Helper()
		e.db.MustIngest(t, ctx, feed.CanonicalPatch{CVEID: aiTestCVE(100), AffectedPackages: ranges}, "osv")
		wantStatus(t, e.send(ctx, 100), http.StatusOK)
		e.wantCalls(t, wantCalls)
		if got := e.llm.summaryInput.Load().AffectedPackages; !slices.Equal(got, wantPackages) {
			t.Errorf("affected packages in the prompt = %q, want %q", got, wantPackages)
		}
	}
	summarize(1, "libfoo (npm)")
	summarize(1, "libfoo (npm)") // the same packages: from the cache
	ranges = append(ranges, feed.AffectedPackage{Ecosystem: "npm", PackageName: "libfoo-extra", RangeType: "SEMVER", Introduced: "0"})
	summarize(2, "libfoo (npm)", "libfoo-extra (npm)")
}

// TestAIUsage_FailedCacheWriteKeepsTheAnswer checks that an answer which cannot be cached is
// still served, and charged once.
func TestAIUsage_FailedCacheWriteKeepsTheAnswer(t *testing.T) {
	t.Parallel()
	forEachAIFeature(t, func(t *testing.T, e *aiUsageEnv) {
		if _, err := e.db.DB().ExecContext(context.Background(), `ALTER TABLE ai_cache RENAME COLUMN response TO renamed`); err != nil {
			t.Fatalf("rename the column: %v", err)
		}
		wantStatus(t, e.send(context.Background(), 0), http.StatusOK)
		e.wantUsage(t, 1, scriptedInputTokens, scriptedOutputTokens)
		e.wantLog(t, aiLogRow{"success", "", scriptedInputTokens, scriptedOutputTokens})
		e.wantCacheEntries(t, 0)
	})
}

// TestAIUsage_ShutdownWaitsForTheCall stops the HTTP server during a call whose client has
// gone. The call goes on, and Shutdown must return only after the handler has recorded it,
// because the process closes the database next.
func TestAIUsage_ShutdownWaitsForTheCall(t *testing.T) {
	t.Parallel()
	e := newAIUsageEnv(t, summarizeCase)
	requestContext := make(chan context.Context, 1)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestContext <- r.Context()
		e.handler.ServeHTTP(w, r)
	}))
	defer ts.Close()

	called, release := make(chan struct{}), make(chan struct{})
	e.llm.answer = func(ctx context.Context) (string, error) {
		close(called)
		<-release
		return validSummaryAnswer, ctx.Err()
	}
	ctx, disconnect := context.WithCancel(context.Background())
	defer disconnect()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/orgs/"+e.orgID.String()+"/ai/summarize/"+aiTestCVE(0), nil)
	if err != nil {
		t.Fatalf("build the request: %v", err)
	}
	req.Header.Set("Cookie", "access_token="+e.token)
	req.Header.Set("X-Requested-By", "CVErt-Ops")
	requestDone := make(chan struct{})
	go func() {
		defer close(requestDone)
		if resp, err := ts.Client().Do(req); err == nil { //nolint:gosec // G704: the URL is the test server's
			_ = resp.Body.Close()
			t.Errorf("status = %d, want a request that its client cancelled", resp.StatusCode)
		}
	}()
	<-called
	disconnect()
	<-(<-requestContext).Done() // the server has noticed
	<-requestDone

	shutdown := make(chan error, 1)
	stopping := make(chan struct{})
	ts.Config.RegisterOnShutdown(func() { close(stopping) })
	go func() { shutdown <- ts.Config.Shutdown(context.Background()) }()
	<-stopping
	select {
	case err := <-shutdown:
		t.Fatalf("Shutdown returned %v during the call", err)
	default:
	}
	close(release)
	if err := <-shutdown; err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	e.wantUsage(t, 1, scriptedInputTokens, scriptedOutputTokens)
	e.wantLog(t, aiLogRow{"success", "", scriptedInputTokens, scriptedOutputTokens})
	e.wantCacheEntries(t, 1)
}

// TestAIUsage_ClientDisconnectsDuringTheCall checks that the call goes on without the client:
// its answer is charged and cached, and the retry is free.
func TestAIUsage_ClientDisconnectsDuringTheCall(t *testing.T) {
	t.Parallel()
	forEachAIFeature(t, func(t *testing.T, e *aiUsageEnv) {
		ctx, disconnect := context.WithCancel(context.Background())
		defer disconnect()
		e.llm.answer = func(callCtx context.Context) (string, error) {
			disconnect()
			<-ctx.Done()
			return e.feature.validAnswer, callCtx.Err()
		}
		e.send(ctx, 0)
		e.wantUsage(t, 1, scriptedInputTokens, scriptedOutputTokens)
		e.wantCacheEntries(t, 1)
		answered := aiLogRow{"success", "", scriptedInputTokens, scriptedOutputTokens}
		e.wantLog(t, answered)

		rec := e.send(context.Background(), 0)
		wantStatus(t, rec, http.StatusOK)
		if !strings.Contains(rec.Body.String(), `"cached":true`) {
			t.Errorf("body = %s, want the cached answer", rec.Body)
		}
		e.wantCalls(t, 1)
		e.wantUsage(t, 1, scriptedInputTokens, scriptedOutputTokens)
		e.wantLog(t, answered, aiLogRow{"success", "", 0, 0})
	})
}

// TestAIUsage_AbandonedCallHasATimeLimit checks that a call whose client has gone ends at
// GEMINI_TIMEOUT, and stays charged like any call that times out.
func TestAIUsage_AbandonedCallHasATimeLimit(t *testing.T) {
	t.Parallel()
	forEachAIFeature(t, func(t *testing.T, e *aiUsageEnv) {
		e.srv.cfg.GeminiTimeout = 100 * time.Millisecond
		ctx, disconnect := context.WithCancel(context.Background())
		defer disconnect()
		e.llm.answer = func(callCtx context.Context) (string, error) {
			disconnect()
			<-callCtx.Done()
			if !errors.Is(callCtx.Err(), context.DeadlineExceeded) {
				t.Errorf("the call ended with %v, want its time limit", callCtx.Err())
			}
			return "", callCtx.Err()
		}
		e.send(ctx, 0)
		e.wantUsage(t, 1, scriptedInputTokens, scriptedOutputTokens)
		e.wantLog(t, llmFailureRow)
		e.wantCacheEntries(t, 0)
	})
}

// TestAIUsage_AbandonedCallsAreBounded holds as many calls without a client as the server
// allows. One more is cancelled when its client goes, and stays charged, a request whose client
// stays is answered, and the calls that go on give their places back.
func TestAIUsage_AbandonedCallsAreBounded(t *testing.T) {
	t.Parallel()
	e := newAIUsageEnv(t, summarizeCase)
	e.feature.setLimit(e.srv.cfg, -1)
	// The test sends more requests than the API rate limiter's burst for the tier.
	if _, err := e.db.DB().ExecContext(context.Background(),
		`UPDATE organizations SET tier_overrides = '{"api_rate_limit": -1}' WHERE id = $1`, e.orgID); err != nil {
		t.Fatalf("lift the API rate limit: %v", err)
	}
	type callKey struct{}
	release := make(chan struct{})
	e.llm.answer = func(callCtx context.Context) (string, error) {
		if disconnect, ok := callCtx.Value(callKey{}).(context.CancelFunc); ok {
			disconnect()
			select {
			case <-release:
			case <-callCtx.Done():
			}
		}
		return validSummaryAnswer, callCtx.Err()
	}
	// abandon sends request n, whose client goes during the call, and checks what the handler
	// answers although nobody reads it: 503 for a call that was cancelled.
	abandon := func(n, want int) {
		ctx, disconnect := context.WithCancel(context.Background())
		defer disconnect()
		if rec := e.send(context.WithValue(ctx, callKey{}, disconnect), n); rec.Code != want {
			t.Errorf("abandoned request %d: status = %d, want %d; body: %s", n, rec.Code, want, rec.Body)
		}
	}

	var held sync.WaitGroup
	for n := range maxAbandonedAICalls {
		held.Go(func() { abandon(n, http.StatusOK) })
	}
	poll := time.NewTicker(time.Millisecond)
	defer poll.Stop()
	timeout := time.After(time.Minute)
	for len(e.srv.abandonedAICallSem) < maxAbandonedAICalls {
		select {
		case <-poll.C:
		case <-timeout:
			t.Fatalf("%d calls go on without a client, want %d", len(e.srv.abandonedAICallSem), maxAbandonedAICalls)
		}
	}
	e.llm.noOutput = true
	abandon(maxAbandonedAICalls, http.StatusServiceUnavailable)
	e.wantUsage(t, maxAbandonedAICalls+1, scriptedInputTokens, 0)
	e.wantLog(t, aiLogRow{"error", "llm_failure", scriptedInputTokens, 0})
	e.wantCacheEntries(t, 0)
	wantStatus(t, e.send(context.Background(), maxAbandonedAICalls+1), http.StatusOK)
	e.wantCacheEntries(t, 1)

	close(release)
	held.Wait()
	e.wantCacheEntries(t, maxAbandonedAICalls+1)
	if n := len(e.srv.abandonedAICallSem); n != 0 {
		t.Errorf("%d places are taken after the calls ended, want 0", n)
	}
	abandon(maxAbandonedAICalls, http.StatusOK)
	e.wantCacheEntries(t, maxAbandonedAICalls+2)
}

// TestAIUsage_NoCallForAClientThatHasGone sends a request that is cancelled before its call.
func TestAIUsage_NoCallForAClientThatHasGone(t *testing.T) {
	t.Parallel()
	e := newAIUsageEnv(t, nlSearchCase)
	// The cancellation comes with the cache lookup, the last step before the charge.
	ctx, disconnect := context.WithCancel(context.Background())
	defer disconnect()
	lock, err := e.db.DB().BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer lock.Rollback() //nolint:errcheck // releases the lock
	if _, err := lock.ExecContext(context.Background(), `LOCK TABLE ai_cache IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatalf("lock the cache: %v", err)
	}
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		e.send(ctx, 0)
	}()
	e.db.WaitForLockWait(t, context.Background(), "name: GetAICache", finished)
	disconnect()
	<-finished
	e.wantCalls(t, 0)
	e.wantUsage(t, 0, 0, 0)
	e.wantLog(t)
}

// TestAIUsage_CallTimesOut checks that a call which reaches its time limit stays charged,
// although it has no token counts: the vendor may have billed what the model wrote.
func TestAIUsage_CallTimesOut(t *testing.T) {
	t.Parallel()
	forEachAIFeature(t, func(t *testing.T, e *aiUsageEnv) {
		e.llm.noOutput = true
		e.llm.answer = func(ctx context.Context) (string, error) {
			ctx, cancel := context.WithTimeout(ctx, time.Millisecond)
			defer cancel()
			<-ctx.Done()
			return "", ctx.Err()
		}
		wantStatus(t, e.send(context.Background(), 0), http.StatusServiceUnavailable)
		e.wantUsage(t, 1, scriptedInputTokens, 0)
		e.wantLog(t, aiLogRow{"error", "llm_failure", scriptedInputTokens, 0})
	})
}

func TestAIUsage_CallPanics(t *testing.T) {
	t.Parallel()
	forEachAIFeature(t, func(t *testing.T, e *aiUsageEnv) {
		sentinel := errors.New("LLM client panic sentinel")
		e.llm.answer = func(context.Context) (string, error) { panic(sentinel) }
		// The entry takes the panic report that Recoverer otherwise prints.
		entry := &recordingLogEntry{}
		ctx := context.WithValue(context.Background(), middleware.LogEntryCtxKey, entry)
		if rec := e.send(ctx, 0); rec.Code != http.StatusInternalServerError {
			t.Errorf("status = %d, want 500", rec.Code)
		}
		if len(entry.panics) != 1 || entry.panics[0].value != sentinel {
			t.Errorf("Recoverer recovered %v, want only the sentinel", entry.panics)
		}
		e.wantUsage(t, 0, 0, 0)
		e.wantLog(t, aiLogRow{"error", "llm_failure", 0, 0})
		e.wantCacheEntries(t, 0)
	})
}

func TestAIUsage_RefusedRequestsAreNotCounted(t *testing.T) {
	t.Parallel()
	forEachAIFeature(t, func(t *testing.T, e *aiUsageEnv) {
		ctx := context.Background()
		n := 0
		next := func(want int) {
			t.Helper()
			rec := e.send(ctx, n)
			n++
			wantStatus(t, rec, want)
			if want == http.StatusTooManyRequests && rec.Header().Get("Retry-After") == "" {
				t.Error("a refused request has no Retry-After")
			}
		}
		wantCount := func(count int) {
			t.Helper()
			e.wantUsage(t, count, count*scriptedInputTokens, count*scriptedOutputTokens)
		}

		e.feature.setLimit(e.srv.cfg, 1)
		next(http.StatusOK)
		for range 3 {
			next(http.StatusTooManyRequests)
		}
		wantCount(1)

		// An override raised during the day allows exactly the difference.
		if err := e.db.SetAIQuotaOverride(ctx, e.orgID, e.feature.name, 2); err != nil {
			t.Fatalf("raise the override: %v", err)
		}
		next(http.StatusOK)
		next(http.StatusTooManyRequests)
		wantCount(2)

		// One lowered below the day's count refuses, and leaves the count.
		if err := e.db.SetAIQuotaOverride(ctx, e.orgID, e.feature.name, 1); err != nil {
			t.Fatalf("lower the override: %v", err)
		}
		next(http.StatusTooManyRequests)
		wantCount(2)
		e.wantCalls(t, 2)
	})
}

func TestAIUsage_LimitZeroRefusesTheFirstRequest(t *testing.T) {
	t.Parallel()
	forEachAIFeature(t, func(t *testing.T, e *aiUsageEnv) {
		if err := e.db.SetAIQuotaOverride(context.Background(), e.orgID, e.feature.name, 0); err != nil {
			t.Fatalf("SetAIQuotaOverride: %v", err)
		}
		wantStatus(t, e.send(context.Background(), 0), http.StatusTooManyRequests)
		wantStatus(t, e.send(context.Background(), 1), http.StatusTooManyRequests)
		e.wantUsage(t, 0, 0, 0)
		e.wantCalls(t, 0)
	})
}

func TestAIUsage_NegativeLimitIsUnlimited(t *testing.T) {
	t.Parallel()
	forEachAIFeature(t, func(t *testing.T, e *aiUsageEnv) {
		e.feature.setLimit(e.srv.cfg, -1)
		for n := range 3 {
			wantStatus(t, e.send(context.Background(), n), http.StatusOK)
		}
		e.wantUsage(t, 3, 3*scriptedInputTokens, 3*scriptedOutputTokens)
	})
}

func TestAIUsage_ConcurrentRequestsStopAtTheLimit(t *testing.T) {
	t.Parallel()
	forEachAIFeature(t, func(t *testing.T, e *aiUsageEnv) {
		const limit, requests = 3, 8
		e.feature.setLimit(e.srv.cfg, limit)
		var wg sync.WaitGroup
		var answered, refused atomic.Int32
		for n := range requests {
			wg.Go(func() {
				switch rec := e.send(context.Background(), n); rec.Code {
				case http.StatusOK:
					answered.Add(1)
				case http.StatusTooManyRequests:
					refused.Add(1)
				default:
					t.Errorf("request %d: status %d; body: %s", n, rec.Code, rec.Body)
				}
			})
		}
		wg.Wait()
		if answered.Load() != limit || refused.Load() != requests-limit {
			t.Errorf("%d answered and %d refused, want %d and %d", answered.Load(), refused.Load(), limit, requests-limit)
		}
		e.wantCalls(t, limit)
		e.wantUsage(t, limit, limit*scriptedInputTokens, limit*scriptedOutputTokens)
	})
}

func TestAIUsage_QuotaOffChargesNothing(t *testing.T) {
	t.Parallel()
	forEachAIFeature(t, func(t *testing.T, e *aiUsageEnv) {
		ctx := context.Background()
		wantStatus(t, e.send(ctx, 0), http.StatusOK)
		e.wantUsage(t, 1, scriptedInputTokens, scriptedOutputTokens)

		// A failure of a request that was not charged takes nothing off the count.
		e.srv.cfg.AIQuotaEnabled = false
		e.llm.answer = func(context.Context) (string, error) { return "", errors.New("outage") }
		wantStatus(t, e.send(ctx, 1), http.StatusServiceUnavailable)
		e.wantUsage(t, 1, scriptedInputTokens, scriptedOutputTokens)
	})
}

// TestAIUsage_UnreadableOverrideIsRefused checks that a request whose quota is not known
// does not run on the tier's default, which can be higher than the override.
func TestAIUsage_UnreadableOverrideIsRefused(t *testing.T) {
	t.Parallel()
	forEachAIFeature(t, func(t *testing.T, e *aiUsageEnv) {
		if _, err := e.db.DB().ExecContext(context.Background(), `ALTER TABLE ai_quota_overrides RENAME COLUMN daily_limit TO renamed`); err != nil {
			t.Fatalf("rename the column: %v", err)
		}
		wantStatus(t, e.send(context.Background(), 0), http.StatusInternalServerError)
		e.wantCalls(t, 0)
		var none int
		if err := e.db.DB().QueryRowContext(context.Background(),
			`SELECT 1 FROM ai_usage_counters WHERE org_id = $1`, e.orgID).Scan(&none); !errors.Is(err, sql.ErrNoRows) {
			t.Errorf("a usage counter row exists (err %v), want none", err)
		}
	})
}
