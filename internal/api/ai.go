// ABOUTME: HTTP handlers for AI-powered NL search and CVE summarization.
// ABOUTME: Handles quota enforcement, caching, DSL compilation, and request logging.
package api

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/danielgtaylor/huma/v2"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/ai"
	"github.com/scarson/cvert-ops/internal/alert/dsl"
	"github.com/scarson/cvert-ops/internal/ecosystem"
	"github.com/scarson/cvert-ops/internal/metrics"
	"github.com/scarson/cvert-ops/internal/store"
	generated "github.com/scarson/cvert-ops/internal/store/generated"
	"github.com/scarson/cvert-ops/internal/textclean"
	"github.com/scarson/cvert-ops/internal/tier"
)

// ── Request / response types ────────────────────────────────────────────────────

type nlSearchRequest struct {
	Query string `json:"query" maxLength:"1000"`
}

type nlSearchResult struct {
	InterpretedQuery json.RawMessage `json:"interpreted_query"`
	Results          []CVEItem       `json:"results"`
	NextCursor       string          `json:"next_cursor,omitempty"`
	Model            string          `json:"model"`
	Cached           bool            `json:"cached"`
}

type summarizeResponse struct {
	CVEID   string `json:"cve_id"`
	Summary string `json:"summary"`
	Model   string `json:"model"`
	Cached  bool   `json:"cached"`
}

// ── NL Search Handler ───────────────────────────────────────────────────────────

// nlSearchHandler handles POST /api/v1/orgs/{org_id}/ai/nl-search.
// Translates a natural language query to DSL via the LLM, executes it, and
// returns matching CVEs.
func (srv *Server) nlSearchHandler(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	orgID, ok := r.Context().Value(ctxOrgID).(uuid.UUID)
	if !ok {
		writeProblem(w, http.StatusBadRequest, "bad request")
		return
	}
	userID, _ := r.Context().Value(ctxUserID).(uuid.UUID)

	if srv.llm == nil {
		writeProblem(w, http.StatusServiceUnavailable, "AI features not configured")
		return
	}

	// Parse request body.
	var body nlSearchRequest
	if !decodeJSON(w, r, &body) {
		return
	}

	// Validate query.
	query := strings.TrimSpace(body.Query)
	if query == "" {
		writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed",
			&huma.ErrorDetail{Message: "query must not be empty", Location: "body.query"})
		return
	}
	if utf8.RuneCountInString(query) > maxNlQueryLength {
		writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed",
			&huma.ErrorDetail{Message: "query must not exceed 1000 characters", Location: "body.query"})
		return
	}

	// Parse pagination params from query string.
	cursor := r.URL.Query().Get("cursor")
	if store.ValidateDSLCursor(cursor) != nil {
		writeProblem(w, http.StatusBadRequest, "invalid cursor")
		return
	}
	limit, ok2 := parseLimitParam(w, r, 25, 100)
	if !ok2 {
		return
	}

	req := aiRequest{
		feature:       "nl_search",
		promptVersion: ai.QueryPromptVersion(),
		limits: ai.TierLimits{
			Free:       srv.cfg.AINLSearchLimitFree,
			Pro:        srv.cfg.AINLSearchLimitPro,
			Enterprise: srv.cfg.AINLSearchLimitEnterprise,
		},
		cacheTTL:  srv.cfg.AICacheNLSearchTTL,
		orgID:     orgID,
		userID:    userID,
		inputHash: fmt.Sprintf("%x", sha256.Sum256([]byte(query))),
		start:     start,
		cutDetail: "the AI's answer to this question was too long and was cut off; ask a shorter or simpler question",
	}
	var compiled *dsl.CompiledRule
	check := func(response json.RawMessage) (err error) {
		compiled, err = compileQueryAnswer(response)
		return err
	}
	answer, ok := srv.answerAIRequest(w, r, req, check, func(ctx context.Context) (aiAnswer, error) {
		result, err := srv.llm.GenerateStructuredQuery(ctx, query)
		return aiAnswer{response: trimQueryValues(result.QueryJSON), inputTokens: result.InputTokens, outputTokens: result.OutputTokens}, err
	})
	if !ok {
		return
	}

	// Execute DSL query.
	results, nextCursor, execErr := srv.store.ExecuteDSLQuery(r.Context(), compiled, cursor, limit)
	if errors.Is(execErr, store.ErrInvalidCursor) {
		// Backstop: ValidateDSLCursor has already refused any cursor that
		// ExecuteDSLQuery cannot decode, so this branch keeps an invalid
		// cursor a 400 even if the two checks ever diverge.
		writeProblem(w, http.StatusBadRequest, "invalid cursor")
		return
	}
	if execErr != nil && r.Context().Err() != nil {
		// The client has gone, which stops the query. Its answer is good, and is in the
		// cache for a retry.
		srv.recordAISuccess(r.Context(), req, answer)
		return
	}
	if execErr != nil {
		srv.forgetAIAnswer(r.Context(), req, answer)
		srv.recordAIFailure(r.Context(), req, answer, "query_exec")
		writeSearchFailure(w, r, execErr)
		return
	}

	// Convert to API items.
	items := make([]CVEItem, len(results))
	for i, c := range results {
		items[i] = cveToItem(c)
	}

	// Log and respond.
	srv.recordAISuccess(r.Context(), req, answer)

	writeJSON(w, http.StatusOK, nlSearchResult{
		InterpretedQuery: answer.response,
		Results:          items,
		NextCursor:       nextCursor,
		Model:            srv.cfg.GeminiModel,
		Cached:           answer.cached,
	})
}

// ── Summarize Handler ───────────────────────────────────────────────────────────

// summarizeHandler handles POST /api/v1/orgs/{org_id}/ai/summarize/{cve_id}.
// Generates a concise summary of a CVE using the LLM.
func (srv *Server) summarizeHandler(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	orgID, ok := r.Context().Value(ctxOrgID).(uuid.UUID)
	if !ok {
		writeProblem(w, http.StatusBadRequest, "bad request")
		return
	}
	userID, _ := r.Context().Value(ctxUserID).(uuid.UUID)

	if srv.llm == nil {
		writeProblem(w, http.StatusServiceUnavailable, "AI features not configured")
		return
	}

	cveID := chi.URLParam(r, "cve_id")
	if cveID == "" {
		writeProblem(w, http.StatusBadRequest, "cve_id is required")
		return
	}
	if !isValidCVEID(cveID) {
		writeProblem(w, http.StatusBadRequest, "invalid cve_id format")
		return
	}

	// Fetch CVE.
	cve, err := srv.store.GetCVE(r.Context(), cveID)
	if err != nil {
		slog.ErrorContext(r.Context(), "ai: get cve", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}
	if cve == nil {
		writeProblem(w, http.StatusNotFound, "CVE not found")
		return
	}

	pkgs, err := srv.store.GetCVEAffectedPackageNames(r.Context(), cveID)
	if err != nil {
		slog.ErrorContext(r.Context(), "ai: get affected packages", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}

	req := aiRequest{
		feature:       "summarize",
		promptVersion: ai.SummaryPromptVersion(),
		limits: ai.TierLimits{
			Free:       srv.cfg.AISummarizeLimitFree,
			Pro:        srv.cfg.AISummarizeLimitPro,
			Enterprise: srv.cfg.AISummarizeLimitEnterprise,
		},
		cacheTTL: srv.cfg.AICacheSummarizeTTL,
		orgID:    orgID,
		userID:   userID,
		// Both change hashes: the material hash covers the affected packages and leaves
		// out the description, which the match inputs hash covers.
		inputHash: fmt.Sprintf("%x", sha256.Sum256([]byte(cveID+cve.MaterialHash.String+cve.MatchInputsHash.String))),
		start:     start,
		cutDetail: "the AI's summary was too long and was cut off; try again later",
	}
	answer, ok := srv.answerAIRequest(w, r, req, checkSummaryAnswer, func(ctx context.Context) (aiAnswer, error) {
		result, err := srv.llm.Summarize(ctx, buildSummaryInput(cve, pkgs))
		response, _ := json.Marshal(result.Summary) // a string always marshals
		return aiAnswer{response: response, inputTokens: result.InputTokens, outputTokens: result.OutputTokens}, err
	})
	if !ok {
		return
	}

	// Log and respond.
	srv.recordAISuccess(r.Context(), req, answer)

	writeJSON(w, http.StatusOK, summarizeResponse{
		CVEID:   cveID,
		Summary: summaryText(answer.response),
		Model:   srv.cfg.GeminiModel,
		Cached:  answer.cached,
	})
}

// ── Helpers ─────────────────────────────────────────────────────────────────────

// aiBookkeepingTimeout bounds each group of database writes that charge or record an AI request.
const aiBookkeepingTimeout = 5 * time.Second

// aiBookkeepingContext returns a context for the writes that charge or record an AI request.
// It keeps the values of ctx but not its cancellation: a client that disconnects must not lose
// a refund, a request log row, a token count or an answer that is already paid for. The writes
// run in the handler's own goroutine, so a graceful shutdown waits for them.
func aiBookkeepingContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), aiBookkeepingTimeout)
}

// maxAbandonedAICalls is how many LLM calls can go on at once on this server after their
// client has gone, all orgs together. It bounds the work that clients can leave behind by
// sending requests and disconnecting.
const maxAbandonedAICalls = 8

// llmCallContext returns the context of the LLM call for the request that ctx belongs to, and
// a function that must be called when the call has ended. The call has GEMINI_TIMEOUT to
// finish. It goes on when the client disconnects, so that the answer is charged and cached
// and a retry is free. When maxAbandonedAICalls calls already go on like that, it is cancelled
// with its client.
//
// The call runs in the handler's own goroutine, so a graceful shutdown waits for it, for as
// long as SHUTDOWN_TIMEOUT_SECONDS allows.
func (srv *Server) llmCallContext(ctx context.Context) (context.Context, context.CancelFunc) {
	callCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), srv.cfg.GeminiTimeout)
	clientLeft := make(chan struct{})
	stopWatching := context.AfterFunc(ctx, func() {
		defer close(clientLeft)
		select {
		case srv.abandonedAICallSem <- struct{}{}:
			<-callCtx.Done()
			<-srv.abandonedAICallSem
		default:
			cancel()
		}
	})
	return callCtx, func() {
		cancel()
		if !stopWatching() {
			<-clientLeft // the slot is free again
		}
	}
}

// aiRequest is what the quota, the cache and the request log need to know of one AI request.
type aiRequest struct {
	feature       string
	promptVersion string // of the feature's own prompt
	limits        ai.TierLimits
	cacheTTL      time.Duration
	orgID, userID uuid.UUID
	inputHash     string // of the input alone, for the request log
	start         time.Time
	cutDetail     string // tells the caller that the answer reached its token limit
}

// aiCacheHash returns the hash that the answer to req is cached under, beside its org, feature
// and prompt version. It covers the model and the input, so that an answer of one model is not
// served for another.
func (srv *Server) aiCacheHash(req aiRequest) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(srv.cfg.GeminiModel+"\x00"+req.inputHash)))
}

// aiAnswer is the answer to an AI request, from the LLM or from the cache. Beside a failed
// call's error it holds the call's token counts.
type aiAnswer struct {
	response                  json.RawMessage // in the form the cache stores
	inputTokens, outputTokens int             // zero for a cached answer
	cached                    bool
}

// errNoAnswer is the failure of an LLM call whose response holds no answer.
var errNoAnswer = errors.New("the answer is empty")

// errCallPanicked is the failure recorded for an LLM call that panics.
var errCallPanicked = errors.New("the call panicked")

// invalidAnswerError is the failure of a request whose answer is there but breaks the rules
// for it, or was cut off at its token limit. The LLM did its work, so the request stays
// charged. It leaves out the rule's own error, which quotes the answer: a generated query can
// repeat the user's words.
type invalidAnswerError struct {
	errorType string // for the logs
	detail    string // for the problem response
}

func (e *invalidAnswerError) Error() string { return "invalid answer: " + e.errorType }

// answerAIRequest is the path that every AI handler takes to an answer: the cache, then the
// quota, then call, which asks the LLM. check returns nil for an answer that can be served,
// an *invalidAnswerError for one that breaks the rules, and any other error for a response
// that holds no answer, which is a failed call. Only an answer that passes is cached, and a
// cached one that does not pass is not served. When there is no answer to serve it writes the
// problem response, unless the client has gone, and returns false.
func (srv *Server) answerAIRequest(w http.ResponseWriter, r *http.Request, req aiRequest, check func(json.RawMessage) error, call func(context.Context) (aiAnswer, error)) (aiAnswer, bool) {
	ctx := r.Context()

	// Cache check (before quota — cache hits don't cost LLM API calls).
	cached, hit, err := srv.store.GetAICache(ctx, req.orgID, req.feature, req.promptVersion, srv.aiCacheHash(req))
	if err != nil {
		slog.ErrorContext(ctx, "ai: cache get", "error", err)
		// Non-fatal — proceed without cache.
	}
	if hit && check(cached) == nil {
		metrics.AICacheHitsTotal.WithLabelValues(req.feature).Inc()
		return aiAnswer{response: cached, cached: true}, true
	}
	metrics.AICacheMissesTotal.WithLabelValues(req.feature).Inc()
	if ctx.Err() != nil {
		return aiAnswer{}, false // the client has gone, and nothing is charged yet
	}

	chargedOn, ok := srv.chargeAIRequest(w, r, req)
	if !ok {
		return aiAnswer{}, false
	}
	answer, err := srv.callLLM(ctx, req, chargedOn, check, call)
	if invalid, ok := errors.AsType[*invalidAnswerError](err); ok {
		slog.ErrorContext(ctx, "ai: invalid answer", "feature", req.feature, "error_type", invalid.errorType,
			"response_bytes", len(answer.response))
		writeProblem(w, http.StatusBadGateway, invalid.detail)
		return aiAnswer{}, false
	}
	if err != nil {
		slog.ErrorContext(ctx, "ai: llm call", "feature", req.feature, "error", err)
		detail := "AI service unavailable"
		if errors.Is(err, ai.ErrModelNotFound) {
			detail = "the AI model set on this server is not available; its operator has to set another one"
		}
		writeProblem(w, http.StatusServiceUnavailable, detail)
		return aiAnswer{}, false
	}
	return answer, true
}

// chargeAIRequest counts the request against the org's daily quota and returns the day it was
// counted on, nil when quotas are off. When the request may not run it writes the problem
// response and returns false, and the request is not counted.
func (srv *Server) chargeAIRequest(w http.ResponseWriter, r *http.Request, req aiRequest) (chargedOn *time.Time, ok bool) {
	if !srv.cfg.AIQuotaEnabled {
		return nil, true
	}
	// Detached, so that a disconnect cannot leave it unknown whether the request was counted.
	ctx, cancel := aiBookkeepingContext(r.Context())
	defer cancel()
	limit, err := srv.resolveAIQuotaLimit(ctx, req)
	if err != nil {
		slog.ErrorContext(ctx, "ai: get quota override", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return nil, false
	}
	day, counted, err := srv.store.IncrementAIUsage(ctx, req.orgID, req.feature, limit)
	if err != nil {
		slog.ErrorContext(ctx, "ai: increment usage", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return nil, false
	}
	if !counted {
		metrics.AIQuotaDenialsTotal.WithLabelValues(req.feature).Inc()
		w.Header().Set("Retry-After", retryAfterMidnight())
		writeProblem(w, http.StatusTooManyRequests, "daily AI quota exceeded")
		return nil, false
	}
	return &day, true
}

// callLLM makes the call and records it, also when the call panics or its client disconnects.
func (srv *Server) callLLM(ctx context.Context, req aiRequest, chargedOn *time.Time, check func(json.RawMessage) error, call func(context.Context) (aiAnswer, error)) (answer aiAnswer, err error) {
	failure := errCallPanicked
	defer func() { srv.recordLLMCall(ctx, req, chargedOn, answer, failure) }()

	callCtx, ended := srv.llmCallContext(ctx)
	defer ended()
	answer, failure = call(callCtx)
	switch {
	case failure == nil:
		failure = check(answer.response)
	case errors.Is(failure, ai.ErrAnswerCut):
		failure = &invalidAnswerError{errorType: "answer_cut", detail: req.cutDetail}
	}
	return answer, failure
}

// refundable reports whether a call without an answer gives the request back: only when the
// model wrote nothing that the vendor bills. A call that was stopped, by its time limit or
// because its client left, and one whose response could not be read have no token counts and
// may have been billed, so they stay charged, and the daily limit bounds the cost of answers
// that never end.
func refundable(answer aiAnswer, failure error) bool {
	return answer.outputTokens == 0 && !errors.Is(failure, ai.ErrAnswerUnread) &&
		!errors.Is(failure, context.DeadlineExceeded) && !errors.Is(failure, context.Canceled)
}

// recordLLMCall records a call that ended with failure, nil for an answer that can be served.
// It caches such an answer, refunds a refundable call, logs either kind of failure, and adds
// the token counts of every call to the day the request was charged on.
func (srv *Server) recordLLMCall(ctx context.Context, req aiRequest, chargedOn *time.Time, answer aiAnswer, failure error) {
	ctx, cancel := aiBookkeepingContext(ctx)
	defer cancel()

	if invalid, ok := errors.AsType[*invalidAnswerError](failure); ok {
		srv.recordAIFailure(ctx, req, answer, invalid.errorType)
	} else if failure != nil {
		if chargedOn != nil && refundable(answer, failure) {
			if err := srv.store.DecrementAIUsage(ctx, req.orgID, req.feature, *chargedOn); err != nil {
				slog.ErrorContext(ctx, "ai: decrement usage after failure", "error", err)
			}
		}
		srv.recordAIFailure(ctx, req, answer, "llm_failure")
	}

	if chargedOn != nil {
		if err := srv.store.UpdateAIUsageTokens(ctx, req.orgID, req.feature, *chargedOn, answer.inputTokens, answer.outputTokens); err != nil {
			slog.ErrorContext(ctx, "ai: update tokens", "error", err)
		}
	}
	metrics.AITokensTotal.WithLabelValues(req.feature, "input").Add(float64(answer.inputTokens))
	metrics.AITokensTotal.WithLabelValues(req.feature, "output").Add(float64(answer.outputTokens))

	if failure == nil {
		if err := srv.store.PutAICache(ctx, req.orgID, req.feature, req.promptVersion, srv.aiCacheHash(req), answer.response, req.cacheTTL); err != nil {
			slog.ErrorContext(ctx, "ai: cache put", "error", err)
		}
	}
}

// forgetAIAnswer removes an answer that proved to be of no use from the cache, so that a retry
// asks the LLM again.
func (srv *Server) forgetAIAnswer(ctx context.Context, req aiRequest, answer aiAnswer) {
	ctx, cancel := aiBookkeepingContext(ctx)
	defer cancel()
	if err := srv.store.DeleteAICache(ctx, req.orgID, req.feature, req.promptVersion, srv.aiCacheHash(req), answer.response); err != nil {
		slog.ErrorContext(ctx, "ai: cache delete", "error", err)
	}
}

// compileQueryAnswer checks and compiles the query in a structured query response.
func compileQueryAnswer(response json.RawMessage) (*dsl.CompiledRule, error) {
	if text := strings.TrimSpace(string(response)); text == "" || text == "null" {
		return nil, errNoAnswer
	}
	rule, err := dsl.Parse(response)
	if err != nil {
		return nil, &invalidAnswerError{errorType: "dsl_parse", detail: "AI returned invalid query structure"}
	}
	if hasBlockingErrors(dsl.ValidateSearch(rule)) {
		detail := "AI returned invalid query"
		if dsl.TooManyTextSearches(rule) {
			detail = fmt.Sprintf("the generated query has more than %d text search conditions; ask for fewer words or package names at a time", dsl.MaxTextSearches)
		}
		return nil, &invalidAnswerError{errorType: "dsl_validate", detail: detail}
	}
	compiled, err := dsl.Compile(rule, uuid.Nil, 0, uuid.Nil, nil)
	if err != nil {
		return nil, &invalidAnswerError{errorType: "dsl_compile", detail: "AI returned invalid query"}
	}
	return compiled, nil
}

// trimQueryValues returns a generated query without white space around the values it compares
// exactly: the user can only reword the question, not correct the query, and the same question
// tends to give the same answer. A response that is no query is returned as it is.
func trimQueryValues(response json.RawMessage) json.RawMessage {
	rule, err := dsl.Parse(response)
	if err != nil {
		return response
	}
	trimmed, changed := dsl.TrimExactValues(rule)
	if !changed {
		return response
	}
	raw, err := json.Marshal(trimmed)
	if err != nil {
		return response
	}
	return raw
}

// checkSummaryAnswer returns errNoAnswer for a summarize response without text.
func checkSummaryAnswer(response json.RawMessage) error {
	if strings.TrimSpace(summaryText(response)) == "" {
		return errNoAnswer
	}
	return nil
}

// summaryText returns the summary in a summarize response, a JSON string, or "" when the
// response is no string.
func summaryText(response json.RawMessage) string {
	var summary string
	if err := json.Unmarshal(response, &summary); err != nil {
		return ""
	}
	return summary
}

// resolveAIQuotaLimit fetches any per-org override and resolves the effective
// daily limit using the tier hierarchy. A negative limit is unlimited.
func (srv *Server) resolveAIQuotaLimit(ctx context.Context, req aiRequest) (int, error) {
	override, hasOverride, err := srv.store.GetAIQuotaOverride(ctx, req.orgID, req.feature)
	if err != nil {
		return 0, err
	}
	orgTier := "free"
	if resolver, ok := ctx.Value(ctxTierResolver).(*tier.Resolver); ok {
		orgTier = resolver.Tier
	}
	return ai.ResolveLimit(override, hasOverride, req.limits, orgTier), nil
}

// recordAISuccess logs and counts an AI request that has its answer.
func (srv *Server) recordAISuccess(ctx context.Context, req aiRequest, answer aiAnswer) {
	srv.logAIRequest(ctx, req, answer, "success", "")
	metrics.AIRequestsTotal.WithLabelValues(req.feature, "ok").Inc()
	metrics.AIRequestDuration.WithLabelValues(req.feature).Observe(time.Since(req.start).Seconds())
}

// recordAIFailure logs and counts an AI request that failed for the reason errorType names.
func (srv *Server) recordAIFailure(ctx context.Context, req aiRequest, answer aiAnswer, errorType string) {
	srv.logAIRequest(ctx, req, answer, "error", errorType)
	metrics.AIRequestsTotal.WithLabelValues(req.feature, "error").Inc()
}

// logAIRequest records an AI request to the request log table.
func (srv *Server) logAIRequest(ctx context.Context, req aiRequest, answer aiAnswer, status, errorType string) {
	ctx, cancel := aiBookkeepingContext(ctx)
	defer cancel()
	latency := time.Since(req.start).Milliseconds()
	if err := srv.store.InsertAIRequestLog(ctx, store.AIRequestLogEntry{
		OrgID:         req.orgID,
		UserID:        req.userID,
		Feature:       req.feature,
		InputHash:     req.inputHash,
		PromptVersion: req.promptVersion,
		Model:         srv.cfg.GeminiModel,
		CacheHit:      answer.cached,
		InputTokens:   answer.inputTokens,
		OutputTokens:  answer.outputTokens,
		LatencyMS:     int(latency), //nolint:gosec // G115: latency in ms fits int
		Status:        status,
		ErrorType:     errorType,
	}); err != nil {
		slog.ErrorContext(ctx, "ai: log request", "error", err)
	}
}

// The bounds on the affected packages in a summary prompt. A distribution's kernel advisories
// can name hundreds, and the names are feed text of up to a kilobyte.
const (
	maxSummaryPackages     = 20
	maxSummaryPackageBytes = 200 // a name with its ecosystem
)

// buildSummaryInput constructs a CVESummaryInput from a CVE row and its affected packages.
func buildSummaryInput(cve *generated.CVE, pkgs []generated.GetCVEAffectedPackageNamesRow) ai.CVESummaryInput {
	input := ai.CVESummaryInput{
		CVEID:            cve.CveID,
		ExploitAvailable: cve.ExploitAvailable,
		InCISAKEV:        cve.InCisaKev,
	}
	input.AffectedPackages, input.AffectedPackagesOmitted = summaryPackages(pkgs)
	if cve.Severity.Valid {
		input.Severity = cve.Severity.String
	}
	if cve.DescriptionPrimary.Valid {
		input.Description = textclean.Sanitize(cve.DescriptionPrimary.String)
	}
	if cve.CvssV3Score.Valid {
		input.CVSSV3Score = &cve.CvssV3Score.Float64
	}
	if cve.CvssV4Score.Valid {
		input.CVSSV4Score = &cve.CvssV4Score.Float64
	}
	if cve.EpssScore.Valid {
		input.EPSSScore = &cve.EpssScore.Float64
	}
	if len(cve.CweIds) > 0 {
		input.CWEIDs = cve.CweIds
	}
	return input
}

// summaryPackages returns pkgs as "name (ecosystem)", cleaned like the other feed text and
// within the bounds of a summary prompt, and how many packages that leaves out. A name that is
// too long is left out, not cut: a cut name is the name of another package. Spellings that
// stand for one package count once.
func summaryPackages(pkgs []generated.GetCVEAffectedPackageNamesRow) (listed []string, omitted int) {
	seen := make(map[[2]string]bool, len(pkgs))
	for _, p := range pkgs {
		key := [2]string{p.Ecosystem, ecosystem.FoldPackageName(p.Ecosystem, p.PackageName)}
		if seen[key] {
			continue
		}
		seen[key] = true
		name := textclean.Sanitize(p.PackageName)
		entry := name + " (" + textclean.Sanitize(p.Ecosystem) + ")"
		if name == "" || len(entry) > maxSummaryPackageBytes || len(listed) == maxSummaryPackages {
			omitted++
			continue
		}
		listed = append(listed, entry)
	}
	return listed, omitted
}

// cveIDPattern matches standard CVE identifiers (CVE-YYYY-NNNNN+).
var cveIDPattern = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)

// isValidCVEID checks whether s is a well-formed CVE identifier.
func isValidCVEID(s string) bool {
	return cveIDPattern.MatchString(s)
}

// retryAfterMidnight returns the number of seconds until the next UTC midnight
// as a string, suitable for the Retry-After header.
func retryAfterMidnight() string {
	now := time.Now().UTC()
	midnight := time.Date(now.Year(), now.Month(), now.Day()+1, 0, 0, 0, 0, time.UTC)
	secs := int(midnight.Sub(now).Seconds())
	if secs <= 0 {
		secs = 1
	}
	return strconv.Itoa(secs)
}
