// ABOUTME: *Problem, an API error response built from its HTTP status and raw body, whatever the body holds.
// ABOUTME: Recovery predicates require the expected status and the expected problem type together.
package apiclient

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/scarson/cvert-ops/internal/apiclient/gen"
)

// Problem types the client recovers on. Each string is copied from the
// constant in internal/api that declares it (named in the comment); the client
// cannot import internal/api. TestProblemTypesAppearInOpenAPI checks that
// openapi.json still names each one.
const (
	// ProblemTypeRateLimited: internal/api/middleware_tier.go, problemTypeRateLimited (429).
	ProblemTypeRateLimited = "urn:cvert:error:rate_limited"
	// ProblemTypeCheckBusy: internal/api/check.go, problemTypeCheckBusy (503).
	ProblemTypeCheckBusy = "urn:cvert:error:check_busy"
	// ProblemTypeCheckTimeLimit: internal/api/check.go, problemTypeCheckTimeLimit (503).
	ProblemTypeCheckTimeLimit = "urn:cvert:error:check_time_limit"
	// ProblemTypeCandidateLimit: internal/api/check.go, problemTypeCandidateLimit (422).
	ProblemTypeCandidateLimit = "urn:cvert:error:candidate_limit_exceeded"
	// ProblemTypeDryRunBusy: internal/api/alert_rules.go, problemTypeDryRunBusy (503).
	ProblemTypeDryRunBusy = "urn:cvert:error:dry_run_busy"
	// ProblemTypeDryRunTimeLimit: internal/api/contract.go, problemTypeDryRunTimeLimit (503).
	ProblemTypeDryRunTimeLimit = "urn:cvert:error:dry_run_time_limit"
	// ProblemTypeOrgSuspended: internal/api/contract.go, problemTypeOrgSuspended (403).
	ProblemTypeOrgSuspended = "urn:cvert:error:org_suspended"
	// ProblemTypeKeyScope: internal/api/key_scope.go, problemTypeKeyScope (403).
	ProblemTypeKeyScope = "urn:cvert:error:key_scope"
	// ProblemTypeInvalidCursor: internal/api/alert_events.go, problemTypeInvalidCursor (400).
	ProblemTypeInvalidCursor = "urn:cvert:error:invalid_cursor"
	// ProblemTypeWatchlistItemExists: internal/api/watchlists.go, problemTypeWatchlistItemExists (409).
	ProblemTypeWatchlistItemExists = "urn:cvert:error:watchlist_item_exists"
)

// ProblemTypes returns every problem type the client recovers on.
func ProblemTypes() []string {
	return []string{
		ProblemTypeRateLimited, ProblemTypeCheckBusy, ProblemTypeCheckTimeLimit,
		ProblemTypeCandidateLimit, ProblemTypeDryRunBusy, ProblemTypeDryRunTimeLimit,
		ProblemTypeOrgSuspended, ProblemTypeKeyScope, ProblemTypeInvalidCursor,
		ProblemTypeWatchlistItemExists,
	}
}

// Problem is an API error response: any status of 400 or above. The HTTP
// status is authoritative; a body that is HTML, empty or malformed still gives
// a Problem with its status and headers, and empty Type, Title and Detail.
// Recovery keys on Status and Type, never on Title or Detail.
type Problem struct {
	Operation Operation
	// Status is the HTTP status of the response, whatever the body says.
	Status int
	// Type, Title, Detail and Errors come from an RFC 9457 body, when the
	// response's content type is JSON and the body decodes.
	Type   string
	Title  string
	Detail string
	Errors []ProblemError
	// RetryAfter is the Retry-After header in seconds. HasRetryAfter is true
	// only when the header was present and a valid non-negative number of
	// seconds; a valid zero has HasRetryAfter true and RetryAfter zero.
	RetryAfter    time.Duration
	HasRetryAfter bool
	RequestID     string
	// Header holds the response's headers with the key removed from each
	// value; names are kept as received. Formatting and JSON never show it,
	// and a caller does not log it (see the package documentation).
	Header http.Header
	raw    []byte
}

// ProblemError is one entry of a problem's errors list.
type ProblemError struct {
	Location string `json:"location"`
	Message  string `json:"message"`
}

func (p *Problem) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "apiclient: %s: HTTP %d", p.Operation, p.Status)
	if p.Type != "" {
		fmt.Fprintf(&b, " %s", p.Type)
	}
	if p.Title != "" {
		fmt.Fprintf(&b, ": %s", p.Title)
	}
	if p.Detail != "" {
		fmt.Fprintf(&b, ": %s", p.Detail)
	}
	for _, e := range p.Errors {
		fmt.Fprintf(&b, "; %s: %s", e.Location, e.Message)
	}
	fmt.Fprintf(&b, " (request %s)", requestIDText(p.RequestID))
	return b.String()
}

// RawBody returns the body exactly as received, not redacted: a caller does
// not log it. Formatting and JSON encoding of a Problem never include it.
func (p *Problem) RawBody() []byte { return p.raw }

// GoString shows the problem's fields without its headers or raw body.
func (p Problem) GoString() string {
	return fmt.Sprintf("&apiclient.Problem{Operation: %q, Status: %d, Type: %q, Title: %q, Detail: %q, Errors: %d, RetryAfter: %v, HasRetryAfter: %v, RequestID: %q}",
		p.Operation, p.Status, p.Type, p.Title, p.Detail, len(p.Errors), p.RetryAfter, p.HasRetryAfter, p.RequestID)
}

// Format shows the problem as its Error text, or as GoString for %#v, so no
// verb reaches the headers or the raw body.
func (p Problem) Format(f fmt.State, verb rune) {
	if verb == 'v' && f.Flag('#') {
		_, _ = fmt.Fprint(f, p.GoString())
		return
	}
	formatRedacted(f, verb, p.Error())
}

// MarshalJSON encodes the problem's fields without its headers or raw body.
func (p Problem) MarshalJSON() ([]byte, error) {
	out := struct {
		Operation         Operation      `json:"operation"`
		Status            int            `json:"status"`
		Type              string         `json:"type,omitempty"`
		Title             string         `json:"title,omitempty"`
		Detail            string         `json:"detail,omitempty"`
		Errors            []ProblemError `json:"errors,omitempty"`
		RetryAfterSeconds *int64         `json:"retry_after_seconds,omitempty"`
		RequestID         string         `json:"request_id,omitempty"`
	}{p.Operation, p.Status, p.Type, p.Title, p.Detail, p.Errors, nil, p.RequestID}
	if p.HasRetryAfter {
		s := int64(p.RetryAfter / time.Second)
		out.RetryAfterSeconds = &s
	}
	return json.Marshal(out)
}

// newProblem builds the Problem of an error response from its status, headers
// and raw body. The body is decoded only when the content type is JSON. Every
// text field and header value has the key removed; RawBody keeps the bytes as
// received.
func newProblem(op Operation, resp *http.Response, requestID string, body []byte, red redactor) *Problem {
	p := &Problem{
		Operation: op,
		Status:    resp.StatusCode,
		Header:    red.header(resp.Header),
		RequestID: requestID,
		raw:       body,
	}
	p.RetryAfter, p.HasRetryAfter = parseRetryAfter(resp.Header)
	if !isJSONMediaType(resp.Header.Get("Content-Type")) {
		return p
	}
	var m gen.ErrorModel
	if err := json.Unmarshal(body, &m); err != nil {
		return p
	}
	p.Type = red.str(deref(m.Type))
	p.Title = red.str(deref(m.Title))
	p.Detail = red.str(deref(m.Detail))
	if m.Errors != nil {
		for _, e := range *m.Errors {
			p.Errors = append(p.Errors, ProblemError{Location: red.str(deref(e.Location)), Message: red.str(deref(e.Message))})
		}
	}
	return p
}

// isJSONMediaType reports whether a Content-Type names JSON: application/json
// or a +json type such as application/problem+json.
func isJSONMediaType(contentType string) bool {
	mt, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		return false
	}
	return mt == "application/json" || (strings.HasPrefix(mt, "application/") && strings.HasSuffix(mt, "+json"))
}

// parseRetryAfter reads Retry-After as a non-negative whole number of seconds,
// the form the server sends. An HTTP date or any other value is not valid.
func parseRetryAfter(h http.Header) (time.Duration, bool) {
	values := h.Values("Retry-After")
	if len(values) != 1 {
		return 0, false
	}
	s, err := strconv.ParseInt(strings.TrimSpace(values[0]), 10, 64)
	if err != nil || s < 0 || s > math.MaxInt64/int64(time.Second) {
		return 0, false
	}
	return time.Duration(s) * time.Second, true
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// problemIs reports whether err is a *Problem with the given status and type.
func problemIs(err error, status int, typ string) bool {
	var p *Problem
	return errors.As(err, &p) && p.Status == status && p.Type == typ
}

// IsRateLimited reports a 429 with type rate_limited: wait Retry-After, then retry.
func IsRateLimited(err error) bool {
	return problemIs(err, http.StatusTooManyRequests, ProblemTypeRateLimited)
}

// IsCheckBusy reports a 503 with type check_busy: every check slot was in use
// and nothing was read; retry after Retry-After.
func IsCheckBusy(err error) bool {
	return problemIs(err, http.StatusServiceUnavailable, ProblemTypeCheckBusy)
}

// IsCheckTimeLimit reports a 503 with type check_time_limit: the check did not
// finish within the server's limit, or its request was cancelled. Never resent
// whole; split instead.
func IsCheckTimeLimit(err error) bool {
	return problemIs(err, http.StatusServiceUnavailable, ProblemTypeCheckTimeLimit)
}

// IsCandidateLimit reports a 422 with type candidate_limit_exceeded: the check
// read more candidate rows or bytes than one request may; split the items.
func IsCandidateLimit(err error) bool {
	return problemIs(err, http.StatusUnprocessableEntity, ProblemTypeCandidateLimit)
}

// IsDryRunBusy reports a 503 with type dry_run_busy: retry after Retry-After.
func IsDryRunBusy(err error) bool {
	return problemIs(err, http.StatusServiceUnavailable, ProblemTypeDryRunBusy)
}

// IsDryRunTimeLimit reports a 503 with type dry_run_time_limit: never resent;
// narrow the rule or the look-back.
func IsDryRunTimeLimit(err error) bool {
	return problemIs(err, http.StatusServiceUnavailable, ProblemTypeDryRunTimeLimit)
}

// IsOrgSuspended reports a 403 with type org_suspended.
func IsOrgSuspended(err error) bool {
	return problemIs(err, http.StatusForbidden, ProblemTypeOrgSuspended)
}

// IsKeyScope reports a 403 with type key_scope: the route is outside the key's scope.
func IsKeyScope(err error) bool {
	return problemIs(err, http.StatusForbidden, ProblemTypeKeyScope)
}

// IsInvalidCursor reports a 400 with type invalid_cursor: start again from the
// first page.
func IsInvalidCursor(err error) bool {
	return problemIs(err, http.StatusBadRequest, ProblemTypeInvalidCursor)
}

// IsWatchlistItemExists reports a 409 with type watchlist_item_exists: the
// item is already on the watchlist.
func IsWatchlistItemExists(err error) bool {
	return problemIs(err, http.StatusConflict, ProblemTypeWatchlistItemExists)
}
