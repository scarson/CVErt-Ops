// ABOUTME: Tool results: one compact JSON marshal for the structured and text content, the size
// ABOUTME: budget, and the bounded error result with a stable kind for each wrapper error.
package mcpserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/scarson/cvert-ops/internal/apiclient"
)

// ResultBudget is the largest result a tool returns, in characters of its compact JSON
// text after escaping, counted in UTF-16 code units as an agent host counts them. It is
// below the 50,000 characters past which Claude Code saves a result to a file.
const ResultBudget = 48_000

// MaxErrorChars bounds every error result, measured as ResultBudget is.
const MaxErrorChars = 4_000

// MaxProblemTypeChars is the longest problem type an error result holds. A type is never
// cut, because a caller recovers by it: one within this length is kept whole, and a longer
// one, which is no type the server declares, is left out and marked type_omitted.
const MaxProblemTypeChars = 256

// Cuts of the free text in an error result, in characters after escaping.
const (
	maxErrorTitle     = 256
	maxErrorDetail    = 1_000
	maxErrorRequestID = 128
	maxErrorLocation  = 256
	maxErrorMessage   = 512
	maxErrorEntries   = 10
)

// Error kinds: one for an API problem, one for each other error the wrapper returns, and
// the tool's own.
const (
	kindProblem          = "problem"
	kindTransport        = "transport"
	kindBodyTooLarge     = "body_too_large"
	kindRedirect         = "redirect"
	kindUndecodable      = "undecodable"
	kindInvalidInput     = "invalid_input"
	kindAttemptRefused   = "attempt_refused"
	kindCanceled         = "canceled"
	kindDeadlineExceeded = "deadline_exceeded"
	kindResultTooLarge   = "result_too_large"
	kindInternal         = "internal"
)

// renderResult returns v as a tool result: one compact JSON marshal, held as the structured
// content and as the one text block. A value that does not marshal, or whose text is over
// ResultBudget, gives an error result instead.
func renderResult(v any) *mcp.CallToolResult {
	res, _ := renderOutcome(v)
	return res
}

// renderOutcome is renderResult with the outcome the log line names: ok, or the error kind
// of the result that replaced v.
func renderOutcome(v any) (*mcp.CallToolResult, outcome) {
	return renderAs(v, false, outcomeOK)
}

// partialResult returns v, an answer with parts the tool could not give, as an error result
// that carries it whole: IsError is true, so a caller that reads only the flag does not take
// the answer as complete. out is the outcome the log line names. A v that does not fit
// ResultBudget is replaced as renderResult replaces one.
func partialResult(v any, out outcome) (*mcp.CallToolResult, outcome) {
	return renderAs(v, true, out)
}

func renderAs(v any, isError bool, out outcome) (*mcp.CallToolResult, outcome) {
	text, err := json.Marshal(v)
	if err != nil {
		return errorOutcome(errorBody{Kind: kindInternal, Message: "The tool could not encode its result."})
	}
	if n := jsonTextLen(text); n > ResultBudget {
		return errorOutcome(errorBody{
			Kind:    kindResultTooLarge,
			Message: fmt.Sprintf("The result is %d characters, over this tool's budget of %d.", n, ResultBudget),
		})
	}
	return &mcp.CallToolResult{
		IsError:           isError,
		StructuredContent: json.RawMessage(text),
		Content:           []mcp.Content{&mcp.TextContent{Text: string(text)}},
	}, out
}

// jsonTextLen counts JSON text in UTF-16 code units. json.Marshal writes valid UTF-8.
func jsonTextLen(text []byte) int {
	n := 0
	for _, r := range string(text) {
		n += utf16Units(r)
	}
	return n
}

func utf16Units(r rune) int {
	if r > 0xFFFF {
		return 2
	}
	return 1
}

// escapedLen is the length of r once json.Marshal has written it in a string, in UTF-16
// code units.
func escapedLen(r rune) int {
	switch {
	case r == '"' || r == '\\' || r == '\n' || r == '\r' || r == '\t':
		return 2
	case r < 0x20, r == '<', r == '>', r == '&', r == ' ', r == ' ':
		return 6
	case r == utf8.RuneError:
		return 6 // invalid UTF-8 is written as �
	default:
		return utf16Units(r)
	}
}

// cutEscaped returns the longest prefix of s whose escaped length is at most limit, and
// whether anything was cut.
func cutEscaped(s string, limit int) (string, bool) {
	n := 0
	for i, r := range s {
		n += escapedLen(r)
		if n > limit {
			return s[:i], true
		}
	}
	return s, false
}

// errorBody is the structured content of an error result. Every field comes from the
// wrapper's typed error fields, which hold the key redacted, or from this package's fixed
// text: never an unwrapped cause, a raw body or a header.
type errorBody struct {
	Kind string `json:"kind"`
	// Code tells apart the causes of one kind that need different recoveries, when a kind has
	// them; it is a stable value of this package, never an API problem type.
	Code    string `json:"code,omitempty"`
	Message string `json:"message"`
	// Operation is the API operation the error came from, when there was one.
	Operation string `json:"operation,omitempty"`
	// Status is the HTTP status of the API's answer, when one arrived.
	Status int    `json:"status,omitempty"`
	Type   string `json:"type,omitempty"`
	// TypeOmitted is true when the problem's type was longer than MaxProblemTypeChars.
	TypeOmitted    bool   `json:"type_omitted,omitempty"`
	Title          string `json:"title,omitempty"`
	TitleTruncated bool   `json:"title_truncated,omitempty"`
	Detail         string `json:"detail,omitempty"`
	// DetailTruncated and the other ..._truncated flags are true when the field was cut.
	DetailTruncated bool         `json:"detail_truncated,omitempty"`
	Errors          []errorEntry `json:"errors,omitempty"`
	// ErrorsOmitted counts the problem's error entries left out.
	ErrorsOmitted int `json:"errors_omitted,omitempty"`
	// RetryAfterSeconds is the Retry-After header: absent when it was absent or not valid.
	RetryAfterSeconds  *int64 `json:"retry_after_seconds,omitempty"`
	RequestID          string `json:"request_id,omitempty"`
	RequestIDTruncated bool   `json:"request_id_truncated,omitempty"`
	// Field and Reason say which input the client refused before sending, and why.
	Field  string `json:"field,omitempty"`
	Reason string `json:"reason,omitempty"`
}

// errorEntry is one entry of a problem's errors list.
type errorEntry struct {
	Location          string `json:"location"`
	LocationTruncated bool   `json:"location_truncated"`
	Message           string `json:"message"`
	MessageTruncated  bool   `json:"message_truncated"`
}

// describeError turns an error from the wrapper, or the call's own context error, into an
// error body. ctx is the tool call's context: once it has ended, its deadline or cancellation
// is reported whatever the wrapper returned, since any answer is then late. Otherwise the kind
// is decided by the error's top-level type, so a problem wrapped inside another error is not
// read as an API answer.
func describeError(ctx context.Context, err error) errorBody {
	switch {
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return deadlineBody()
	case errors.Is(ctx.Err(), context.Canceled):
		return canceledBody()
	}
	switch e := err.(type) {
	case *apiclient.Problem:
		return problemBody(e)
	case *apiclient.BodyTooLargeError:
		return errorBody{Kind: kindBodyTooLarge, Operation: string(e.Operation), Status: e.Status, RequestID: e.RequestID,
			Message: fmt.Sprintf("The API's answer was larger than the %d bytes the client accepts.", e.Limit)}
	case *apiclient.RedirectError:
		return errorBody{Kind: kindRedirect, Operation: string(e.Operation), Status: e.Status, RequestID: e.RequestID,
			Message: "The API answered with a redirect, which the client never follows."}
	case *apiclient.DecodeError:
		return errorBody{Kind: kindUndecodable, Operation: string(e.Operation), Status: e.Status, RequestID: e.RequestID,
			Message: "The API's answer could not be read as the documented response."}
	case *apiclient.InputError:
		return errorBody{Kind: kindInvalidInput, Operation: string(e.Operation), Field: e.Field, Reason: e.Reason,
			Message: "The client refused the input before sending any request."}
	case *apiclient.AttemptRefusedError:
		return errorBody{Kind: kindAttemptRefused, Operation: string(e.Operation),
			Message: "The request was refused before it was sent."}
	case *apiclient.TransportError:
		message := "The request to the API did not complete. Retry."
		if fault := apiclient.CertificateFault(e); fault != "" {
			message = "The request was not sent: " + fault + ". Retrying does not help until that is corrected: tell the user."
		}
		return errorBody{Kind: kindTransport, Operation: string(e.Operation), Status: e.Status, RequestID: e.RequestID, Message: message}
	}
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return deadlineBody()
	case errors.Is(err, context.Canceled):
		return canceledBody()
	}
	return errorBody{Kind: kindInternal, Message: "The tool failed with an unexpected error."}
}

func deadlineBody() errorBody {
	return errorBody{Kind: kindDeadlineExceeded, Message: fmt.Sprintf(
		"The server is busy: the tool call did not finish within %d seconds. Wait a little, then retry.", int(ToolCallTimeout/time.Second))}
}

func canceledBody() errorBody {
	return errorBody{Kind: kindCanceled, Message: "The tool call was cancelled before it finished."}
}

// problemBody describes an API problem from its typed fields.
func problemBody(p *apiclient.Problem) errorBody {
	b := errorBody{
		Kind:      kindProblem,
		Operation: string(p.Operation),
		Status:    p.Status,
		Type:      p.Type,
		Title:     p.Title,
		Detail:    p.Detail,
		RequestID: p.RequestID,
		Message: fmt.Sprintf("The API answered HTTP %d %s. Decide what to do by the problem type and status, never by the detail text.",
			p.Status, http.StatusText(p.Status)),
	}
	for _, e := range p.Errors {
		b.Errors = append(b.Errors, errorEntry{Location: e.Location, Message: e.Message})
	}
	if p.HasRetryAfter {
		s := int64(p.RetryAfter / time.Second)
		b.RetryAfterSeconds = &s
	}
	return b
}

// errorResult returns b, bounded, as an error result.
func errorResult(b errorBody) *mcp.CallToolResult {
	text, err := json.Marshal(bound(b))
	if err != nil {
		text = []byte(`{"kind":"internal","message":"The tool could not encode its error."}`)
	}
	return &mcp.CallToolResult{
		IsError:           true,
		StructuredContent: json.RawMessage(text),
		Content:           []mcp.Content{&mcp.TextContent{Text: string(text)}},
	}
}

// errorOutcome returns b as an error result and the outcome the log line names.
func errorOutcome(b errorBody) (*mcp.CallToolResult, outcome) {
	b = bound(b)
	return errorResult(b), outcome{kind: b.Kind, status: b.Status, problemType: b.Type}
}

// bound cuts b to MaxErrorChars: each free-text field to its own cut with a flag, at most
// maxErrorEntries error entries, then entries from the end until the whole fits, counted in
// ErrorsOmitted. The kind, the status and the Retry-After are never cut, and neither is the
// type: one longer than MaxProblemTypeChars is left out whole, with TypeOmitted. With every
// other field cut, the rest is at most about 2,300 characters, so dropping entries always ends it.
func bound(b errorBody) errorBody {
	if _, long := cutEscaped(b.Type, MaxProblemTypeChars); long {
		b.Type, b.TypeOmitted = "", true
	}
	b.Title, b.TitleTruncated = cutFlag(b.Title, maxErrorTitle, b.TitleTruncated)
	b.Detail, b.DetailTruncated = cutFlag(b.Detail, maxErrorDetail, b.DetailTruncated)
	b.RequestID, b.RequestIDTruncated = cutFlag(b.RequestID, maxErrorRequestID, b.RequestIDTruncated)
	b.Field, _ = cutEscaped(b.Field, maxErrorLocation)
	b.Reason, _ = cutEscaped(b.Reason, maxErrorMessage)
	if len(b.Errors) > maxErrorEntries {
		b.ErrorsOmitted += len(b.Errors) - maxErrorEntries
		b.Errors = b.Errors[:maxErrorEntries]
	}
	entries := make([]errorEntry, len(b.Errors))
	for i, e := range b.Errors {
		e.Location, e.LocationTruncated = cutFlag(e.Location, maxErrorLocation, e.LocationTruncated)
		e.Message, e.MessageTruncated = cutFlag(e.Message, maxErrorMessage, e.MessageTruncated)
		entries[i] = e
	}
	b.Errors = entries
	for len(b.Errors) > 0 && encodedLen(b) > MaxErrorChars {
		b.Errors = b.Errors[:len(b.Errors)-1]
		b.ErrorsOmitted++
	}
	return b
}

// cutFlag cuts s to limit and reports whether it was cut now or before.
func cutFlag(s string, limit int, already bool) (string, bool) {
	cut, truncated := cutEscaped(s, limit)
	return cut, already || truncated
}

func encodedLen(v any) int {
	text, err := json.Marshal(v)
	if err != nil {
		return 0
	}
	return jsonTextLen(text)
}
