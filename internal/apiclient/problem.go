// ABOUTME: *Problem, an API error response built from its HTTP status and raw body, whatever the body holds.
// ABOUTME: Recovery predicates require the expected status and the expected problem type together.
package apiclient

import (
	"fmt"
	"net/http"
)

// Problem is an API error response: any status of 400 or above. The HTTP
// status is authoritative; a body that is HTML, empty or malformed still gives
// a Problem with its status and headers.
type Problem struct {
	Operation Operation
	// Status is the HTTP status of the response.
	Status    int
	Header    http.Header
	RequestID string
	raw       []byte
}

func (p *Problem) Error() string {
	return fmt.Sprintf("apiclient: %s: HTTP %d (request %s)", p.Operation, p.Status, requestIDText(p.RequestID))
}

// RawBody returns the body exactly as received. Formatting and JSON encoding
// of a Problem never include it.
func (p *Problem) RawBody() []byte { return p.raw }

// newProblem builds the Problem of an error response from its raw body.
func newProblem(op Operation, resp *http.Response, requestID string, body []byte) *Problem {
	return &Problem{
		Operation: op,
		Status:    resp.StatusCode,
		Header:    resp.Header.Clone(),
		RequestID: requestID,
		raw:       body,
	}
}
