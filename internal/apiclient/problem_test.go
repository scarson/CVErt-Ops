// ABOUTME: Tests of *Problem: decoded from the raw body by content type, Retry-After read from the header, HTML, empty and
// ABOUTME: malformed bodies, predicates that need status and type together, and the copied type strings against openapi.json.
package apiclient_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/scarson/cvert-ops/internal/apiclient"
)

// problemFrom sends whoami to a server that answers with status, content
// type, headers and body, and returns the *Problem.
func problemFrom(t *testing.T, status int, contentType, body string, headers map[string]string) *apiclient.Problem {
	t.Helper()
	c := inProcessClient(t, roundTripFunc(func(r *http.Request) (*http.Response, error) {
		resp := textResponse(r, status, contentType, body)
		for k, v := range headers {
			resp.Header.Set(k, v)
		}
		return resp, nil
	}))
	_, err := c.Whoami(exec(t))
	var p *apiclient.Problem
	if !errors.As(err, &p) {
		t.Fatalf("err = %v, want *Problem", err)
	}
	return p
}

func problemBody(status int, typ string) string {
	return fmt.Sprintf(`{"type":%q,"title":"Title","status":%d,"detail":"Detail text","errors":[{"location":"body.items[0]","message":"is bad","value":"secret-value"}]}`, typ, status)
}

func TestProblemDecodedFromRawBody(t *testing.T) {
	body := problemBody(422, apiclient.ProblemTypeCandidateLimit)
	p := problemFrom(t, http.StatusUnprocessableEntity, "application/problem+json", body, map[string]string{"X-Request-Id": "req-9"})
	if p.Status != 422 || p.Type != apiclient.ProblemTypeCandidateLimit || p.Title != "Title" || p.Detail != "Detail text" || p.RequestID != "req-9" {
		t.Fatalf("problem = %+v", p)
	}
	if len(p.Errors) != 1 || p.Errors[0].Location != "body.items[0]" || p.Errors[0].Message != "is bad" {
		t.Fatalf("errors = %+v", p.Errors)
	}
	if string(p.RawBody()) != body {
		t.Fatalf("raw body = %q", p.RawBody())
	}
	if p.Header.Get("Content-Type") != "application/problem+json" {
		t.Fatalf("headers lost: %v", p.Header)
	}
	if p.Operation != apiclient.OpWhoami {
		t.Fatalf("operation = %q", p.Operation)
	}
}

func TestProblemStatusIsTheHTTPStatus(t *testing.T) {
	p := problemFrom(t, http.StatusServiceUnavailable, "application/problem+json", problemBody(200, apiclient.ProblemTypeCheckBusy), nil)
	if p.Status != http.StatusServiceUnavailable {
		t.Fatalf("Status = %d, want the HTTP status 503", p.Status)
	}
}

func TestProblemFromUndecodableBodies(t *testing.T) {
	cases := map[string]struct{ contentType, body string }{
		"html":           {"text/html; charset=utf-8", "<html><body>Bad gateway</body></html>"},
		"empty":          {"", ""},
		"malformed json": {"application/problem+json", `{"type": `},
		"json array":     {"application/json", `[1,2]`},
		"wrong types":    {"application/problem+json", `{"type": 5, "errors": "x"}`},
		"typed but html": {"text/html", problemBody(503, apiclient.ProblemTypeCheckBusy)},
	}
	for name, tc := range cases {
		p := problemFrom(t, http.StatusServiceUnavailable, tc.contentType, tc.body, map[string]string{"X-Request-Id": "req-x", "Retry-After": "3"})
		if p.Status != http.StatusServiceUnavailable || p.RequestID != "req-x" || p.Header.Get("Retry-After") != "3" {
			t.Errorf("%s: problem = %+v", name, p)
		}
		if p.Type != "" {
			t.Errorf("%s: Type = %q, want empty", name, p.Type)
		}
		if string(p.RawBody()) != tc.body {
			t.Errorf("%s: raw body = %q", name, p.RawBody())
		}
		if apiclient.IsCheckBusy(p) {
			t.Errorf("%s: a 503 with no problem type reads as check_busy", name)
		}
	}
}

func TestProblemJSONContentTypes(t *testing.T) {
	for _, ct := range []string{"application/problem+json", "application/json", "application/json; charset=utf-8", "Application/Problem+JSON"} {
		p := problemFrom(t, http.StatusConflict, ct, problemBody(409, apiclient.ProblemTypeWatchlistItemExists), nil)
		if !apiclient.IsWatchlistItemExists(p) {
			t.Errorf("content type %q: type not decoded: %+v", ct, p)
		}
	}
}

func TestProblemRetryAfter(t *testing.T) {
	cases := []struct {
		header  string
		present bool
		valid   bool
		want    time.Duration
	}{
		{"", false, false, 0},
		{"0", true, true, 0},
		{"1", true, true, time.Second},
		{" 30 ", true, true, 30 * time.Second},
		{"-1", true, false, 0},
		{"1.5", true, false, 0},
		{"soon", true, false, 0},
		{"Wed, 21 Oct 2026 07:28:00 GMT", true, false, 0},
		{"99999999999999999999", true, false, 0},
	}
	for _, tc := range cases {
		headers := map[string]string{}
		if tc.present {
			headers["Retry-After"] = tc.header
		}
		p := problemFrom(t, http.StatusTooManyRequests, "application/problem+json", problemBody(429, apiclient.ProblemTypeRateLimited), headers)
		if p.HasRetryAfter != tc.valid || p.RetryAfter != tc.want {
			t.Errorf("Retry-After %q: HasRetryAfter %v RetryAfter %v, want %v %v", tc.header, p.HasRetryAfter, p.RetryAfter, tc.valid, tc.want)
		}
	}
}

func TestPredicatesNeedStatusAndType(t *testing.T) {
	predicates := []struct {
		name   string
		is     func(error) bool
		status int
		typ    string
	}{
		{"IsRateLimited", apiclient.IsRateLimited, 429, apiclient.ProblemTypeRateLimited},
		{"IsCheckBusy", apiclient.IsCheckBusy, 503, apiclient.ProblemTypeCheckBusy},
		{"IsCheckTimeLimit", apiclient.IsCheckTimeLimit, 503, apiclient.ProblemTypeCheckTimeLimit},
		{"IsCandidateLimit", apiclient.IsCandidateLimit, 422, apiclient.ProblemTypeCandidateLimit},
		{"IsDryRunBusy", apiclient.IsDryRunBusy, 503, apiclient.ProblemTypeDryRunBusy},
		{"IsDryRunTimeLimit", apiclient.IsDryRunTimeLimit, 503, apiclient.ProblemTypeDryRunTimeLimit},
		{"IsOrgSuspended", apiclient.IsOrgSuspended, 403, apiclient.ProblemTypeOrgSuspended},
		{"IsKeyScope", apiclient.IsKeyScope, 403, apiclient.ProblemTypeKeyScope},
		{"IsInvalidCursor", apiclient.IsInvalidCursor, 400, apiclient.ProblemTypeInvalidCursor},
		{"IsWatchlistItemExists", apiclient.IsWatchlistItemExists, 409, apiclient.ProblemTypeWatchlistItemExists},
	}
	for _, pr := range predicates {
		match := problemFrom(t, pr.status, "application/problem+json", problemBody(pr.status, pr.typ), nil)
		if !pr.is(match) {
			t.Errorf("%s: false for status %d and its type", pr.name, pr.status)
		}
		if !pr.is(fmt.Errorf("wrapped: %w", match)) {
			t.Errorf("%s: false for a wrapped problem", pr.name)
		}
		wrongStatus := http.StatusInternalServerError
		if pr.status == wrongStatus {
			wrongStatus = 502
		}
		if pr.is(problemFrom(t, wrongStatus, "application/problem+json", problemBody(wrongStatus, pr.typ), nil)) {
			t.Errorf("%s: true for status %d with its type", pr.name, wrongStatus)
		}
		if pr.is(problemFrom(t, pr.status, "application/problem+json", problemBody(pr.status, "about:blank"), nil)) {
			t.Errorf("%s: true for status %d with another type", pr.name, pr.status)
		}
		if pr.is(nil) || pr.is(errors.New(pr.typ)) {
			t.Errorf("%s: true for an error that is not a problem", pr.name)
		}
	}
}

func TestProblemFormattingOmitsRawBody(t *testing.T) {
	body := `{"type":"urn:cvert:error:check_busy","detail":"RAW-MARKER-` + testKeyHex + `"}`
	p := problemFrom(t, http.StatusServiceUnavailable, "text/plain", body, map[string]string{"Authorization": "Bearer " + testKey})
	wrapped := fmt.Errorf("outer: %w", p)
	for _, v := range []any{p, *p, wrapped} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
			out := fmt.Sprintf(verb, v)
			if strings.Contains(out, "RAW-MARKER") || containsKey(out) {
				t.Errorf("%s of %T shows the raw body or the key: %s", verb, v, out)
			}
		}
	}
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "RAW-MARKER") || containsKey(string(raw)) {
		t.Fatalf("JSON shows the raw body or the key: %s", raw)
	}
	if strings.Contains(p.Error(), "RAW-MARKER") {
		t.Fatalf("Error() shows the raw body: %s", p.Error())
	}
}

func TestProblemErrorText(t *testing.T) {
	p := problemFrom(t, http.StatusTooManyRequests, "application/problem+json", problemBody(429, apiclient.ProblemTypeRateLimited), map[string]string{"X-Request-Id": "req-5"})
	msg := p.Error()
	for _, want := range []string{"429", apiclient.ProblemTypeRateLimited, "Detail text", "req-5", "whoami"} {
		if !strings.Contains(msg, want) {
			t.Errorf("Error() = %q, missing %q", msg, want)
		}
	}
}

// problemTypesNotInOpenAPI lists copied problem types that openapi.json does not
// name, each with the handler file that declares it. It is empty: every type the
// client copies appears in the document's operation text.
var problemTypesNotInOpenAPI = map[string]string{}

// TestProblemTypesAppearInOpenAPI fails when the server renames a problem type
// the published document names, so the copied constant would no longer match.
func TestProblemTypesAppearInOpenAPI(t *testing.T) {
	doc, err := os.ReadFile(filepath.Join(repoRoot(t), "openapi.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, typ := range apiclient.ProblemTypes() {
		if !strings.HasPrefix(typ, "urn:cvert:error:") {
			t.Errorf("problem type %q does not have the urn:cvert:error: form", typ)
		}
		if _, excepted := problemTypesNotInOpenAPI[typ]; excepted {
			continue
		}
		if !strings.Contains(string(doc), typ) {
			t.Errorf("openapi.json does not name %s", typ)
		}
	}
	if n := len(apiclient.ProblemTypes()); n != 10 {
		t.Errorf("ProblemTypes() has %d entries, want 10", n)
	}
}

// repoRoot returns the directory above the test that holds go.mod and
// openapi.json.
func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		_, errMod := os.Stat(filepath.Join(dir, "go.mod"))
		_, errDoc := os.Stat(filepath.Join(dir, "openapi.json"))
		if errMod == nil && errDoc == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("no directory above the test holds go.mod and openapi.json")
		}
		dir = parent
	}
}
