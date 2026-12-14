// ABOUTME: Tests that a 5xx problem huma writes carries no errors[] entries, and that their text
// ABOUTME: is logged once with the request's ID instead. A 4xx validation problem keeps its errors[].
package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/danielgtaylor/huma/v2"

	"github.com/scarson/cvert-ops/internal/testutil"
)

// The tests in this file capture the process-wide default logger, so none of
// them runs in parallel (dev/testing-pitfalls.md, the default slog logger).

// probeServer returns the handler of a database-free server with one extra GET
// operation at /api/v1<path>, whose handler returns err. The operation is
// registered on the server's own huma API after its router is built, so the
// request passes every middleware a real request does.
func probeServer(t *testing.T, path string, err error) http.Handler {
	t.Helper()
	srv := newDBFreeTestServer(t)
	h := srv.Handler()
	huma.Register(srv.humaAPI, huma.Operation{
		OperationID: "test-only" + strings.ReplaceAll(path, "/", "-"),
		Method:      http.MethodGet,
		Path:        path,
	}, func(context.Context, *struct{}) (*struct{}, error) {
		return nil, err
	})
	return h
}

// requestID returns an X-Request-Id value unique to t. chi's RequestID
// middleware adopts it, so the test can select its own log records by it.
func requestID(t *testing.T) string {
	return "req-" + strings.ReplaceAll(t.Name(), "/", "-")
}

// serveWithRequestID serves one request with the X-Request-Id header set to id.
func serveWithRequestID(t *testing.T, h http.Handler, method, target, id, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), method, target, strings.NewReader(body))
	req.Header.Set("X-Request-Id", id)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// assertServerProblemWithoutErrors checks that rec is a 500 problem with the
// given detail, no errors member, and none of hidden in its body.
func assertServerProblemWithoutErrors(t *testing.T, rec *httptest.ResponseRecorder, wantDetail string, hidden ...string) {
	t.Helper()
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500; body: %s", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/problem+json" {
		t.Errorf("Content-Type = %q, want application/problem+json", ct)
	}
	var problem map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &problem); err != nil {
		t.Fatalf("decode problem %q: %v", rec.Body.String(), err)
	}
	if problem["detail"] != wantDetail {
		t.Errorf("detail = %v, want %q", problem["detail"], wantDetail)
	}
	if errs, ok := problem["errors"]; ok {
		t.Errorf("the 500 problem has an errors member: %v", errs)
	}
	for _, text := range hidden {
		if strings.Contains(rec.Body.String(), text) {
			t.Errorf("the 500 body contains %q: %s", text, rec.Body.String())
		}
	}
}

// assertOneServerErrorRecord checks that the log has exactly one record for the
// request id, at level ERROR with status 500 and the error text wantText, and
// that no other record carries that text.
func assertOneServerErrorRecord(t *testing.T, logs *testutil.CapturedLog, id, wantText string) {
	t.Helper()
	records := logs.JSONRecords(t, "request_id", id)
	if len(records) != 1 {
		t.Fatalf("%d log records for request %s, want 1: %v", len(records), id, records)
	}
	record := records[0]
	if record["level"] != "ERROR" {
		t.Errorf("level = %v, want ERROR", record["level"])
	}
	if record["status"] != float64(http.StatusInternalServerError) {
		t.Errorf("status = %v, want 500", record["status"])
	}
	if record["error"] != wantText {
		t.Errorf("error = %v, want %q", record["error"], wantText)
	}
	if byText := logs.JSONRecords(t, "error", wantText); len(byText) != 1 {
		t.Errorf("%d log records carry the error text, want 1: %v", len(byText), byText)
	}
}

// TestServerErrorProblem_PlainHandlerErrorIsLoggedNotSent: a handler that returns
// a plain Go error gets huma's 500, whose errors[] would hold the error's text.
func TestServerErrorProblem_PlainHandlerErrorIsLoggedNotSent(t *testing.T) {
	logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)
	id := requestID(t)
	err := fmt.Errorf("probe store call %s: %w", id, errors.New("relation probe_table does not exist"))
	h := probeServer(t, "/test-only/plain-error", err)

	rec := serveWithRequestID(t, h, http.MethodGet, "/api/v1/test-only/plain-error", id, "")

	assertServerProblemWithoutErrors(t, rec, "unexpected error occurred", "probe store call", "probe_table")
	assertOneServerErrorRecord(t, logs, id, err.Error())
}

// TestServerErrorProblem_HandlerBuiltServerErrorIsLoggedNotSent: a handler that
// builds its own 500 with an error attached, which huma writes as returned.
func TestServerErrorProblem_HandlerBuiltServerErrorIsLoggedNotSent(t *testing.T) {
	logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)
	id := requestID(t)
	text := "probe built " + id
	h := probeServer(t, "/test-only/built-error", huma.Error500InternalServerError("internal error", errors.New(text)))

	rec := serveWithRequestID(t, h, http.MethodGet, "/api/v1/test-only/built-error", id, "")

	assertServerProblemWithoutErrors(t, rec, "internal error", text)
	assertOneServerErrorRecord(t, logs, id, text)
}

// TestServerErrorProblem_ReturnedErrorModelLogsMessageAndLocationOnly: a handler
// that returns a problem model directly. An entry's value can hold request data,
// so it reaches neither the response nor the log.
func TestServerErrorProblem_ReturnedErrorModelLogsMessageAndLocationOnly(t *testing.T) {
	logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)
	id := requestID(t)
	const secret = "probe-secret-value"
	model := &huma.ErrorModel{
		Status: http.StatusInternalServerError,
		Title:  http.StatusText(http.StatusInternalServerError),
		Detail: "internal error",
		Errors: []*huma.ErrorDetail{{Message: "probe model " + id, Location: "probe.location", Value: secret}},
	}
	h := probeServer(t, "/test-only/model-error", model)

	rec := serveWithRequestID(t, h, http.MethodGet, "/api/v1/test-only/model-error", id, "")

	assertServerProblemWithoutErrors(t, rec, "internal error", "probe model", secret)
	assertOneServerErrorRecord(t, logs, id, "probe model "+id+" (probe.location)")
	if strings.Contains(logs.String(), secret) {
		t.Errorf("the log holds the entry's value %q", secret)
	}
	if len(model.Errors) != 1 {
		t.Errorf("the returned model's errors were changed: %v", model.Errors)
	}
}

// TestServerErrorProblem_NilErrorEntryIsDropped: huma's constructor keeps a slot
// for a nil error, which would be sent as "errors":[null]. There is no text, so
// nothing is logged.
func TestServerErrorProblem_NilErrorEntryIsDropped(t *testing.T) {
	logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)
	id := requestID(t)
	h := probeServer(t, "/test-only/nil-error", huma.Error500InternalServerError("internal error", nil))

	rec := serveWithRequestID(t, h, http.MethodGet, "/api/v1/test-only/nil-error", id, "")

	assertServerProblemWithoutErrors(t, rec, "internal error")
	if records := logs.JSONRecords(t, "request_id", id); len(records) != 0 {
		t.Errorf("%d log records for request %s, want 0: %v", len(records), id, records)
	}
}

// TestServerErrorProblem_ValidationProblemKeepsItsErrors: a 4xx problem keeps the
// message and location of each entry, without its value, and logs nothing.
func TestServerErrorProblem_ValidationProblemKeepsItsErrors(t *testing.T) {
	logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)
	id := requestID(t)
	h := newDBFreeTestServer(t).Handler()

	rec := serveWithRequestID(t, h, http.MethodPost, "/api/v1/auth/login", id, `{"email":"not-an-email","password":"short"}`)

	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("status = %d, want 422; body: %s", rec.Code, rec.Body.String())
	}
	var problem struct {
		Errors []map[string]any `json:"errors"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &problem); err != nil {
		t.Fatalf("decode problem %q: %v", rec.Body.String(), err)
	}
	for _, location := range []string{"body.email", "body.password"} {
		found := false
		for _, entry := range problem.Errors {
			if entry["location"] != location {
				continue
			}
			found = true
			if message, _ := entry["message"].(string); message == "" {
				t.Errorf("%s: empty message", location)
			}
			if value, ok := entry["value"]; ok {
				t.Errorf("%s: value %v is sent", location, value)
			}
		}
		if !found {
			t.Errorf("no errors entry at %s: %s", location, rec.Body.String())
		}
	}
	for _, record := range logs.JSONRecords(t, "request_id", id) {
		if record["level"] == "ERROR" {
			t.Errorf("an ERROR record for a 422: %v", record)
		}
	}
}
