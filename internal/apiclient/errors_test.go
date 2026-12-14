// ABOUTME: Tests of the client's own error types: each is distinct from the others and from *Problem, carries its facts,
// ABOUTME: and no formatting or JSON encoding of any of them shows the key or a raw body.
package apiclient_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/scarson/cvert-ops/internal/apiclient"
)

// clientErrorCases returns one error of each kind the client can return for a
// whoami call, keyed by kind.
func clientErrorCases(t *testing.T) map[string]error {
	t.Helper()
	answer := func(respond func(r *http.Request) (*http.Response, error)) error {
		c := inProcessClient(t, roundTripFunc(respond))
		_, err := c.Whoami(exec(t))
		if err == nil {
			t.Fatal("whoami succeeded, want an error")
		}
		return err
	}
	return map[string]error{
		"transport": answer(func(*http.Request) (*http.Response, error) {
			return nil, errors.New("connection to " + "server failed")
		}),
		"too large": answer(func(r *http.Request) (*http.Response, error) {
			return sizedResponse(r, http.StatusOK, "", apiclient.MaxResponseBytes+1, nil), nil
		}),
		"redirect": answer(func(r *http.Request) (*http.Response, error) {
			resp := textResponse(r, http.StatusFound, "", "")
			resp.Header.Set("Location", "https://elsewhere.example/")
			return resp, nil
		}),
		"decode": answer(func(r *http.Request) (*http.Response, error) {
			return jsonResponse(r, http.StatusOK, `RAW-MARKER `+testKeyHex), nil
		}),
		"problem": answer(func(r *http.Request) (*http.Response, error) {
			return textResponse(r, http.StatusUnauthorized, "text/html", `<p>RAW-MARKER `+testKeyHex+`</p>`), nil
		}),
	}
}

func TestClientErrorKindsAreDistinct(t *testing.T) {
	is := map[string]func(error) bool{
		"transport": func(err error) bool { var e *apiclient.TransportError; return errors.As(err, &e) },
		"too large": func(err error) bool { var e *apiclient.BodyTooLargeError; return errors.As(err, &e) },
		"redirect":  func(err error) bool { var e *apiclient.RedirectError; return errors.As(err, &e) },
		"decode":    func(err error) bool { var e *apiclient.DecodeError; return errors.As(err, &e) },
		"problem":   func(err error) bool { var e *apiclient.Problem; return errors.As(err, &e) },
	}
	for kind, err := range clientErrorCases(t) {
		for other, match := range is {
			if got, want := match(err), other == kind; got != want {
				t.Errorf("%s error matches %s = %v, want %v (%v)", kind, other, got, want, err)
			}
		}
	}
}

func TestClientErrorsShowNoKeyOrRawBody(t *testing.T) {
	for kind, err := range clientErrorCases(t) {
		wrapped := fmt.Errorf("outer: %w", err)
		for _, v := range []error{err, wrapped} {
			for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
				out := fmt.Sprintf(verb, v)
				if containsKey(out) || strings.Contains(out, "RAW-MARKER") {
					t.Errorf("%s error formatted with %s shows the key or raw body: %s", kind, verb, out)
				}
			}
		}
		raw, jerr := json.Marshal(err)
		if jerr != nil {
			t.Errorf("%s: json.Marshal: %v", kind, jerr)
		} else if containsKey(string(raw)) || strings.Contains(string(raw), "RAW-MARKER") {
			t.Errorf("%s error JSON shows the key or raw body: %s", kind, raw)
		}
	}
}

func TestClientErrorsNameTheOperation(t *testing.T) {
	for kind, err := range clientErrorCases(t) {
		if !strings.Contains(err.Error(), string(apiclient.OpWhoami)) {
			t.Errorf("%s error does not name the operation: %v", kind, err)
		}
	}
}

func TestInputErrorText(t *testing.T) {
	err := &apiclient.InputError{Operation: apiclient.OpReplaceWatchlistItems, Field: "items", Reason: "is nil"}
	msg := err.Error()
	for _, want := range []string{"replace-watchlist-items", "items", "is nil", "nothing was sent"} {
		if !strings.Contains(msg, want) {
			t.Errorf("Error() = %q, missing %q", msg, want)
		}
	}
}

func TestAttemptRefusedErrorUnwraps(t *testing.T) {
	cause := errors.New("lane closed")
	err := &apiclient.AttemptRefusedError{Operation: apiclient.OpWhoami, Err: cause}
	if !errors.Is(err, cause) || !strings.Contains(err.Error(), "lane closed") || !strings.Contains(err.Error(), "whoami") {
		t.Fatalf("AttemptRefusedError = %v", err)
	}
}

// keyEchoErrors returns one error of each kind whose source text holds the
// configured key: a transport error, a redirect Location, a request ID, a
// header, and every decoded problem field.
func keyEchoErrors(t *testing.T) map[string]error {
	t.Helper()
	answer := func(respond roundTripFunc) error {
		c := inProcessClient(t, respond)
		_, err := c.Whoami(exec(t))
		if err == nil {
			t.Fatal("whoami succeeded, want an error")
		}
		return err
	}
	problemBody := `{"type":"urn:x:` + testKey + `","title":"title ` + testKey + `","detail":"detail ` + testKey +
		`","errors":[{"location":"body.` + testKey + `","message":"message ` + testKey + `"}]}`
	return map[string]error{
		"transport": answer(func(*http.Request) (*http.Response, error) {
			return nil, errors.New("dial failed; Authorization: Bearer " + testKey)
		}),
		"redirect": answer(func(r *http.Request) (*http.Response, error) {
			resp := textResponse(r, http.StatusFound, "", "")
			resp.Header.Set("Location", "https://elsewhere.example/?k="+testKey)
			resp.Header.Set("X-Request-Id", "req-"+testKey)
			return resp, nil
		}),
		"too large": answer(func(r *http.Request) (*http.Response, error) {
			resp := sizedResponse(r, http.StatusOK, "", apiclient.MaxResponseBytes+1, nil)
			resp.Header.Set("X-Request-Id", "req-"+testKey)
			return resp, nil
		}),
		"problem": answer(func(r *http.Request) (*http.Response, error) {
			resp := textResponse(r, http.StatusBadRequest, "application/problem+json", problemBody)
			resp.Header.Set("X-Request-Id", "req-"+testKey)
			resp.Header.Set("X-Echo", testKey)
			return resp, nil
		}),
		"refused": func() error {
			c := inProcessClient(t, roundTripFunc(nil))
			p := apiclient.Policy{BeforeAttempt: func(context.Context, apiclient.Operation) (func(), error) {
				return nil, errors.New("lane refused key " + testKey)
			}}
			_, err := c.Whoami(apiclient.NewExecution(t.Context(), p))
			return err
		}(),
	}
}

func TestKeyRedactedFromEveryErrorForm(t *testing.T) {
	for kind, err := range keyEchoErrors(t) {
		forms := []error{err, fmt.Errorf("outer: %w", err), fmt.Errorf("outer: %w", fmt.Errorf("middle: %w", err))}
		if inner := errors.Unwrap(err); inner != nil {
			forms = append(forms, inner)
		}
		for _, v := range forms {
			if containsKey(v.Error()) {
				t.Errorf("%s: Error() shows the key: %s", kind, v.Error())
			}
			for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
				if out := fmt.Sprintf(verb, v); containsKey(out) {
					t.Errorf("%s: %s shows the key: %s", kind, verb, out)
				}
			}
			if raw, jerr := json.Marshal(v); jerr == nil && containsKey(string(raw)) {
				t.Errorf("%s: JSON shows the key: %s", kind, raw)
			}
		}
		if s, ok := err.(fmt.Stringer); ok && containsKey(s.String()) {
			t.Errorf("%s: String() shows the key", kind)
		}
		if g, ok := err.(fmt.GoStringer); ok && containsKey(g.GoString()) {
			t.Errorf("%s: GoString() shows the key", kind)
		}
	}
}

func TestKeyRedactedFromProblemFieldsButKeptInRawBody(t *testing.T) {
	var p *apiclient.Problem
	if !errors.As(keyEchoErrors(t)["problem"], &p) {
		t.Fatal("no problem")
	}
	fields := []string{p.Type, p.Title, p.Detail, p.RequestID, p.Errors[0].Location, p.Errors[0].Message}
	for _, vs := range p.Header {
		fields = append(fields, vs...)
	}
	for _, f := range fields {
		if containsKey(f) {
			t.Errorf("a problem field shows the key: %q", f)
		}
	}
	if p.Detail != "detail [REDACTED]" {
		t.Errorf("Detail = %q, want the key replaced and the rest kept", p.Detail)
	}
	if !containsKey(string(p.RawBody())) {
		t.Error("RawBody lost the bytes as received")
	}
	var re *apiclient.RedirectError
	if !errors.As(keyEchoErrors(t)["redirect"], &re) || containsKey(re.Location) || containsKey(re.RequestID) {
		t.Errorf("redirect fields show the key: %+v", re)
	}
}
