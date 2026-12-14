// ABOUTME: Tests of the client's own error types: each is distinct from the others and from *Problem, carries its facts,
// ABOUTME: and no formatting or JSON encoding of any of them shows the key or a raw body.
package apiclient_test

import (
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
