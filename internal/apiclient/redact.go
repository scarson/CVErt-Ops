// ABOUTME: Removes the configured API key from every text an error shows: server text, transport errors, headers.
// ABOUTME: Shared formatting for the error types, so every fmt verb and JSON encoding gives the redacted text only.
package apiclient

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
)

// redactor replaces the configured key, wherever it appears, with [REDACTED].
// A transport or a server can echo the key into an error message, a header
// or a problem body; what the client shows of them goes through a redactor.
type redactor string

func (k redactor) str(s string) string {
	if k == "" {
		return s
	}
	return strings.ReplaceAll(s, string(k), redacted)
}

// err wraps err so that its text is redacted. Unwrap still reaches err, so
// errors.Is and errors.As work as before.
func (k redactor) err(err error) error {
	if err == nil {
		return nil
	}
	return &redactedError{err: err, key: k}
}

func (k redactor) header(h http.Header) http.Header {
	out := make(http.Header, len(h))
	for name, values := range h {
		redactedValues := make([]string, len(values))
		for i, v := range values {
			redactedValues[i] = k.str(v)
		}
		out[name] = redactedValues
	}
	return out
}

// redactedError shows an error's text with the key removed.
type redactedError struct {
	err error
	key redactor
}

func (e *redactedError) Error() string { return e.key.str(e.err.Error()) }

func (e *redactedError) Unwrap() error { return e.err }

// GoString shows only the redacted text, never the wrapped error's fields.
func (e *redactedError) GoString() string { return fmt.Sprintf("%q", e.Error()) }

// Format shows the redacted text for every verb.
func (e *redactedError) Format(f fmt.State, verb rune) { formatError(f, verb, e.Error(), e.GoString()) }

// MarshalJSON encodes the redacted text.
func (e *redactedError) MarshalJSON() ([]byte, error) { return json.Marshal(e.Error()) }

// formatError writes an error's redacted text, or its GoString for %#v.
func formatError(f fmt.State, verb rune, text, goString string) {
	if verb == 'v' && f.Flag('#') {
		_, _ = fmt.Fprint(f, goString)
		return
	}
	formatRedacted(f, verb, text)
}

// errorJSON is the JSON form of a client error.
type errorJSON struct {
	Kind      string    `json:"kind"`
	Operation Operation `json:"operation"`
	Status    int       `json:"status,omitempty"`
	RequestID string    `json:"request_id,omitempty"`
	Message   string    `json:"message"`
}
