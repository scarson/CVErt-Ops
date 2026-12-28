// ABOUTME: The client's own error types: transport failure, body over the limit, refused redirect, undecodable body,
// ABOUTME: a refused attempt and a locally refused input. None is a *Problem; their text never shows a key or raw body.
package apiclient

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"syscall"
)

// TransportError is a request that got no complete response: the connection
// failed, the attempt timed out or was cancelled, the transport returned an
// error, or the body could not be read to its end.
type TransportError struct {
	Operation Operation
	// ResponseReceived is true when a status line arrived and the body read
	// then failed. Status and RequestID are set only then.
	ResponseReceived bool
	Status           int
	RequestID        string
	// Err shows its text with the key removed. What it wraps, reached with
	// errors.Unwrap or errors.As, is the original error: a caller does not
	// log that.
	Err error
}

func (e *TransportError) Error() string {
	if e.ResponseReceived {
		return fmt.Sprintf("apiclient: %s: reading the HTTP %d response failed: %v", e.Operation, e.Status, e.Err)
	}
	return fmt.Sprintf("apiclient: %s: the request failed: %v", e.Operation, e.Err)
}

func (e *TransportError) Unwrap() error { return e.Err }

// GoString shows the error's fields with the underlying error as its redacted text.
func (e *TransportError) GoString() string {
	return fmt.Sprintf("&apiclient.TransportError{Operation: %q, ResponseReceived: %v, Status: %d, RequestID: %q, Err: %q}",
		e.Operation, e.ResponseReceived, e.Status, e.RequestID, errorText(e.Err))
}

// Format shows the redacted error text, or GoString for %#v.
func (e *TransportError) Format(f fmt.State, verb rune) {
	formatError(f, verb, e.Error(), e.GoString())
}

// MarshalJSON encodes the error's facts and redacted text.
func (e *TransportError) MarshalJSON() ([]byte, error) {
	return json.Marshal(errorJSON{Kind: "transport", Operation: e.Operation, Status: e.Status, RequestID: e.RequestID, Message: e.Error()})
}

// transientErrnos are the socket errors that mean a connection was refused,
// reset or aborted, which a second attempt can get past. The last three are the
// Windows Sockets codes for the same failures (WSAECONNREFUSED,
// WSAECONNRESET, WSAECONNABORTED): Windows reports those, not the syscall
// constants above them.
var transientErrnos = []syscall.Errno{
	syscall.ECONNREFUSED, syscall.ECONNRESET, syscall.ECONNABORTED,
	syscall.Errno(10061), syscall.Errno(10054), syscall.Errno(10053),
}

// transient reports whether the failure is a recognised transient network
// failure before any response: a refused, reset or aborted connection, a
// connection the server closed before answering, or a temporary DNS failure.
// Any other failure is not: a permanent dial error (no route, an address not
// available, a malformed address, a refused permission), an error the
// in-process transport returns when a handler aborts, a TLS verification
// failure, a timeout or a cancelled context.
func (e *TransportError) transient() bool {
	if e.ResponseReceived {
		return false
	}
	err := e.Err
	for _, errno := range transientErrnos {
		if errors.Is(err, errno) {
			return true
		}
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return dnsErr.IsTemporary
	}
	return false
}

// BodyTooLargeError is a response whose body is longer than the operation's
// limit, whatever its status. Nothing of the body is decoded or kept.
type BodyTooLargeError struct {
	Operation Operation
	Status    int
	RequestID string
	Limit     int64
}

func (e *BodyTooLargeError) Error() string {
	return fmt.Sprintf("apiclient: %s: the HTTP %d response body is larger than the %d-byte limit (request %s)",
		e.Operation, e.Status, e.Limit, requestIDText(e.RequestID))
}

// GoString shows the error's fields.
func (e *BodyTooLargeError) GoString() string {
	return fmt.Sprintf("&apiclient.BodyTooLargeError{Operation: %q, Status: %d, RequestID: %q, Limit: %d}",
		e.Operation, e.Status, e.RequestID, e.Limit)
}

// Format shows the error text, or GoString for %#v.
func (e *BodyTooLargeError) Format(f fmt.State, verb rune) {
	formatError(f, verb, e.Error(), e.GoString())
}

// MarshalJSON encodes the error's facts and text.
func (e *BodyTooLargeError) MarshalJSON() ([]byte, error) {
	return json.Marshal(errorJSON{Kind: "body_too_large", Operation: e.Operation, Status: e.Status, RequestID: e.RequestID, Message: e.Error()})
}

// RedirectError is a 3xx response. Redirects are never followed, so the key
// is never sent to another location. It is neither a success nor a *Problem.
type RedirectError struct {
	Operation Operation
	Status    int
	RequestID string
	Location  string
}

func (e *RedirectError) Error() string {
	return fmt.Sprintf("apiclient: %s: the server answered HTTP %d, a redirect to %q, which the client does not follow (request %s)",
		e.Operation, e.Status, e.Location, requestIDText(e.RequestID))
}

// GoString shows the error's fields.
func (e *RedirectError) GoString() string {
	return fmt.Sprintf("&apiclient.RedirectError{Operation: %q, Status: %d, RequestID: %q, Location: %q}",
		e.Operation, e.Status, e.RequestID, e.Location)
}

// Format shows the error text, or GoString for %#v.
func (e *RedirectError) Format(f fmt.State, verb rune) { formatError(f, verb, e.Error(), e.GoString()) }

// MarshalJSON encodes the error's facts and text.
func (e *RedirectError) MarshalJSON() ([]byte, error) {
	return json.Marshal(errorJSON{Kind: "redirect", Operation: e.Operation, Status: e.Status, RequestID: e.RequestID, Message: e.Error()})
}

// DecodeError is a success response whose body does not decode into the
// operation's model, or that lacks a field the client validates.
type DecodeError struct {
	Operation Operation
	Status    int
	RequestID string
	// Err shows its text with the key removed; what it wraps is the original.
	Err error
	raw []byte
}

func (e *DecodeError) Error() string {
	return fmt.Sprintf("apiclient: %s: the HTTP %d response body is not a valid answer: %v (request %s)",
		e.Operation, e.Status, e.Err, requestIDText(e.RequestID))
}

func (e *DecodeError) Unwrap() error { return e.Err }

// RawBody returns the body exactly as received, not redacted: a caller does
// not log it.
func (e *DecodeError) RawBody() []byte { return e.raw }

// GoString shows the error without its raw body.
func (e *DecodeError) GoString() string {
	return fmt.Sprintf("&apiclient.DecodeError{Operation: %q, Status: %d, RequestID: %q, Err: %q}",
		e.Operation, e.Status, e.RequestID, errorText(e.Err))
}

// Format shows the error text, or GoString for %#v; never the raw body.
func (e *DecodeError) Format(f fmt.State, verb rune) { formatError(f, verb, e.Error(), e.GoString()) }

// MarshalJSON encodes the error's facts and text, without the raw body.
func (e *DecodeError) MarshalJSON() ([]byte, error) {
	return json.Marshal(errorJSON{Kind: "undecodable", Operation: e.Operation, Status: e.Status, RequestID: e.RequestID, Message: e.Error()})
}

// InputError is an input the client refuses before sending anything, such as
// a nil replace list or an empty check.
type InputError struct {
	Operation Operation
	// Field names the refused input, such as items or cve_ids.
	Field  string
	Reason string
}

func (e *InputError) Error() string {
	return fmt.Sprintf("apiclient: %s: %s %s; nothing was sent", e.Operation, e.Field, e.Reason)
}

// AttemptRefusedError is an attempt that the execution's BeforeAttempt hook
// refused; nothing was sent for it.
type AttemptRefusedError struct {
	Operation Operation
	// Err is the hook's error, shown with the key removed; what it wraps is
	// the original.
	Err error
}

func (e *AttemptRefusedError) Error() string {
	return fmt.Sprintf("apiclient: %s: the attempt was refused before sending: %v", e.Operation, e.Err)
}

func (e *AttemptRefusedError) Unwrap() error { return e.Err }

// GoString shows the error's fields with the hook's error as its redacted text.
func (e *AttemptRefusedError) GoString() string {
	return fmt.Sprintf("&apiclient.AttemptRefusedError{Operation: %q, Err: %q}", e.Operation, errorText(e.Err))
}

// Format shows the redacted error text, or GoString for %#v.
func (e *AttemptRefusedError) Format(f fmt.State, verb rune) {
	formatError(f, verb, e.Error(), e.GoString())
}

// MarshalJSON encodes the operation and the redacted text.
func (e *AttemptRefusedError) MarshalJSON() ([]byte, error) {
	return json.Marshal(errorJSON{Kind: "attempt_refused", Operation: e.Operation, Message: e.Error()})
}

func requestIDText(id string) string {
	if id == "" {
		return "without an ID"
	}
	return id
}

func errorText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
