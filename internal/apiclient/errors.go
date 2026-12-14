// ABOUTME: The client's own error types: transport failure, body over the limit, refused redirect, undecodable body,
// ABOUTME: a refused attempt and a locally refused input. None is a *Problem, and none shows a key or a raw body.
package apiclient

import (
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
	Err              error
}

func (e *TransportError) Error() string {
	if e.ResponseReceived {
		return fmt.Sprintf("apiclient: %s: reading the HTTP %d response failed: %v", e.Operation, e.Status, e.Err)
	}
	return fmt.Sprintf("apiclient: %s: the request failed: %v", e.Operation, e.Err)
}

func (e *TransportError) Unwrap() error { return e.Err }

// transient reports whether the failure is a recognised transient network
// failure before any response: a refused or reset connection, a dial failure,
// or a connection the server closed before answering. Any other transport
// error, such as one the in-process transport returns when a handler aborts,
// a TLS verification failure or a cancelled context, is not.
func (e *TransportError) transient() bool {
	if e.ResponseReceived {
		return false
	}
	err := e.Err
	if errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.ECONNABORTED) {
		return true
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	var op *net.OpError
	if errors.As(err, &op) && op.Op == "dial" {
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) {
			return dnsErr.IsTemporary
		}
		return true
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

// DecodeError is a success response whose body does not decode into the
// operation's model, or that lacks a field the client validates.
type DecodeError struct {
	Operation Operation
	Status    int
	RequestID string
	Err       error
	raw       []byte
}

func (e *DecodeError) Error() string {
	return fmt.Sprintf("apiclient: %s: the HTTP %d response body is not a valid answer: %v (request %s)",
		e.Operation, e.Status, e.Err, requestIDText(e.RequestID))
}

func (e *DecodeError) Unwrap() error { return e.Err }

// RawBody returns the body exactly as received.
func (e *DecodeError) RawBody() []byte { return e.raw }

// GoString shows the error without its raw body.
func (e *DecodeError) GoString() string {
	return fmt.Sprintf("&apiclient.DecodeError{Operation: %q, Status: %d, RequestID: %q, Err: %q}",
		e.Operation, e.Status, e.RequestID, errorText(e.Err))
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
	Err       error
}

func (e *AttemptRefusedError) Error() string {
	return fmt.Sprintf("apiclient: %s: the attempt was refused before sending: %v", e.Operation, e.Err)
}

func (e *AttemptRefusedError) Unwrap() error { return e.Err }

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
