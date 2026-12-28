// ABOUTME: Package documentation for the API client wrapper: what it owns, and the limits of its key redaction.
// ABOUTME: Callers log the wrapper's own errors and fields, never an extracted cause, a raw body or headers.

// Package apiclient is the hand-written client over the generated client in
// internal/apiclient/gen. It owns transport, bounded response reads,
// structured problems, retries and waits, and check batching. The MCP server
// and the cvert command line reach the API only through it.
//
// # Key redaction and its boundary
//
// The client removes exact occurrences of its configured key from the text it
// builds: every error's message, its exported fields, its GoString, every fmt
// verb and its JSON form, also through a wrapping error; and a Problem's type,
// title, detail, error locations and messages, request ID and header values.
// It does not protect:
//   - an original cause reached with errors.Unwrap or errors.As (a
//     TransportError's, DecodeError's or AttemptRefusedError's Err is a
//     redacting wrapper, but what it wraps is the original error);
//   - a raw body (Result.Raw, Problem.RawBody, DecodeError.RawBody), which is
//     kept byte for byte;
//   - a header name, or a key split across fields or encoded (base64, URL
//     escaping) before it was echoed.
//
// So a caller formats or encodes the wrapper's error, and renders its
// redacted structured fields, and never logs an extracted cause, a raw body
// or headers.
package apiclient
