// ABOUTME: Shared contract helpers for Chi JSON handlers.
// ABOUTME: Produces RFC 9457 Problem Details using huma's ErrorModel/ErrorDetail types directly.
package api

import (
	"encoding/base64"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/validation"

	"github.com/scarson/cvert-ops/internal/jsontype"
	"github.com/scarson/cvert-ops/internal/store"
)

// responseJSONOptions encode API responses: nil slices and maps as [] and {},
// map keys sorted so equal responses are equal bytes, and invalid UTF-8 replaced
// with U+FFFD rather than failing the response.
var responseJSONOptions = jsonv2.JoinOptions(jsonv2.Deterministic(true), jsontext.AllowInvalidUTF8(true))

// encodingFailureProblem is the response body written when a response value
// cannot be encoded. It is fixed text so that writing it cannot fail too.
const encodingFailureProblem = `{"title":"Internal Server Error","status":500}`

// writeEncoded encodes v before writing anything, so a value that fails to
// encode produces a 500 problem response instead of a success status followed
// by a cut-off body. The body ends with a newline.
func writeEncoded(w http.ResponseWriter, status int, contentType string, v any) {
	body, err := jsonv2.Marshal(v, responseJSONOptions)
	if err != nil {
		slog.Error("response encoding failed", "status", status, "error", err)
		body = []byte(encodingFailureProblem)
		status = http.StatusInternalServerError
		contentType = "application/problem+json"
	}
	w.Header().Set("Content-Type", contentType)
	w.WriteHeader(status)
	//nolint:gosec // G705: body is a JSON encoding served as application/json or application/problem+json with X-Content-Type-Options: nosniff, never as HTML
	if _, err := w.Write(append(body, '\n')); err != nil {
		slog.Error("response write failed", "error", err)
	}
}

// writeJSON writes v as JSON with the given status code.
func writeJSON(w http.ResponseWriter, status int, v any) {
	writeEncoded(w, status, "application/json", v)
}

// writeProblem writes an RFC 9457 Problem Details response using huma's ErrorModel.
// Does NOT set the "type" field — huma omits it via omitempty, so we must too.
func writeProblem(w http.ResponseWriter, status int, detail string) {
	writeEncoded(w, status, "application/problem+json", huma.ErrorModel{
		Title:  http.StatusText(status),
		Status: status,
		Detail: detail,
	})
}

// writeProblemWithErrors writes an RFC 9457 response with field-level error details.
// Uses huma.ErrorDetail directly — no custom clone types. Like huma's own
// problems (problemWithoutValues), the details are written without their value,
// so no response echoes request data.
func writeProblemWithErrors(w http.ResponseWriter, status int, detail string, errs ...*huma.ErrorDetail) {
	writeProblemTypedWithErrors(w, status, "", detail, errs...)
}

// writeProblemTypedWithErrors is writeProblemWithErrors with a problem type; "" leaves it out.
func writeProblemTypedWithErrors(w http.ResponseWriter, status int, problemType, detail string, errs ...*huma.ErrorDetail) {
	details := make([]*huma.ErrorDetail, len(errs))
	for i, e := range errs {
		details[i] = &huma.ErrorDetail{Message: e.Message, Location: e.Location}
	}
	writeEncoded(w, status, "application/problem+json", huma.ErrorModel{
		Type:   problemType,
		Title:  http.StatusText(status),
		Status: status,
		Detail: detail,
		Errors: details,
	})
}

// maxNameLength is the most characters the name of a user, an organization, a group or any
// other named resource can have. The request structs state it as maxLength:"255".
const maxNameLength = store.MaxNameLength

// nameTooLong returns the error detail for a body's name longer than maxNameLength
// characters, or nil. Like char_length, it counts code points, not bytes.
func nameTooLong(name string) *huma.ErrorDetail {
	return nameMemberTooLong("name", name)
}

// nameMemberTooLong is nameTooLong for a name that the body holds in another member.
func nameMemberTooLong(member, name string) *huma.ErrorDetail {
	if utf8.RuneCountInString(name) <= maxNameLength {
		return nil
	}
	return &huma.ErrorDetail{Message: fmt.Sprintf("%s must not exceed %d characters", member, maxNameLength), Location: "body." + member}
}

// writeProblemTyped writes an RFC 9457 response with a custom problem type URI.
// Used for tier-limit failures to distinguish from RBAC 403s.
func writeProblemTyped(w http.ResponseWriter, status int, problemType, detail string) {
	writeEncoded(w, status, "application/problem+json", huma.ErrorModel{
		Type:   problemType,
		Title:  http.StatusText(status),
		Status: status,
		Detail: detail,
	})
}

// Tier-limit problem type URI.
const problemTypeTierLimit = "urn:cvert:error:tier-limit"

// problemTypeOrgSuspended marks a 403 for a request in an org a site admin has suspended.
// Only a member of the org, or a credential issued by it, is told; anyone else gets a plain 403.
const problemTypeOrgSuspended = "urn:cvert:error:org_suspended"

// orgSuspendedDetail is the detail of every org_suspended problem.
const orgSuspendedDetail = "This organization is suspended. Contact your site administrator."

// writeOrgSuspended writes the 403 org_suspended problem.
func writeOrgSuspended(w http.ResponseWriter) {
	writeProblemTyped(w, http.StatusForbidden, problemTypeOrgSuspended, orgSuspendedDetail)
}

// problemTypeDryRunTimeLimit marks an alert-rule dry-run whose query ran past the
// dry-run's statement timeout. The caller narrows the rule or the look-back.
const problemTypeDryRunTimeLimit = "urn:cvert:error:dry_run_time_limit"

// Sign-in problem type URIs. They let a client tell a mistyped code or
// password (stay on the step) from a missing or expired session (start over),
// which share the 401 status.
const (
	problemTypePendingSessionInvalid = "urn:cvert:error:pending-session-invalid"
	problemTypeInvalidCode           = "urn:cvert:error:invalid-code"
	problemTypeInvalidPassword       = "urn:cvert:error:invalid-password" //nolint:gosec // G101: public problem type URI, not a credential
	problemTypeEnrollmentExpired     = "urn:cvert:error:enrollment-expired"
	problemTypeRecentSignInRequired  = "urn:cvert:error:recent-sign-in-required"
)

// typedProblem returns an error that huma handlers can return to produce an
// RFC 9457 response with a custom problem type URI.
func typedProblem(status int, problemType, detail string) error {
	return &huma.ErrorModel{
		Type:   problemType,
		Title:  http.StatusText(status),
		Status: status,
		Detail: detail,
	}
}

// writeStatusError writes, from a chi handler, the error a huma handler would return: its
// headers and its problem. An error that is no problem is written as a 500 without its text.
func writeStatusError(w http.ResponseWriter, err error) {
	if withHeaders, ok := errors.AsType[huma.HeadersError](err); ok {
		for name, values := range withHeaders.GetHeaders() {
			for _, v := range values {
				w.Header().Add(name, v)
			}
		}
	}
	problem, ok := errors.AsType[*huma.ErrorModel](err)
	if !ok {
		slog.Error("error without a problem response", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeEncoded(w, problem.Status, "application/problem+json", problem)
}

// decodeJSON decodes the request body into dst and reports whether it succeeded.
// On failure it has already written the problem response: 413 for a body over
// the request size limit, 422 for an object member that dst does not define,
// which the published request schemas forbid with additionalProperties false,
// and 400 for anything else that does not decode into dst. Member names match case-sensitively, as in the schemas.
// The caller is responsible for semantic validation after decode.
func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		writeBodyDecodeFailure(w, err)
		return false
	}
	return decodeJSONBytes(w, body, dst)
}

// decodeJSONBytes decodes an already-read request body into dst as decodeJSON
// does, and reports whether it succeeded. On failure it has already written the
// problem response.
func decodeJSONBytes(w http.ResponseWriter, body []byte, dst any) bool {
	err := jsonv2.Unmarshal(withoutSchemaLink(body), dst, jsonv2.RejectUnknownMembers(true))
	if err == nil {
		return true
	}
	writeBodyDecodeFailure(w, err)
	return false
}

// writeBodyDecodeFailure answers a request body that could not be read or
// decoded: 413 for a body over the request size limit, which
// middleware.RequestSize reports as a read error, 422 at the member's location
// for an object member the target does not define, 400 for anything else.
func writeBodyDecodeFailure(w http.ResponseWriter, err error) {
	if tooLarge, ok := errors.AsType[*http.MaxBytesError](err); ok {
		writeProblem(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("request body is larger than %d bytes", tooLarge.Limit))
		return
	}
	if semErr, ok := errors.AsType[*jsonv2.SemanticError](err); ok && errors.Is(semErr.Err, jsonv2.ErrUnknownName) {
		writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed", &huma.ErrorDetail{
			Message:  validation.MsgUnexpectedProperty,
			Location: bodyLocation(semErr.JSONPointer),
		})
		return
	}
	writeProblemWithErrors(w, http.StatusBadRequest, "invalid request body", &huma.ErrorDetail{
		Message:  "invalid JSON: " + decodeErrorText(err),
		Location: "body",
	})
}

// decodeErrorText says why a request body did not decode. A value of the wrong JSON type
// is described in the API's own words, for the decoder's name Go types and vary. Text that is
// not JSON is described in the decoder's words, without the name of its package.
func decodeErrorText(err error) string {
	semErr, ok := errors.AsType[*jsonv2.SemanticError](err)
	switch {
	case !ok:
		return strings.TrimPrefix(err.Error(), "jsontext: ")
	case semErr.JSONPointer == "":
		return "the body " + jsontype.Mismatch(semErr)
	}
	return fmt.Sprintf("the value at %q %s", semErr.JSONPointer, jsontype.Mismatch(semErr))
}

// withoutSchemaLink returns body without its top-level "$schema" member. huma
// declares that member, read-only, on every published request schema so that
// editors can find the schema; it carries no request data. A body that is not
// a JSON object is returned unchanged for the decode to report.
func withoutSchemaLink(body []byte) []byte {
	var members map[string]jsontext.Value
	if err := jsonv2.Unmarshal(body, &members); err != nil {
		return body
	}
	if _, ok := members["$schema"]; !ok {
		return body
	}
	delete(members, "$schema")
	stripped, err := jsonv2.Marshal(members)
	if err != nil {
		return body
	}
	return stripped
}

// bodyLocation renders the JSON Pointer to a request body member in the
// location format huma uses for validation errors, such as body.items[1].name.
func bodyLocation(ptr jsontext.Pointer) string {
	return jsonLocation("body", ptr)
}

// jsonLocation renders the JSON Pointer to an object member, relative to the
// value at root, in huma's location format, such as body.config.custom_headers.X-A.
// The last token is the member name; a numeric token before it is an array
// index, because no request struct has numeric member names.
func jsonLocation(root string, ptr jsontext.Pointer) string {
	var b strings.Builder
	b.WriteString(root)
	last := ptr.LastToken()
	for tok := range ptr.Parent().Tokens() {
		if isArrayIndex(tok) {
			b.WriteString("[" + tok + "]")
		} else {
			b.WriteString("." + tok)
		}
	}
	b.WriteString("." + last)
	return b.String()
}

// isArrayIndex reports whether a JSON Pointer token is a base-10 array index.
func isArrayIndex(tok string) bool {
	if tok == "" {
		return false
	}
	for _, c := range tok {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// clearableField is a PATCH request field that can be left unchanged, cleared
// or set. Sent is false when the key is omitted; Value is nil when the key is
// JSON null. A pointer field cannot make this distinction, because
// encoding/json decodes both an omitted key and null to a nil pointer. The
// value is decoded with the request decoder's options, so a strict decode
// stays strict inside the field.
type clearableField[T any] struct {
	Sent  bool
	Value *T
}

// UnmarshalJSONFrom records that the key was sent and decodes its value with the
// decoder's options, so a strict request decode stays strict inside the field.
// encoding/json/v2 calls it only for keys present in the input, including null.
func (f *clearableField[T]) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	f.Sent = true
	if dec.PeekKind() == 'n' {
		_, err := dec.ReadToken()
		f.Value = nil
		return err
	}
	var v T
	if err := jsonv2.UnmarshalDecode(dec, &v); err != nil {
		return err
	}
	f.Value = &v
	return nil
}

// Schema documents the field as its value type or null.
func (clearableField[T]) Schema(r huma.Registry) *huma.Schema {
	s := r.Schema(reflect.TypeFor[T](), true, "")
	s.Nullable = true
	return s
}

// listResponse is the standard list envelope for all endpoints.
type listResponse[T any] struct {
	Items      []T    `json:"items"`
	NextCursor string `json:"next_cursor,omitempty"`
}

// writeList writes a list response in the standard envelope.
func writeList[T any](w http.ResponseWriter, items []T, nextCursor string) {
	// Ensure items is never null in JSON output.
	if items == nil {
		items = []T{}
	}
	writeJSON(w, http.StatusOK, listResponse[T]{
		Items:      items,
		NextCursor: nextCursor,
	})
}

// encodePageCursor encodes cursor fields as opaque base64url JSON (no padding).
// Uses RawURLEncoding to match the existing Huma CVE cursor format in cves.go.
func encodePageCursor(v any) string {
	raw, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString(raw)
}

// decodePageCursor decodes an opaque base64url JSON cursor into dst.
// Tries RawURLEncoding first (canonical). Falls back to padded URLEncoding
// for cursors issued before the encoding was standardized.
// The caller sends the cursor back and can edit it, so the JSON is decoded
// strictly: a member dst does not define, a member name in another case, a
// duplicate member or trailing data makes the cursor invalid.
func decodePageCursor(s string, dst any) error {
	raw, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		// Fallback: try padded URLEncoding for backward compatibility.
		raw, err = base64.URLEncoding.DecodeString(s)
		if err != nil {
			return fmt.Errorf("invalid cursor encoding: %w", err)
		}
	}
	if err := jsonv2.Unmarshal(raw, dst, jsonv2.RejectUnknownMembers(true)); err != nil {
		return fmt.Errorf("invalid cursor format: %w", err)
	}
	return nil
}

// parseLimitParam extracts and validates the limit query parameter.
// Returns the default if not specified, or writes a problem response and
// returns 0, false on invalid input.
func parseLimitParam(w http.ResponseWriter, r *http.Request, defaultLimit, maxLimit int) (int, bool) {
	s := r.URL.Query().Get("limit")
	if s == "" {
		return defaultLimit, true
	}
	v, err := strconv.ParseInt(s, 10, 32)
	limit := int(v)
	if err != nil || limit < 1 || limit > maxLimit {
		writeProblem(w, http.StatusBadRequest,
			fmt.Sprintf("invalid limit: must be 1-%d", maxLimit))
		return 0, false
	}
	return limit, true
}

// parsePageLimit reads the optional limit query parameter of a list whose page size is
// at most maxLimit, which is also the size when limit is absent or empty. A value that is
// not an integer from 1 to maxLimit, or a repeated limit, writes a 422 at query.limit and
// returns false.
func parsePageLimit(w http.ResponseWriter, query url.Values, maxLimit int) (int, bool) {
	values := query["limit"]
	if len(values) == 0 || (len(values) == 1 && values[0] == "") {
		return maxLimit, true
	}
	n, err := strconv.Atoi(values[0])
	if len(values) != 1 || err != nil || n < 1 || n > maxLimit {
		writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed", &huma.ErrorDetail{
			Message:  fmt.Sprintf("limit must be given once, as an integer from 1 to %d", maxLimit),
			Location: "query.limit",
		})
		return 0, false
	}
	return n, true
}

// writeLocation sets the Location header for 201 Created responses.
func writeLocation(w http.ResponseWriter, r *http.Request, pathSuffix string) {
	loc := strings.TrimSuffix(r.URL.Path, "/") + "/" + pathSuffix
	w.Header().Set("Location", loc)
}
