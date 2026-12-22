// ABOUTME: Answers of PATCH handlers whose edit runs on the locked row.
// ABOUTME: An edit refuses a change with an editRefusal; writeEditError turns a failed edit into its response.
package api

import (
	"errors"
	"log/slog"
	"net/http"

	"github.com/danielgtaylor/huma/v2"
)

// editRefusal is the error an edit callback of a store Update method returns for a change
// that the row's current values rule out. The store returns it unchanged and stores nothing.
type editRefusal struct {
	status      int
	problemType string // the problem's type URI, or "" for none
	detail      string
	fields      []*huma.ErrorDetail // the body fields at fault, if any
}

func (e *editRefusal) Error() string { return e.detail }

// invalidEdit refuses an edit because of one body field, with the 422 of every other
// invalid body.
func invalidEdit(field *huma.ErrorDetail) *editRefusal {
	return &editRefusal{status: http.StatusUnprocessableEntity, detail: "validation failed", fields: []*huma.ErrorDetail{field}}
}

// writeEditError answers a PATCH whose store Update method returned err: the refusal of the
// edit, a 409 with nameTaken and its type ("" for none) when a unique index refused the
// name, or a logged 500. what names the edit in the log.
func writeEditError(w http.ResponseWriter, r *http.Request, err error, what, nameTakenType, nameTaken string) {
	if refusal, ok := errors.AsType[*editRefusal](err); ok {
		writeProblemTypedWithErrors(w, refusal.status, refusal.problemType, refusal.detail, refusal.fields...)
		return
	}
	if isUniqueViolation(err) {
		writeProblemTyped(w, http.StatusConflict, nameTakenType, nameTaken)
		return
	}
	slog.ErrorContext(r.Context(), what, "error", err)
	writeProblem(w, http.StatusInternalServerError, "internal error")
}
