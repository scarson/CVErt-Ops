// ABOUTME: Tells a record that cannot be stored because of its own data from any other merge failure.
// ABOUTME: A feed run leaves out such a record and goes on, while any other failure ends the run.
package merge

import (
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5/pgconn"
)

// RefusedError reports a record that cannot be stored because of its own data. No retry
// stores it, and it says nothing about the records after it. A defect can refuse every
// record this way too, so a caller that goes on after one limits how many it passes over.
//
// Its text names the step and the reason, without the record's text beyond its IDs, which
// checkIDLengths bounds.
type RefusedError struct {
	cause error
}

func (e *RefusedError) Error() string {
	var pgErr *pgconn.PgError
	if !errors.As(e.cause, &pgErr) {
		return e.cause.Error()
	}
	step := strings.TrimSuffix(e.cause.Error(), pgErr.Error())
	if strings.HasPrefix(pgErr.Code, "22") {
		// The message of a data exception can quote the value.
		return fmt.Sprintf("%sSQLSTATE %s", step, pgErr.Code)
	}
	return fmt.Sprintf("%sSQLSTATE %s: %s", step, pgErr.Code, pgErr.Message)
}

func (e *RefusedError) Unwrap() error { return e.cause }

// refusedByDatabase reports whether err is PostgreSQL refusing the values it was sent:
//   - class 22, data exception: text that is not UTF-8, a number or date out of range;
//   - class 54, program limit exceeded: a value too long for its index or for a tsvector,
//     JSON nested too deep;
//   - 23502 and 23514, a not-null or check constraint, which judges the row alone. The
//     other constraints of class 23 depend on other rows, so a retry can succeed.
//
// Every other failure is about the server, the connection, the schema or the job, such as
// a full disk (class 53), a deadlock (class 40), a missing column (class 42) or a timeout
// (57014).
func refusedByDatabase(err error) bool {
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) {
		return false
	}
	switch pgErr.Code {
	case "23502", "23514":
		return true
	}
	return strings.HasPrefix(pgErr.Code, "22") || strings.HasPrefix(pgErr.Code, "54")
}
