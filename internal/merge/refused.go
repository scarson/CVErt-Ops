// ABOUTME: Tells a record that cannot be stored because of its own data from any other merge failure.
// ABOUTME: A feed run leaves out such a record and goes on, while any other failure ends the run.
package merge

import (
	"errors"
	"fmt"
	"slices"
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

// refusalCodes are the SQLSTATEs with which PostgreSQL refuses a value that a feed sent:
// the errors that the merge's statements can give for some record's text, JSON or dates.
var refusalCodes = []string{
	"22001",          // text too long for its column
	"22003",          // number out of range, in jsonb too
	"22007", "22008", // date or time that is malformed or out of range
	"22021", "22P05", // text that is not UTF-8 or holds a null character, also as a JSON escape
	"22P02", // text that is not of its column's type, such as malformed JSON
	"54000", // value too long for its index, a tsvector or a jsonb string
	"54001", // JSON nested too deep
}

// refusedByDatabase reports whether err is PostgreSQL refusing the values it was sent.
//
// Every other failure is about the server, the connection, the job or the schema, such as
// a full disk (class 53), a deadlock (class 40), a timeout (57014) or a missing column
// (class 42). The rest of classes 22, 23 and 54 is too, and not only the constraints that
// depend on other rows: binary data of the wrong type (22P03), a null or an unknown value
// in a column that the merge fills itself (23502, 23514) or too many arguments (54023) mean
// that the code and the schema do not belong together. The run then stops where it is,
// because a feed with few records at a time would lose each of them.
func refusedByDatabase(err error) bool {
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || !slices.Contains(refusalCodes, pgErr.Code) {
		return false
	}
	// PostgreSQL also reports 54000 when it has no transaction or multixact IDs left.
	return pgErr.File != "varsup.c" && pgErr.File != "multixact.c"
}
