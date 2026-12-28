// ABOUTME: Tests which PostgreSQL errors count as a refusal of the values it was sent.
// ABOUTME: Covers an error that a test database cannot be made to raise: the end of its transaction IDs.
package merge

import (
	"errors"
	"fmt"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

// PostgreSQL reports the end of its transaction IDs with the SQLSTATE of a value over a
// limit. Only the source file that raised the error tells the two apart.
func TestRefusedByDatabase_ProgramLimit(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		file string
		want bool
	}{
		{"nbtutils.c", true},
		{"tsvector.c", true},
		{"varsup.c", false},
		{"multixact.c", false},
	} {
		err := fmt.Errorf("merge: insert reference: %w", &pgconn.PgError{Code: "54000", File: tc.file})
		if got := refusedByDatabase(err); got != tc.want {
			t.Errorf("54000 from %s: refused %v, want %v", tc.file, got, tc.want)
		}
	}
	if refusedByDatabase(errors.New("connection reset")) {
		t.Error("an error that is not PostgreSQL's counts as a refusal")
	}
}
