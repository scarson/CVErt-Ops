// ABOUTME: Changes one org-scoped row from the values it holds, under that row's lock.
// ABOUTME: The Update methods behind the API's PATCH routes are built on it.
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/google/uuid"

	generated "github.com/scarson/cvert-ops/internal/store/generated"
)

// editRow applies edit to one row of the org and returns the row as it was before and
// after, or (nil, nil, nil) if lock finds none. lock reads the row and locks it until the
// transaction ends, so a concurrent edit is neither lost nor mixed with this one: it waits
// and then edits the row this one stored. edit changes the mutable fields of its copy, and
// update stores that copy. An error from edit is returned as it is and stores nothing.
// edit must not block or use the store: it runs inside the transaction. what names the row
// in errors.
func editRow[Row any](
	ctx context.Context, s *Store, orgID uuid.UUID, what string,
	lock func(q *generated.Queries) (Row, error),
	edit func(row *Row) error,
	update func(q *generated.Queries, edited *Row) (Row, error),
) (before, after *Row, err error) {
	err = s.withOrgTx(ctx, orgID, func(q *generated.Queries) error {
		current, err := lock(q)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("lock %s: %w", what, err)
		}
		edited := current
		if err := edit(&edited); err != nil {
			return err
		}
		updated, err := update(q, &edited)
		if err != nil {
			return fmt.Errorf("update %s: %w", what, err)
		}
		before, after = &current, &updated
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	return before, after, nil
}
