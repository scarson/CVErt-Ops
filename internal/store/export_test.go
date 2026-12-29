// ABOUTME: Exposes unexported store internals to this package's external (store_test) tests.
// ABOUTME: Compiled only with tests, so nothing here is part of the package's API.
package store

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/check"
)

// CheckLimits is checkLimits, for tests that lower the version check read limits.
type CheckLimits = checkLimits

// DefaultCheckLimits is the limits ReadCheckCandidates applies.
var DefaultCheckLimits = defaultCheckLimits

// ReadCheckCandidatesWith is readCheckCandidates: ReadCheckCandidates with the
// given limits, calling afterStatement after each statement it runs.
func (s *Store) ReadCheckCandidatesWith(ctx context.Context, orgID uuid.UUID, keys check.Keys, limits CheckLimits,
	afterStatement func(name string)) (check.Candidates, map[string]check.CVEEnrichment, []check.FeedRow, error) {
	return s.readCheckCandidates(ctx, orgID, keys, limits, afterStatement)
}

// WithOrgSnapshotTx is withOrgSnapshotTx, for the test that pins its
// transaction's isolation level and read-only mode.
func (s *Store) WithOrgSnapshotTx(ctx context.Context, orgID uuid.UUID, fn func(*sql.Tx) error) error {
	return s.withOrgSnapshotTx(ctx, orgID, fn)
}

// CountInvitationMailThen counts a mail to email with countInvitationMail and then runs fn in
// the same transaction, for the test of what the transaction can read after the count.
func (s *Store) CountInvitationMailThen(ctx context.Context, orgID uuid.UUID, email string, limits InvitationMailLimits, fn func(*sql.Tx) error) error {
	return s.withOrgRawTx(ctx, orgID, func(tx *sql.Tx) error {
		if err := countInvitationMail(ctx, tx, s.q.WithTx(tx), orgID, email, limits); err != nil {
			return err
		}
		return fn(tx)
	})
}

// ReadAcrossOrgsThen runs read with readAcrossOrgs in a transaction of the org and then after,
// whether or not read failed, for the test of what the transaction can read after it.
func (s *Store) ReadAcrossOrgsThen(ctx context.Context, orgID uuid.UUID, read func(*sql.Tx) error, after func(*sql.Tx)) error {
	return s.withOrgRawTx(ctx, orgID, func(tx *sql.Tx) error {
		err := readAcrossOrgs(ctx, tx, func() error { return read(tx) })
		after(tx)
		return err
	})
}

// FixStatusSourceOSV and FixStatusSourceRedHat are the source_name values
// FixStatusInput reads, for the test that checks them against the merge's names.
const (
	FixStatusSourceOSV    = fixStatusSourceOSV
	FixStatusSourceRedHat = fixStatusSourceRedHat
)

// ErrScanFailed is the error ReadKeyRowsFailingScan's scan returns.
var ErrScanFailed = errors.New("scan failed")

// ReadKeyRowsFailingScan runs query through readKeyRows in a version check
// snapshot, as the lookup of one key whose scan returns ErrScanFailed on the
// first row. No version check statement can fail to scan its own rows, so the
// test of what readKeyRows does on a scan error uses this.
func (s *Store) ReadKeyRowsFailingScan(ctx context.Context, orgID uuid.UUID, query string) error {
	return s.withOrgSnapshotTx(ctx, orgID, func(tx *sql.Tx) error {
		r := &checkRead{tx: tx, limits: defaultCheckLimits, advisories: map[string]bool{}}
		return readKeyRows(ctx, r, "failing_scan", query, nil, make([]check.KeyRows[struct{}], 1),
			func(*sql.Rows) (scanned[struct{}], error) { return scanned[struct{}]{}, ErrScanFailed })
	})
}

// EncodeDSLCursor is encodeDSLCursor for a cursor at sortDate and cveID, so
// tests can check that the cursors the store issues pass ValidateDSLCursor.
func EncodeDSLCursor(sortDate time.Time, cveID string) (string, error) {
	return encodeDSLCursor(dslCursor{SortDate: sortDate, CVEID: cveID})
}

// Tx is the run's transaction, for the test that reads its settings.
func (r *DigestRun) Tx() *sql.Tx { return r.tx }

// ClaimAfterReads is Claim after the test ended the transaction of the reads.
func (r *DigestRun) ClaimAfterReads(ctx context.Context) error { return r.claimAfterReads(ctx) }

// DigestStatement returns the statement of q and its arguments, for tests that read its plan.
func DigestStatement(q DigestQuery) (string, []any, error) { return digestStatement(q, nil) }
