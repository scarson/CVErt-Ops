// ABOUTME: Builds and runs the statement that selects the CVEs of a scheduled digest.
// ABOUTME: One text holds the period, status, severity and sent-version predicates, with and without watchlists.
package store

import (
	"context"
	"database/sql"
	"fmt"
	"maps"
	"slices"
	"time"

	sq "github.com/Masterminds/squirrel"
	"github.com/google/uuid"
	"github.com/lib/pq"

	"github.com/scarson/cvert-ops/internal/alert/dsl"
)

// DigestQuery selects the CVEs of one digest: those that changed in the period and meet
// every other condition.
type DigestQuery struct {
	Since        time.Time       // the CVE changed after this instant
	Severities   []string        // lower case; nil: every severity
	Sent         []DigestSentCVE // CVE versions a previous digest of the report sent, left out
	OrgID        uuid.UUID       // the org the watchlists must belong to
	WatchlistIDs []uuid.UUID     // the CVE matches a live item of one of these; empty: every CVE
}

// DigestCVEsRow is one CVE of a digest.
type DigestCVEsRow struct {
	CveID                 string
	Severity              sql.NullString
	CvssV3Score           sql.NullFloat64
	CvssV4Score           sql.NullFloat64
	EpssScore             sql.NullFloat64
	DescriptionPrimary    sql.NullString
	ExploitAvailable      bool
	InCisaKev             bool
	DateModifiedCanonical time.Time
	TotalCount            int64 // number of matching CVEs before the row limit
}

const (
	digestColumnsSQL = `cve_id, severity, cvss_v3_score, cvss_v4_score, epss_score,
       description_primary, exploit_available, in_cisa_kev, date_modified_canonical`

	// digestChangedSQL reads the CVEs a digest covers apart from its watchlists. Its
	// placeholders are the period's start, the severities twice, and a JSON array of the
	// {"cve_id", "date_modified_canonical"} versions already sent.
	digestChangedSQL = `
FROM cves
WHERE date_modified_canonical > ?
  AND COALESCE(lower(status), '') NOT IN ('rejected', 'withdrawn')
  AND (?::text[] IS NULL OR lower(severity) = ANY(?::text[]))
  AND NOT EXISTS (
      SELECT 1
      FROM jsonb_to_recordset(?::jsonb) AS sent(cve_id text, date_modified_canonical timestamptz)
      WHERE sent.cve_id = cves.cve_id
        AND sent.date_modified_canonical = cves.date_modified_canonical
  )`

	// digestOrderSQL sorts by severity, then CVSS v3 score. The ID comes last, so that
	// which CVEs the limit keeps is defined.
	digestOrderSQL = `
ORDER BY
    CASE lower(severity)
        WHEN 'critical' THEN 1
        WHEN 'high'     THEN 2
        WHEN 'medium'   THEN 3
        WHEN 'low'      THEN 4
        ELSE 5
    END,
    cvss_v3_score DESC NULLS LAST,
    cve_id
LIMIT 500`
)

// digestStatement returns the statement of q and its arguments.
//
// total_count is the number of matching CVEs before LIMIT, so callers can tell when the
// limit cut the result short. A window function keeps that count on the same predicate and
// snapshot as the rows, at the cost of buffering every matching row before the sort.
//
// With watchlists, the changed CVEs are collected once and the set of those that match is
// built from them: a digest can cover the whole corpus, too many CVEs to look each up.
// The cast to a number makes PostgreSQL hash the set (implementation-pitfalls.md DB-30).
// With a bare IN it joins, and it compares every changed CVE with every ID of the set when it
// expects few of both, as it does for a period that began after the last ANALYZE.
//
// versionMatches are the CVEs that match only through items with a version (see
// digestVersionMatches); the others are matched here.
func digestStatement(q DigestQuery, versionMatches []string) (string, []any, error) {
	args, err := digestChangedArgs(q)
	if err != nil {
		return "", nil, err
	}

	stmt := `SELECT ` + digestColumnsSQL + `,
       count(*) OVER () AS total_count` + digestChangedSQL + digestOrderSQL
	if len(q.WatchlistIDs) > 0 {
		matching, matchingArgs := dsl.WatchlistCVESetSQL("changed", q.WatchlistIDs, q.OrgID)
		stmt = `WITH changed AS MATERIALIZED (
SELECT ` + digestColumnsSQL + digestChangedSQL + `
)
SELECT ` + digestColumnsSQL + `,
       count(*) OVER () AS total_count
FROM changed
WHERE (cve_id IN (` + matching + `    UNION ALL
    SELECT unnest(?::text[])
))::int = 1` + digestOrderSQL
		args = append(append(args, matchingArgs...), pq.Array(versionMatches))
	}
	stmt, err = sq.Dollar.ReplacePlaceholders(stmt)
	if err != nil {
		return "", nil, fmt.Errorf("number placeholders: %w", err)
	}
	return stmt, args, nil
}

// digestChangedArgs returns the arguments of digestChangedSQL.
func digestChangedArgs(q DigestQuery) ([]any, error) {
	sentJSON, err := marshalDigestSentCVEs(q.Sent)
	if err != nil {
		return nil, err
	}
	severities := pq.Array(q.Severities)
	return []any{q.Since, severities, severities, sentJSON}, nil
}

// digestVersionMatches returns the CVEs a digest covers that match an item with a version of
// its watchlists. They are found before the digest's statement runs, because its order, total
// and limit need every match.
func digestVersionMatches(ctx context.Context, tx *sql.Tx, q DigestQuery) ([]string, error) {
	if len(q.WatchlistIDs) == 0 {
		return nil, nil
	}
	holds := false
	if err := queryEach(ctx, tx, sq.Expr(`SELECT EXISTS (SELECT 1 `+dsl.VersionedItemsSQL()+`)`, pq.Array(q.WatchlistIDs), q.OrgID),
		func(rows *sql.Rows) error { return rows.Scan(&holds) }); err != nil {
		return nil, fmt.Errorf("read whether watchlists hold versions: %w", err)
	}
	if !holds {
		return nil, nil
	}
	args, err := digestChangedArgs(q)
	if err != nil {
		return nil, err
	}
	set, setArgs := dsl.VersionCandidateSetSQL(q.WatchlistIDs, q.OrgID)
	var candidates []string
	err = queryEach(ctx, tx, sq.Expr(`SELECT cve_id`+digestChangedSQL+`
  AND cve_id IN (`+set+`)`, append(args, setArgs...)...), func(rows *sql.Rows) error {
		var id string
		if err := rows.Scan(&id); err != nil {
			return err
		}
		candidates = append(candidates, id)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("read CVEs of versioned watchlist items: %w", err)
	}
	matched, err := VersionMatchedCVEs(ctx, tx, q.OrgID, q.WatchlistIDs, candidates, time.Time{})
	if err != nil {
		return nil, err
	}
	return slices.Collect(maps.Keys(matched)), nil
}

// DigestCVEs returns the CVEs q selects. Uses bypass-RLS (worker context).
// Returns up to 500 rows sorted by severity desc; each row's TotalCount is the
// number of matching CVEs before that limit.
func (s *Store) DigestCVEs(ctx context.Context, q DigestQuery) ([]DigestCVEsRow, error) {
	var result []DigestCVEsRow
	err := s.withBypassRawTx(ctx, func(tx *sql.Tx) error {
		var err error
		result, err = digestCVEs(ctx, tx, q)
		return err
	})
	return result, err
}

// digestReads is how often digestCVEs reads while the watchlists keep changing.
const digestReads = 5

// digestCVEs runs q's statements in tx. An item that is replaced between two of them by the
// same package with, or without, a version is in neither, so it reads again if the watchlists'
// items changed meanwhile. The run of a report cannot use a snapshot instead: the transaction
// goes on to claim the report, and must see what was committed since.
func digestCVEs(ctx context.Context, tx *sql.Tx, q DigestQuery) ([]DigestCVEsRow, error) {
	if len(q.WatchlistIDs) == 0 {
		return readDigestCVEs(ctx, tx, q)
	}
	for range digestReads {
		before, err := liveItemsDigest(ctx, tx, q)
		if err != nil {
			return nil, err
		}
		rows, err := readDigestCVEs(ctx, tx, q)
		if err != nil {
			return nil, err
		}
		after, err := liveItemsDigest(ctx, tx, q)
		if err != nil {
			return nil, err
		}
		if before == after {
			return rows, nil
		}
	}
	return nil, fmt.Errorf("digest cves: the watchlists changed during each of %d reads", digestReads)
}

// liveItemsDigest returns a value that differs when the live items of q's watchlists differ. No
// column that matching reads changes while an item is live.
func liveItemsDigest(ctx context.Context, tx *sql.Tx, q DigestQuery) (string, error) {
	var digest string
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(md5(string_agg(id::text, ',' ORDER BY id)), '') FROM watchlist_items
		WHERE watchlist_id = ANY($1) AND org_id = $2 AND deleted_at IS NULL`, pq.Array(q.WatchlistIDs), q.OrgID).Scan(&digest); err != nil {
		return "", fmt.Errorf("read watchlist items of digest: %w", err)
	}
	return digest, nil
}

// readDigestCVEs runs q's statements in tx once.
func readDigestCVEs(ctx context.Context, tx *sql.Tx, q DigestQuery) ([]DigestCVEsRow, error) {
	versionMatches, err := digestVersionMatches(ctx, tx, q)
	if err != nil {
		return nil, fmt.Errorf("digest cves: %w", err)
	}
	stmt, args, err := digestStatement(q, versionMatches)
	if err != nil {
		return nil, fmt.Errorf("build digest query: %w", err)
	}
	rows, err := tx.QueryContext(ctx, stmt, args...)
	if err != nil {
		return nil, fmt.Errorf("digest cves: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var result []DigestCVEsRow
	for rows.Next() {
		var r DigestCVEsRow
		if err := rows.Scan(
			&r.CveID, &r.Severity, &r.CvssV3Score, &r.CvssV4Score, &r.EpssScore,
			&r.DescriptionPrimary, &r.ExploitAvailable, &r.InCisaKev, &r.DateModifiedCanonical,
			&r.TotalCount,
		); err != nil {
			return nil, fmt.Errorf("scan digest cve: %w", err)
		}
		result = append(result, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read digest cves: %w", err)
	}
	return result, nil
}
