// ABOUTME: EPSS (Exploit Prediction Scoring System) enrichment adapter.
// ABOUTME: Downloads daily EPSS CSV scores and applies them in advisory-locked batches of DB writes.
//
// Unlike CVE feed adapters, this package does NOT implement feed.Adapter —
// it writes directly to the database via the two-statement IS DISTINCT FROM pattern
// described in PLAN.md §5.3.
//
// EPSS is published daily by FIRST.org at https://epss.empiricalsecurity.com/ as a
// gzip-compressed CSV file containing ~250,000 scored CVEs. The adapter downloads
// the file, parses the score_date from the comment on line 1, and applies the scores
// in batches, each inside one transaction that holds the per-CVE advisory lock the
// CVE merge pipeline takes, to prevent TOCTOU races (PLAN.md §5.3).
//
// CSV format (live-verified 2026-02-25):
//
//	Line 1: "#model_version:v2025.03.14,score_date:2026-02-25T12:55:00Z"  (comment)
//	Line 2: "cve,epss,percentile"                                           (header)
//	Line 3+: "CVE-1999-0001,0.01025,0.76951"                               (data)
//
// score_date is a full RFC3339 timestamp, NOT a plain date string.
//
// Cursor format: {"score_date":"2026-02-25T12:55:00Z","model_version":"v2025.03.14"}
// The adapter skips the download when the cursor's score_date (date component, UTC)
// matches today's date — the file is published once daily.
package epss

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"database/sql"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"golang.org/x/time/rate"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/scarson/cvert-ops/internal/feed"
	"github.com/scarson/cvert-ops/internal/merge"
	generated "github.com/scarson/cvert-ops/internal/store/generated"
)

const (
	// SourceName is the canonical feed name stored in feed_sync_state.
	SourceName = "epss"

	// feedURL is the canonical EPSS endpoint. The server follows HTTP 302 to
	// the dated file (epss_scores-YYYY-MM-DD.csv.gz); Go's HTTP client resolves
	// the redirect automatically. The old domain epss.cyentia.com redirects
	// HTTP 301 to this domain; use the canonical URL directly (verified 2026-02-25).
	feedURL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"

	// minDownloadInterval is the shortest time between two downloads of the EPSS
	// file by one adapter. The job queue retries a failed run within seconds, and
	// this spacing stops those retries from fetching the whole file in quick
	// succession. It is short so that a failed run can still succeed the same day.
	// The same-day cursor check and the scheduler's 24-hour interval are what hold
	// successful runs to one download a day.
	minDownloadInterval = time.Minute
)

// Cursor is the JSON-serializable sync state for the EPSS adapter.
type Cursor struct {
	// ScoreDate is the full RFC3339 timestamp from the CSV line-1 comment,
	// e.g. "2026-02-25T12:55:00Z". The date component is compared against today
	// to decide whether to skip the download.
	ScoreDate string `json:"score_date,omitempty"`

	// ModelVersion is the EPSS model version string from line 1,
	// e.g. "v2025.03.14". A change triggers a slog.Warn because all scores
	// shift non-incrementally when the model is updated.
	ModelVersion string `json:"model_version,omitempty"`
}

// maxCVEIDLength is the longest CVE ID Apply writes. Postgres refuses an index key
// over about 2,700 bytes, and a row it cannot store would stop every retry of the
// file at that row. Real CVE IDs are under 20 bytes.
const maxCVEIDLength = 64

// defaultBatchSize is how many CSV rows each apply transaction covers. Each CVE
// in a batch holds one advisory lock until the batch commits, so this stays well
// below the shared lock table size (max_locks_per_transaction × max_connections,
// 6,400 with Postgres defaults).
const defaultBatchSize = 500

// scoreRow is one parsed row of the EPSS CSV.
type scoreRow struct {
	cveID string
	score float64
}

// applyBatchFunc is the signature for the batched DB write function. It must not
// keep rows after it returns; Apply reuses the slice for the next batch.
type applyBatchFunc func(ctx context.Context, db *sql.DB, rows []scoreRow, asOfDate time.Time) error

// applyRowFunc is the signature for the per-row DB write function.
type applyRowFunc func(ctx context.Context, db *sql.DB, cveID string, score float64, asOfDate time.Time) error

// Result is the outcome of a completed Apply.
type Result struct {
	// Cursor is the cursor JSON for the caller to persist in feed_sync_state.
	Cursor json.RawMessage
	// LeftOut is the number of rows left out because they are malformed or the database
	// refused them. Apply has logged each one.
	LeftOut int
}

// Adapter downloads and applies EPSS scores to the canonical CVE corpus.
// It does NOT implement feed.Adapter — call Apply for each sync cycle.
type Adapter struct {
	client       *http.Client
	rateLimiter  *rate.Limiter
	batchSize    int
	applyBatchFn applyBatchFunc
	// applyRowFn applies the rows of a batch that failed, one at a time.
	applyRowFn applyRowFunc
}

// New creates an EPSS adapter. Pass nil to use http.DefaultClient.
// The adapter is rate-limited to one download per minDownloadInterval.
func New(client *http.Client) *Adapter {
	if client == nil {
		client = http.DefaultClient
	}
	return &Adapter{
		client:       feed.WrapClientWithUA(client),
		rateLimiter:  rate.NewLimiter(rate.Every(minDownloadInterval), 1),
		batchSize:    defaultBatchSize,
		applyBatchFn: applyBatch,
		applyRowFn:   applyRow,
	}
}

// Apply downloads the EPSS CSV and applies each score to the database.
//
// Download is skipped when the cursor's score_date (UTC date component) matches
// today — the file is published once daily, roughly 12:00–14:00 UTC. When a
// download does occur, the ~250,000 rows are applied in batches of batchSize, each
// in one advisory-locked transaction coordinating with the merge pipeline
// (PLAN.md §5.3).
//
// IMPORTANT: Do not inspect RowsAffected from either DB statement. Both the
// IS DISTINCT FROM guard (Statement 1) and the WHERE NOT EXISTS guard (Statement 2)
// are evaluated DB-side. Branching on RowsAffected causes scoring thrash — see
// PLAN.md §5.3 for the full explanation.
//
// A row that is malformed, or that the database refuses, is left out with a warning. More
// than feed.MaxLeftOutRecords of them fail the run, because every row of the file has one
// known form: that many mean that the form has changed, or a defect. Malformed IDs fail it
// at its end, with the scores of the other rows applied. Unusable scores and refused rows
// stop it, because the scores of the other rows are then in doubt too. The next run applies
// the whole file again.
func (a *Adapter) Apply(ctx context.Context, db *sql.DB, cursorJSON json.RawMessage) (Result, error) {
	var cur Cursor
	if len(cursorJSON) > 0 {
		if err := json.Unmarshal(cursorJSON, &cur); err != nil {
			return Result{}, fmt.Errorf("epss: parse cursor: %w", err)
		}
	}

	// Short-circuit: skip download if today's file has already been processed.
	if cur.ScoreDate != "" {
		curDate := feed.ParseTime(cur.ScoreDate)
		if !curDate.IsZero() {
			today := time.Now().UTC().Truncate(24 * time.Hour)
			if curDate.UTC().Truncate(24 * time.Hour).Equal(today) {
				return Result{Cursor: cursorJSON}, nil
			}
		}
	}

	if err := a.rateLimiter.Wait(ctx); err != nil {
		return Result{}, fmt.Errorf("epss: rate limit: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, feedURL, nil)
	if err != nil {
		return Result{}, fmt.Errorf("epss: build request: %w", err)
	}
	resp, err := a.client.Do(req) //nolint:gosec // G704: URL is a hardcoded constant
	if err != nil {
		return Result{}, fmt.Errorf("epss: fetch: %w", err)
	}
	defer resp.Body.Close() //nolint:errcheck

	if resp.StatusCode != http.StatusOK {
		io.Copy(io.Discard, resp.Body) //nolint:errcheck,gosec // drain for connection reuse
		return Result{}, fmt.Errorf("epss: HTTP %d", resp.StatusCode)
	}

	// Read the whole compressed file before applying any row. The feed client's
	// timeout covers reading the body, so applying rows while the body streams
	// in would let a slow apply fail the download partway through the file.
	const maxEPSSSize = 50 << 20 // 50 MB (compressed stream limit)
	compressed, err := io.ReadAll(feed.LimitBody(resp.Body, maxEPSSSize))
	if err != nil {
		return Result{}, fmt.Errorf("epss: download: %w", err)
	}
	gz, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return Result{}, fmt.Errorf("epss: gzip reader: %w", err)
	}
	defer gz.Close() //nolint:errcheck

	// bufio.Reader maintains its position within the gzip reader. We read line 1
	// (the comment) manually, then hand the same reader to csv.NewReader for the
	// remaining lines — the csv package will see line 2 onward.
	br := bufio.NewReader(gz)

	// Line 1: "#model_version:v2025.03.14,score_date:2026-02-25T12:55:00Z"
	line1, err := br.ReadString('\n')
	if err != nil && err != io.EOF {
		return Result{}, fmt.Errorf("epss: read line 1: %w", err)
	}

	newCursor, err := parseLine1(line1)
	if err != nil {
		return Result{}, fmt.Errorf("epss: parse line 1: %w", err)
	}

	// Warn when the model version changes — all ~250k scores shift together, not
	// incrementally. Analysts may want to know why alert thresholds behave differently.
	if cur.ModelVersion != "" && cur.ModelVersion != newCursor.ModelVersion {
		slog.WarnContext(ctx, "epss: model version changed; all scores have shifted non-incrementally",
			"prev_version", cur.ModelVersion,
			"new_version", newCursor.ModelVersion,
		)
	}

	asOfDate := feed.ParseTime(newCursor.ScoreDate)
	if asOfDate.IsZero() {
		return Result{}, fmt.Errorf("epss: unparseable score_date %q", feed.CutForLog(newCursor.ScoreDate))
	}

	// The csv.NewReader wraps the same bufio.Reader, now positioned at line 2.
	// Discard line 2 ("cve,epss,percentile") — it is the CSV header, not data.
	cr := csv.NewReader(br)
	cr.FieldsPerRecord = 3 // cve, epss, percentile
	cr.ReuseRecord = true  // reuses backing slice; clone fields before next Read

	if _, err := cr.Read(); err != nil {
		return Result{}, fmt.Errorf("epss: read csv header: %w", err)
	}

	var leftOut leftOutRows
	batch := make([]scoreRow, 0, a.batchSize)
	hasRows := false
	for {
		record, err := cr.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return Result{}, fmt.Errorf("epss: read csv row: %w", err)
		}
		hasRows = true

		// Clone fields before the next cr.Read() overwrites the ReuseRecord buffer.
		cveID := strings.Clone(feed.StripNullBytes(record[0]))
		if len(cveID) > maxCVEIDLength || !feed.IsCVEID(cveID) {
			leftOut.addMalformedID(ctx, cveID)
			continue
		}

		score, parseErr := strconv.ParseFloat(strings.TrimSpace(record[1]), 64)
		if parseErr != nil {
			slog.WarnContext(ctx, "epss: skip row with unparseable score",
				"cve_id", cveID,
				"score_raw", feed.CutForLog(record[1]),
			)
			if err := leftOut.add(); err != nil {
				return Result{}, err
			}
			continue
		}
		// ParseFloat accepts NaN and infinity. The API cannot marshal them to JSON,
		// and Postgres orders NaN above every number, so alert rules would match it.
		if math.IsNaN(score) || score < 0 || score > 1 {
			slog.WarnContext(ctx, "epss: skip row with score outside 0 to 1",
				"cve_id", cveID,
				"score", score,
			)
			if err := leftOut.add(); err != nil {
				return Result{}, err
			}
			continue
		}

		batch = append(batch, scoreRow{cveID: cveID, score: score})
		if len(batch) == a.batchSize {
			if err := a.applyRows(ctx, db, batch, asOfDate, &leftOut); err != nil {
				return Result{}, err
			}
			batch = batch[:0]
		}
	}
	if len(batch) > 0 {
		if err := a.applyRows(ctx, db, batch, asOfDate, &leftOut); err != nil {
			return Result{}, err
		}
	}

	if !hasRows {
		return Result{}, errors.New("epss: the file has no rows of scores")
	}
	if err := leftOut.tooMany(); err != nil {
		return Result{}, err
	}

	nextCursorJSON, err := json.Marshal(newCursor)
	if err != nil {
		return Result{}, fmt.Errorf("epss: marshal cursor: %w", err)
	}

	return Result{Cursor: nextCursorJSON, LeftOut: leftOut.count}, nil
}

// applyRows applies one batch. When the batch fails for any reason other than
// the end of ctx, its rows are applied one at a time, so a row the database
// rejects costs only that row, which leftOut counts. Returns an error when ctx has ended,
// a row fails for any other reason or leftOut has too many rows, because a returned
// cursor records the run as complete.
func (a *Adapter) applyRows(ctx context.Context, db *sql.DB, rows []scoreRow, asOfDate time.Time, leftOut *leftOutRows) error {
	err := a.applyBatchFn(ctx, db, rows, asOfDate)
	if err == nil {
		return nil
	}
	// Every remaining row would fail the same way, and returning a cursor
	// would record the run as complete with rows still unapplied.
	if ctxErr := ctx.Err(); ctxErr != nil {
		return fmt.Errorf("epss: apply interrupted at %s: %w", rows[0].cveID, ctxErr)
	}
	slog.WarnContext(ctx, "epss: batch failed; applying its rows one at a time",
		"first_cve_id", rows[0].cveID, "rows", len(rows), "error", err)

	for _, r := range rows {
		if err := a.applyRowFn(ctx, db, r.cveID, r.score, asOfDate); err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return fmt.Errorf("epss: apply interrupted at %s: %w", r.cveID, ctxErr)
			}
			if !isRowRejected(err) {
				return fmt.Errorf("epss: apply failed at %s: %w", r.cveID, err)
			}
			slog.WarnContext(ctx, "epss: skipping row with DB error",
				"cve_id", r.cveID, "error", err)
			if err := leftOut.add(); err != nil {
				return err
			}
		}
	}
	return nil
}

// leftOutRows counts the rows of one file that were left out.
type leftOutRows struct {
	count            int
	malformedIDs     int
	firstMalformedID string // cut for the log
}

// addMalformedID counts a row whose ID is not a CVE ID, and logs the first of them: a file
// can hold any number.
func (l *leftOutRows) addMalformedID(ctx context.Context, id string) {
	if l.malformedIDs == 0 {
		l.firstMalformedID = feed.CutForLog(id)
	}
	l.count++
	l.malformedIDs++
	if l.malformedIDs <= feed.MaxLeftOutRecords+1 {
		slog.WarnContext(ctx, "epss: skip row with malformed CVE ID",
			"cve_id", feed.CutForLog(id), "length", len(id))
	}
}

// add counts a row with an unusable score or one that the database refused, and returns an
// error once there are too many for the run to go on.
func (l *leftOutRows) add() error {
	l.count++
	if l.count-l.malformedIDs > feed.MaxLeftOutRecords {
		return l.tooMany()
	}
	return nil
}

// tooMany returns an error when the rows are too many for the run to succeed.
func (l *leftOutRows) tooMany() error {
	if l.count <= feed.MaxLeftOutRecords {
		return nil
	}
	detail := ""
	if l.malformedIDs > 0 {
		detail = fmt.Sprintf(" (%d with a malformed CVE ID, the first %q)", l.malformedIDs, l.firstMalformedID)
	}
	return fmt.Errorf("epss: %d rows could not be used%s, which points at a defect or a changed file format and not at the rows", l.count, detail)
}

// isRowRejected reports whether err is Postgres refusing a value in a row: SQLSTATE
// class 22 (data exception). Any other failure says nothing about the row and would
// affect the rows after it too. That includes a lost connection, a server shutting
// down, and a constraint violation: the EPSS statements always supply every column
// they write and resolve key conflicts, so a violation means the schema is wrong.
func isRowRejected(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && strings.HasPrefix(pgErr.Code, "22")
}

// applyBatch executes the two-statement EPSS pattern for a batch of rows inside
// one transaction. Both statements run unconditionally — do NOT inspect
// RowsAffected (PLAN.md §5.3).
//
// The transaction first takes the merge pipeline's advisory lock
// (merge.CVEAdvisoryKey) for every CVE in the batch, in ascending key order, as
// the search index rebuild does. This prevents the TOCTOU race where a concurrent
// CVE ingest inserts a row after Statement 1 runs but before Statement 2 can write
// to epss_staging. Merge's late-binding PK migration takes a second lock out of
// key order, so a batch can deadlock with it; Postgres then aborts one of the two
// transactions, and when it aborts the batch, applyRows applies the rows one at a
// time, holding one lock at a time.
func applyBatch(ctx context.Context, db *sql.DB, rows []scoreRow, asOfDate time.Time) error {
	cveIDs, scores := latestScores(rows)
	keys := make([]int64, len(cveIDs))
	for i, id := range cveIDs {
		keys[i] = merge.CVEAdvisoryKey(id)
	}

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin tx: %w", err)
	}
	// Rollback is a no-op after Commit; always safe to defer.
	defer func() { _ = tx.Rollback() }()

	q := generated.New(tx)

	if err := q.LockCVEAdvisoryKeys(ctx, keys); err != nil {
		return fmt.Errorf("advisory locks: %w", err)
	}

	// Statement 1: update cves.epss_score for each CVE that exists AND whose score
	// changed. IS DISTINCT FROM handles NULL-safe comparison per row.
	if err := q.UpdateCVEEPSSBatch(ctx, generated.UpdateCVEEPSSBatchParams{
		CveIds:     cveIDs,
		EpssScores: scores,
	}); err != nil {
		return fmt.Errorf("update cve epss: %w", err)
	}

	// Statement 2: stage the score of each CVE that does not yet exist in cves.
	// WHERE NOT EXISTS is evaluated DB-side within this transaction.
	if err := q.UpsertEPSSStagingBatch(ctx, generated.UpsertEPSSStagingBatchParams{
		CveIds:     cveIDs,
		EpssScores: scores,
		AsOfDate:   asOfDate,
	}); err != nil {
		return fmt.Errorf("upsert epss staging: %w", err)
	}

	return tx.Commit()
}

// latestScores returns the CVE IDs in rows, each once, paired with the last score
// rows gives each one. Applying the rows one at a time in file order ends with the
// same scores, and the batch statements need unique CVE IDs.
func latestScores(rows []scoreRow) ([]string, []float64) {
	index := make(map[string]int, len(rows))
	cveIDs := make([]string, 0, len(rows))
	scores := make([]float64, 0, len(rows))
	for _, r := range rows {
		if i, seen := index[r.cveID]; seen {
			scores[i] = r.score
			continue
		}
		index[r.cveID] = len(cveIDs)
		cveIDs = append(cveIDs, r.cveID)
		scores = append(scores, r.score)
	}
	return cveIDs, scores
}

// applyRow executes the two-statement EPSS pattern for a single CVE inside an
// advisory-locked transaction. Apply uses it for the rows of a batch that failed.
// Both statements run unconditionally — do NOT inspect RowsAffected (PLAN.md §5.3).
//
// Advisory lock key matches the merge pipeline exactly (merge.CVEAdvisoryKey),
// preventing the TOCTOU race where a concurrent CVE ingest inserts a row after
// Statement 1 runs but before Statement 2 can write to epss_staging.
func applyRow(ctx context.Context, db *sql.DB, cveID string, score float64, asOfDate time.Time) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin tx: %w", err)
	}
	// Rollback is a no-op after Commit; always safe to defer.
	defer func() { _ = tx.Rollback() }()

	// Advisory lock: same key as the merge pipeline (PLAN.md §5.3). Prevents the
	// TOCTOU race between concurrent EPSS and CVE ingest workers.
	if _, err := tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock($1)", merge.CVEAdvisoryKey(cveID)); err != nil {
		return fmt.Errorf("advisory lock: %w", err)
	}

	q := generated.New(tx)

	// Statement 1: update cves.epss_score if the CVE exists AND score changed.
	// IS DISTINCT FROM handles NULL-safe comparison; no-op when score is unchanged.
	if err := q.UpdateCVEEPSS(ctx, generated.UpdateCVEEPSSParams{
		CveID:     cveID,
		EpssScore: sql.NullFloat64{Float64: score, Valid: true},
	}); err != nil {
		return fmt.Errorf("update cve epss: %w", err)
	}

	// Statement 2: insert into epss_staging if CVE does not yet exist in cves.
	// WHERE NOT EXISTS is evaluated atomically DB-side within this transaction.
	// The ON CONFLICT guard prevents duplicate staging rows from accumulating.
	if err := q.UpsertEPSSStaging(ctx, generated.UpsertEPSSStagingParams{
		Column1: cveID,
		Column2: score,
		Column3: asOfDate,
	}); err != nil {
		return fmt.Errorf("upsert epss staging: %w", err)
	}

	return tx.Commit()
}

// parseLine1 extracts model_version and score_date from the EPSS CSV comment line.
//
// Input format: "#model_version:v2025.03.14,score_date:2026-02-25T12:55:00Z\n"
// score_date is a full RFC3339 timestamp with time component — NOT a plain date.
// SplitN(part, ":", 2) splits on the first colon only, so the colons inside the
// RFC3339 timestamp ("T12:55:00Z") are preserved in kv[1].
func parseLine1(line string) (Cursor, error) {
	line = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "#"))
	var cur Cursor
	for _, part := range strings.Split(line, ",") {
		// SplitN with n=2: splits on the first ':' only — safe for RFC3339 values.
		kv := strings.SplitN(part, ":", 2)
		if len(kv) != 2 {
			continue
		}
		switch kv[0] {
		case "model_version":
			cur.ModelVersion = strings.Clone(kv[1])
		case "score_date":
			cur.ScoreDate = strings.Clone(kv[1])
		}
	}
	if cur.ScoreDate == "" {
		return cur, fmt.Errorf("score_date not found in line 1 %q", feed.CutForLog(line))
	}
	return cur, nil
}
