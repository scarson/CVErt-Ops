// ABOUTME: Tests which merge failures count as the record's own, with errors that PostgreSQL itself raises.
// ABOUTME: Checks that a refused record leaves no rows, no locks and a usable connection behind.
package merge_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"

	"github.com/scarson/cvert-ops/internal/feed"
	"github.com/scarson/cvert-ops/internal/merge"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// oneConnection is a merge store whose pool holds a single connection, so that every
// statement after a refused merge runs on the connection the merge used.
type oneConnection struct{ db *sql.DB }

func (s oneConnection) DB() *sql.DB { return s.db }

// newOneConnection connects to tdb with the given session parameters.
func newOneConnection(t *testing.T, tdb *testutil.TestDB, params map[string]string) oneConnection {
	t.Helper()
	cfg, err := pgx.ParseConfig(tdb.URL)
	if err != nil {
		t.Fatalf("parse database URL: %v", err)
	}
	for name, value := range params {
		cfg.RuntimeParams[name] = value
	}
	db := stdlib.OpenDB(*cfg)
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = db.Close() })
	return oneConnection{db: db}
}

// corpusRows counts the rows of every table a merge writes.
func corpusRows(t *testing.T, tdb *testutil.TestDB) string {
	t.Helper()
	var counts []string
	for _, table := range []string{
		"cves", "cve_sources", "cve_raw_payloads", "cve_references", "cve_affected_packages", "cve_affected_cpes",
		"cve_cpe_matches", "cve_cna_affected", "cve_fix_first_seen", "cve_vendor_enrichment", "cve_search_index", "epss_staging",
	} {
		var n int
		if err := tdb.DB().QueryRowContext(context.Background(), "SELECT count(*) FROM "+table).Scan(&n); err != nil {
			t.Fatalf("count %s: %v", table, err)
		}
		counts = append(counts, fmt.Sprintf("%s=%d", table, n))
	}
	return strings.Join(counts, " ")
}

// sqlstate returns the SQLSTATE of the PostgreSQL error in err, or "" when it has none.
func sqlstate(err error) string {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return pgErr.Code
	}
	return ""
}

// A record that cannot be stored because of its own data gives a RefusedError. Its merge
// leaves nothing behind: no row, no advisory lock, and a connection the next merge can use.
func TestIngest_RecordRefusedForItsOwnData(t *testing.T) {
	t.Parallel()
	tdb := testutil.NewTestDB(t)
	ctx := context.Background()
	s := newOneConnection(t, tdb, nil)

	// The merge bounds every value the schema's indexes hold, so an index over unbounded
	// text stands in for one that is not bounded.
	if _, err := tdb.DB().ExecContext(ctx, "CREATE INDEX refuses_long_urls ON cve_references (url)"); err != nil {
		t.Fatalf("create index: %v", err)
	}

	recordText := "text-of-the-record"
	nan := math.NaN()
	farFuture := time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)
	invalidUTF8 := recordText + "\xff"
	longURL := []feed.ReferenceEntry{{URL: "https://example.com/" + testutil.RandomText(t, 8000, 'a', 26)}}
	desc := "Stored before the refused record"
	mustIngest(t, tdb, feed.CanonicalPatch{CVEID: "CVE-2026-30300", SourceID: "GHSA-stored", DescriptionPrimary: &desc}, "ghsa")
	before := corpusRows(t, tdb)

	for _, tc := range []struct {
		name     string
		patch    feed.CanonicalPatch
		source   string
		wantCode string // SQLSTATE, empty for an error of the merge's own
		wantText string
	}{
		{
			name:     "text with a null character",
			patch:    feed.CanonicalPatch{CVEID: "CVE-2026-30301", SourceID: "OSV-\x00"},
			source:   "osv",
			wantCode: "22021",
			wantText: "merge: find CVE by source ID: SQLSTATE 22021",
		},
		{
			name: "text that is not UTF-8, refused after the other rows were written",
			patch: feed.CanonicalPatch{
				CVEID: "CVE-2026-30302", DescriptionPrimary: &recordText,
				RawPayload:       json.RawMessage(`{"a":1}`),
				References:       []feed.ReferenceEntry{{URL: "https://example.com/a"}},
				VendorEnrichment: &feed.VendorEnrichment{VendorSeverity: &invalidUTF8, Data: json.RawMessage(`{}`)},
			},
			source:   "redhat",
			wantCode: "22021",
			wantText: "merge: upsert vendor enrichment: SQLSTATE 22021",
		},
		{
			name:     "value over a program limit",
			patch:    feed.CanonicalPatch{CVEID: "CVE-2026-30303", References: longURL},
			source:   "nvd",
			wantCode: "54000",
			wantText: `for index "refuses_long_urls"`,
		},
		{
			name:     "advisory that moves to another CVE",
			patch:    feed.CanonicalPatch{CVEID: "CVE-2026-30305", SourceID: "GHSA-stored", References: longURL},
			source:   "ghsa",
			wantCode: "54000",
			wantText: "merge: insert reference: SQLSTATE 54000",
		},
		{
			name:     "score that JSON cannot hold",
			patch:    feed.CanonicalPatch{CVEID: "CVE-2026-30306", CVSSv3Score: &nan},
			source:   "nvd",
			wantText: "merge: marshal patch: json: unsupported value: NaN",
		},
		{
			name:     "date that JSON cannot hold",
			patch:    feed.CanonicalPatch{CVEID: "CVE-2026-30307", DateModified: &farFuture},
			source:   "nvd",
			wantText: "merge: marshal patch: ",
		},
		{
			name: "number that jsonb cannot hold",
			patch: feed.CanonicalPatch{
				CVEID: "CVE-2026-30308", VendorEnrichment: &feed.VendorEnrichment{Data: json.RawMessage(`{"score":1e200000}`)},
			},
			source:   "redhat",
			wantText: "holds a number Postgres cannot store",
		},
		{
			name:     "ID too long to index",
			patch:    feed.CanonicalPatch{CVEID: "CVE-2026-30309", SourceID: strings.Repeat("a", 513)},
			source:   "osv",
			wantText: "merge: source ID too long to index: 513 bytes, limit 512",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := merge.Ingest(ctx, s, tc.patch, tc.source)
			var refused *merge.RefusedError
			if !errors.As(err, &refused) {
				t.Fatalf("Ingest = %v, want a RefusedError", err)
			}
			if code := sqlstate(err); code != tc.wantCode {
				t.Errorf("Ingest = %v with SQLSTATE %q, want %q", err, code, tc.wantCode)
			}
			if !strings.Contains(err.Error(), tc.wantText) {
				t.Errorf("error %q does not contain %q", err, tc.wantText)
			}
			if strings.Contains(err.Error(), recordText) {
				t.Errorf("error %q quotes the record's text", err)
			}

			if after := corpusRows(t, tdb); after != before {
				t.Errorf("rows after the refused merge:\n got  %s\n want %s", after, before)
			}
			var locks, openTx int
			if err := tdb.DB().QueryRowContext(ctx, `SELECT
				(SELECT count(*) FROM pg_locks WHERE locktype = 'advisory'
				    AND database = (SELECT oid FROM pg_database WHERE datname = current_database())),
				(SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND state LIKE 'idle in transaction%')`,
			).Scan(&locks, &openTx); err != nil {
				t.Fatalf("read locks: %v", err)
			}
			if locks != 0 || openTx != 0 {
				t.Errorf("%d advisory locks and %d open transactions after the refused merge, want none", locks, openTx)
			}
		})
	}

	// The same connection merges the next record, and the advisory that did not move is
	// still under its first CVE.
	if err := merge.Ingest(ctx, s, feed.CanonicalPatch{CVEID: "CVE-2026-30310", DescriptionPrimary: &desc}, "nvd"); err != nil {
		t.Errorf("Ingest after the refused records: %v", err)
	}
	var cveID string
	if err := tdb.DB().QueryRowContext(ctx, "SELECT cve_id FROM cve_sources WHERE source_id = 'GHSA-stored'").Scan(&cveID); err != nil || cveID != "CVE-2026-30300" {
		t.Errorf("GHSA-stored is under %q, %v; want CVE-2026-30300", cveID, err)
	}
}

// How deep JSON may nest depends on the server's stack.
func TestIngest_JSONNestedTooDeep(t *testing.T) {
	t.Parallel()
	s := newOneConnection(t, testutil.NewTestDB(t), map[string]string{"max_stack_depth": "100kB"})
	err := merge.Ingest(t.Context(), s, feed.CanonicalPatch{
		CVEID: "CVE-2026-30311", RawPayload: json.RawMessage(strings.Repeat("[", 5000) + strings.Repeat("]", 5000)),
	}, "nvd")
	refused := new(merge.RefusedError)
	if !errors.As(err, &refused) || sqlstate(err) != "54001" {
		t.Errorf("Ingest = %v, want a refusal with SQLSTATE 54001", err)
	}
}

// A failure that says nothing about the record is not a refusal: another attempt can store
// the record, or every record fails until someone repairs the database.
func TestIngest_FailureThatIsNotTheRecords(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	patch := feed.CanonicalPatch{CVEID: "CVE-2026-30320", SourceID: "OSV-1"}

	check := func(t *testing.T, err error, wantCode string) {
		t.Helper()
		var refused *merge.RefusedError
		if err == nil || errors.As(err, &refused) {
			t.Fatalf("Ingest = %v, want a failure that is not a RefusedError", err)
		}
		if code := sqlstate(err); wantCode != "" && code != wantCode {
			t.Errorf("Ingest = %v with SQLSTATE %q, want %q", err, code, wantCode)
		}
	}
	// blocked holds the CVE's merge lock in another transaction until the test ends.
	blocked := func(t *testing.T, tdb *testutil.TestDB) {
		t.Helper()
		tx, err := tdb.DB().BeginTx(ctx, nil)
		if err != nil {
			t.Fatalf("begin: %v", err)
		}
		t.Cleanup(func() { _ = tx.Rollback() })
		if _, err := tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock($1)", merge.CVEAdvisoryKey(patch.CVEID)); err != nil {
			t.Fatalf("take the CVE's lock: %v", err)
		}
	}

	t.Run("statement timeout", func(t *testing.T) {
		t.Parallel()
		tdb := testutil.NewTestDB(t)
		blocked(t, tdb)
		check(t, merge.Ingest(ctx, newOneConnection(t, tdb, map[string]string{"statement_timeout": "200"}), patch, "osv"), "57014")
	})
	t.Run("lock timeout", func(t *testing.T) {
		t.Parallel()
		tdb := testutil.NewTestDB(t)
		blocked(t, tdb)
		check(t, merge.Ingest(ctx, newOneConnection(t, tdb, map[string]string{"lock_timeout": "200"}), patch, "osv"), "55P03")
	})
	t.Run("job context ends", func(t *testing.T) {
		t.Parallel()
		tdb := testutil.NewTestDB(t)
		blocked(t, tdb)
		s := newOneConnection(t, tdb, nil)
		jobCtx, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
		defer cancel()
		err := merge.Ingest(jobCtx, s, patch, "osv")
		check(t, err, "")
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("Ingest = %v, want the context's error", err)
		}
	})
	t.Run("connection lost", func(t *testing.T) {
		t.Parallel()
		tdb := testutil.NewTestDB(t)
		// The merge's insert ends its own server process.
		if _, err := tdb.DB().ExecContext(ctx, `
			CREATE FUNCTION end_session() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN PERFORM pg_terminate_backend(pg_backend_pid()); RETURN NEW; END $$;
			CREATE TRIGGER end_session BEFORE INSERT ON cve_search_index FOR EACH ROW EXECUTE FUNCTION end_session()`); err != nil {
			t.Fatalf("create trigger: %v", err)
		}
		check(t, merge.Ingest(ctx, newOneConnection(t, tdb, nil), patch, "osv"), "57P01")
	})
	t.Run("read-only server", func(t *testing.T) {
		t.Parallel()
		tdb := testutil.NewTestDB(t)
		check(t, merge.Ingest(ctx, newOneConnection(t, tdb, map[string]string{"default_transaction_read_only": "on"}), patch, "osv"), "25006")
	})
	for _, tc := range []struct{ name, ddl, code string }{
		{"missing table", "DROP TABLE cve_affected_cpes", "42P01"},
		{"missing column", "ALTER TABLE cves DROP COLUMN kev_due_date", "42703"},
		{"unique key over other rows", "CREATE UNIQUE INDEX one_row_per_source ON cve_sources (source_name)", "23505"},
		// No constraint judges a value that a feed sends, so these mean that the schema and
		// the code do not belong together.
		{"column the merge does not fill", "ALTER TABLE cves ADD COLUMN added text; ALTER TABLE cves ADD CONSTRAINT added_set CHECK (added IS NOT NULL) NOT VALID", "23514"},
		{"required column the merge does not fill", "ALTER TABLE cve_search_index ADD COLUMN added text; UPDATE cve_search_index SET added = ''; ALTER TABLE cve_search_index ALTER COLUMN added SET NOT NULL", "23502"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tdb := testutil.NewTestDB(t)
			mustIngest(t, tdb, feed.CanonicalPatch{CVEID: "CVE-2026-30321", SourceID: "OSV-2"}, "osv")
			if _, err := tdb.DB().ExecContext(ctx, tc.ddl); err != nil {
				t.Fatalf("%s: %v", tc.ddl, err)
			}
			check(t, merge.Ingest(ctx, newOneConnection(t, tdb, nil), patch, "osv"), tc.code)
		})
	}
	// These conditions cannot be brought about safely in the container the package shares,
	// so a trigger raises them: the error still comes from the server, over the connection.
	t.Run("raised by the server", func(t *testing.T) {
		t.Parallel()
		tdb := testutil.NewTestDB(t)
		s := newOneConnection(t, tdb, nil)
		for _, code := range []string{
			"22004", "22012", "22023", "22P03", // a null argument, division by zero, an invalid parameter, binary data of the wrong type
			"23503",          // foreign key, which depends on another row
			"25P02",          // a statement after one that failed
			"40001", "40P01", // serialization failure, deadlock
			"42501",                   // permission denied
			"53100", "53200", "53300", // disk full, out of memory, too many connections
			"54011", "54023", // too many columns, too many arguments
			"57P03",                   // still starting
			"58030", "XX000", "XX001", // I/O error, internal error, corrupted data
		} {
			if _, err := tdb.DB().ExecContext(ctx, `
				CREATE OR REPLACE FUNCTION fail_insert() RETURNS trigger LANGUAGE plpgsql AS $$
				BEGIN RAISE EXCEPTION 'raised by a test' USING ERRCODE = '`+code+`'; END $$;
				CREATE OR REPLACE TRIGGER fail_insert BEFORE INSERT ON cve_search_index FOR EACH ROW EXECUTE FUNCTION fail_insert()`); err != nil {
				t.Fatalf("create trigger for %s: %v", code, err)
			}
			check(t, merge.Ingest(ctx, s, patch, "osv"), code)
		}
	})
}

// PostgreSQL quotes the value in the message of some data exceptions. The refusal's text,
// which goes to the log and to the feed's last error, does not repeat it.
func TestIngest_RefusalDoesNotQuoteTheRecord(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	if _, err := s.DB().ExecContext(t.Context(), `
		CREATE FUNCTION description_as_number() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN PERFORM NEW.description_primary::integer; RETURN NEW; END $$;
		CREATE TRIGGER description_as_number BEFORE INSERT ON cves FOR EACH ROW EXECUTE FUNCTION description_as_number()`); err != nil {
		t.Fatalf("create trigger: %v", err)
	}
	desc := "text of the record"
	err := merge.Ingest(t.Context(), s.Store, feed.CanonicalPatch{CVEID: "CVE-2026-0001", DescriptionPrimary: &desc}, "nvd")
	refused := new(merge.RefusedError)
	if !errors.As(err, &refused) {
		t.Fatalf("Ingest = %v, want a refusal", err)
	}
	if !strings.Contains(refused.Unwrap().Error(), desc) {
		t.Fatalf("the cause %q does not quote the record, so this test shows nothing", refused.Unwrap())
	}
	if text := refused.Error(); strings.Contains(text, desc) || !strings.HasSuffix(text, "SQLSTATE 22P02") {
		t.Errorf("refusal %q, want the SQLSTATE without the record's text", text)
	}
}
