// ABOUTME: Tests EPSS files with rows that cannot be used, against a real database.
// ABOUTME: Covers the count Apply returns, the limit above which it fails, and what it logs.
package epss_test

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/scarson/cvert-ops/internal/feed"
	"github.com/scarson/cvert-ops/internal/feed/epss"
	"github.com/scarson/cvert-ops/internal/testutil"
)

func TestApply_LimitOfRowsLeftOut(t *testing.T) {
	// Not parallel: CaptureWarnings replaces the default logger.
	longScore := strings.Repeat("9.", 5000)
	kinds := map[string]func(i int) string{
		"no ID":            func(int) string { return ",0.5,0.9" },
		"malformed ID":     func(i int) string { return fmt.Sprintf("CVE-2024-X%d,0.5,0.9", i) },
		"unreadable score": func(i int) string { return fmt.Sprintf("CVE-2024-20%02d,%s,0.9", i, longScore) },
		"score over 1":     func(i int) string { return fmt.Sprintf("CVE-2024-20%02d,1.5,0.9", i) },
		// The database refuses these, through the trigger below.
		"refused row": func(i int) string { return fmt.Sprintf("CVE-2024-66%02d,0.5,0.9", i) },
	}
	db := testutil.NewTestDB(t)
	if _, err := db.DB().ExecContext(context.Background(), `
		CREATE FUNCTION refuse_row() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN RAISE EXCEPTION 'refused' USING ERRCODE = '22P02'; END $$;
		CREATE TRIGGER refuse_row BEFORE INSERT ON epss_staging FOR EACH ROW WHEN (NEW.cve_id LIKE 'CVE-2024-66%') EXECUTE FUNCTION refuse_row()`); err != nil {
		t.Fatalf("create trigger: %v", err)
	}
	for name, badRow := range kinds {
		for _, bad := range []int{feed.MaxLeftOutRecords, feed.MaxLeftOutRecords + 1} {
			t.Run(fmt.Sprintf("%s, %d of them", name, bad), func(t *testing.T) {
				warnings := epss.CaptureWarnings(t)
				rows := []string{"CVE-2024-1001,0.5,0.9"}
				for i := range bad {
					rows = append(rows, badRow(i))
				}
				result, err := fileAdapter(t, rows...).Apply(context.Background(), db.DB(), nil)
				if bad > feed.MaxLeftOutRecords {
					if err == nil || result.Cursor != nil {
						t.Errorf("Apply = cursor %s, error %v; want a failure without a cursor", result.Cursor, err)
					}
				} else if err != nil || result.LeftOut != bad || result.Cursor == nil {
					t.Errorf("Apply = %d rows left out, cursor %s, error %v; want %d and a cursor", result.LeftOut, result.Cursor, err, bad)
				}
				if strings.Contains(warnings.String(), longScore[:100]) {
					t.Error("a warning quotes the whole score")
				}
			})
		}
	}
}

// A malformed ID says nothing about the rows after it, so their scores are applied, and the
// run fails at its end. IDs of a form that this program does not know, however many, must
// not leave every other CVE with an old score.
func TestApply_ManyMalformedIDs(t *testing.T) {
	warnings := epss.CaptureWarnings(t)
	db := testutil.NewTestDB(t)
	var rows []string
	for i := range 700 {
		rows = append(rows, fmt.Sprintf("CVE-2024-X%d,0.5,0.9", i), fmt.Sprintf("CVE-2024-%04d,0.5,0.9", i))
	}
	result, err := fileAdapter(t, rows...).Apply(context.Background(), db.DB(), nil)
	if err == nil || !strings.Contains(err.Error(), "700 rows could not be used") || !strings.Contains(err.Error(), "CVE-2024-X0") {
		t.Errorf("Apply error = %v, want one with the number of rows and the first ID", err)
	}
	if result.Cursor != nil {
		t.Errorf("Apply returned cursor %s, want none", result.Cursor)
	}
	var staged int
	if err := db.DB().QueryRowContext(context.Background(), "SELECT count(*) FROM epss_staging").Scan(&staged); err != nil || staged != 700 {
		t.Errorf("%d scores applied, error %v; want all 700 usable ones", staged, err)
	}
	if n := strings.Count(warnings.String(), "level=WARN"); n != feed.MaxLeftOutRecords+1 {
		t.Errorf("%d warnings, want %d", n, feed.MaxLeftOutRecords+1)
	}
}

// Many unusable scores mean that the file states its scores in another way, so the ones that
// still look usable are not applied.
func TestApply_ManyUnusableScoresStopTheRun(t *testing.T) {
	epss.CaptureWarnings(t)
	db := testutil.NewTestDB(t)
	rows := []string{"no-cve,0.5,0.9", "no-cve,0.5,0.9"}
	for i := range feed.MaxLeftOutRecords + 1 {
		rows = append(rows, fmt.Sprintf("CVE-2024-20%02d,45.1,0.9", i))
	}
	_, err := fileAdapter(t, append(rows, "CVE-2024-1001,0.5,0.9")...).Apply(context.Background(), db.DB(), nil)
	if err == nil || !strings.Contains(err.Error(), "13 rows could not be used (2 with a malformed CVE ID") {
		t.Errorf("Apply error = %v, want one that counts both kinds", err)
	}
	var staged int
	if err := db.DB().QueryRowContext(context.Background(), "SELECT count(*) FROM epss_staging").Scan(&staged); err != nil || staged != 0 {
		t.Errorf("%d scores applied, error %v; want none", staged, err)
	}
}

// Rows of different kinds count together.
func TestApply_CountsEveryKindOfRowLeftOut(t *testing.T) {
	warnings := epss.CaptureWarnings(t)
	db := testutil.NewTestDB(t)
	result, err := fileAdapter(t, "not-a-cve,0.5,0.9", "CVE-2024-1001,high,0.9", "CVE-2024-1002,-1,0.9", "CVE-2024-1003,0.5,0.9").
		Apply(context.Background(), db.DB(), nil)
	if err != nil || result.LeftOut != 3 {
		t.Errorf("Apply = %d rows left out, error %v; want 3", result.LeftOut, err)
	}
	if n := strings.Count(warnings.String(), "level=WARN"); n != 3 {
		t.Errorf("%d warnings, want 3: %s", n, warnings)
	}
}
