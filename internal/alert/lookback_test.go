// ABOUTME: Unit tests for the dry-run look-back aggregation over post-filtered candidate rows.
// ABOUTME: Covers the window bounds, ISO week buckets, severity buckets, KEV count and samples.
package alert

import (
	"database/sql"
	"reflect"
	"slices"
	"testing"
	"time"
)

func lookbackTime(s string) time.Time {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		panic(err)
	}
	return t
}

// lookbackRow builds a candidate row. An empty published or severity string means NULL.
func lookbackRow(cveID, published, severity string, kev bool) dryRunCandidate {
	row := dryRunCandidate{cveSummary: cveSummary{CVEID: cveID}, InCISAKEV: kev}
	if published != "" {
		row.DatePublished = sql.NullTime{Time: lookbackTime(published), Valid: true}
	}
	if severity != "" {
		row.Severity = sql.NullString{String: severity, Valid: true}
	}
	return row
}

// wantWeek builds the expected count for the ISO week starting on monday (YYYY-MM-DD).
func wantWeek(monday string, count int) WeekCount {
	return WeekCount{WeekStart: lookbackTime(monday + "T00:00:00Z"), Count: count}
}

func TestLookbackSince(t *testing.T) {
	t.Parallel()
	now := lookbackTime("2026-12-10T00:00:00Z")
	got := lookbackSince(now, 90)
	want := lookbackTime("2026-09-11T00:00:00Z")
	if !got.Equal(want) {
		t.Fatalf("lookbackSince(%s, 90) = %s, want %s", now, got, want)
	}
	if got.Location() != time.UTC {
		t.Fatalf("lookbackSince location = %s, want UTC", got.Location())
	}

	// A non-UTC now yields the same instant, reported in UTC.
	nowPlus5 := now.In(time.FixedZone("UTC+5", 5*3600))
	gotPlus5 := lookbackSince(nowPlus5, 90)
	if !gotPlus5.Equal(want) || gotPlus5.Location() != time.UTC {
		t.Fatalf("lookbackSince(%s, 90) = %s, want %s in UTC", nowPlus5, gotPlus5, want)
	}

	// Fractional seconds are dropped, so the bound is the value the API reports in
	// RFC 3339 whole seconds.
	fractional := now.Add(1500 * time.Millisecond)
	gotFractional := lookbackSince(fractional, 90)
	if wantFractional := want.Add(time.Second); !gotFractional.Equal(wantFractional) {
		t.Fatalf("lookbackSince(%s, 90) = %s, want %s", fractional.Format(time.RFC3339Nano),
			gotFractional.Format(time.RFC3339Nano), wantFractional)
	}
}

func TestAggregateLookback(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		rows []dryRunCandidate
		days int
		now  string
		want LookbackCounts
	}{
		{
			name: "no rows gives zero weeks, zero buckets and empty samples",
			rows: nil,
			days: 14,
			now:  "2026-12-11T15:00:00Z", // Friday; since is Friday 2026-11-27T15:00Z
			want: LookbackCounts{
				Total:      0,
				PerWeek:    []WeekCount{wantWeek("2026-11-23", 0), wantWeek("2026-11-30", 0), wantWeek("2026-12-07", 0)},
				BySeverity: SeverityCounts{},
				InCISAKEV:  0,
				Samples:    []string{},
			},
		},
		{
			name: "window bounds: since and now inclusive, before since, after now and NULL dates excluded",
			rows: []dryRunCandidate{
				lookbackRow("CVE-2026-0001", "2026-11-27T15:00:00Z", "HIGH", true),     // exactly since
				lookbackRow("CVE-2026-0002", "2026-11-27T14:59:59Z", "CRITICAL", true), // one second before since
				lookbackRow("CVE-2026-0003", "2026-12-11T15:00:00Z", "MEDIUM", false),  // exactly now
				lookbackRow("CVE-2026-0004", "2026-12-11T15:00:01Z", "CRITICAL", true), // one second after now
				lookbackRow("CVE-2026-0005", "", "CRITICAL", true),                     // NULL date_published
				lookbackRow("CVE-2026-0006", "2027-03-01T00:00:00Z", "CRITICAL", true), // future-dated
				lookbackRow("CVE-2026-0007", "2025-11-27T15:00:00Z", "CRITICAL", true), // a year before since
				lookbackRow("CVE-2026-0008", "2026-11-23T00:00:00Z", "CRITICAL", true), // first week's Monday, before since
				lookbackRow("CVE-2026-0009", "2026-11-22T23:59:59Z", "CRITICAL", true), // Sunday before the first week
				lookbackRow("CVE-2026-0010", "2026-12-14T00:00:00Z", "CRITICAL", true), // Monday after now's week
				lookbackRow("CVE-2026-0011", "2026-12-11T14:59:59Z", "medium", false),  // just before now
				lookbackRow("CVE-2026-0012", "2026-11-27T15:00:00.5Z", "high", false),  // just after since
			},
			days: 14,
			now:  "2026-12-11T15:00:00Z",
			want: LookbackCounts{
				Total:      4,
				PerWeek:    []WeekCount{wantWeek("2026-11-23", 2), wantWeek("2026-11-30", 0), wantWeek("2026-12-07", 2)},
				BySeverity: SeverityCounts{High: 2, Medium: 2},
				InCISAKEV:  1,
				Samples:    []string{"CVE-2026-0003", "CVE-2026-0011", "CVE-2026-0012", "CVE-2026-0001"},
			},
		},
		{
			name: "ISO weeks start Monday UTC across a year boundary",
			rows: []dryRunCandidate{
				lookbackRow("CVE-2026-0001", "2026-12-27T13:00:00Z", "critical", false), // Sunday: week of Mon 12-21
				lookbackRow("CVE-2026-0002", "2026-12-28T00:00:00Z", "critical", false), // Monday 00:00: week of 12-28
				lookbackRow("CVE-2026-0003", "2026-12-31T23:59:59Z", "critical", false),
				lookbackRow("CVE-2027-0001", "2027-01-01T00:00:00Z", "critical", false),
				lookbackRow("CVE-2027-0002", "2027-01-03T23:59:59Z", "critical", false), // Sunday: still week of 12-28
				lookbackRow("CVE-2027-0003", "2027-01-04T00:00:00Z", "critical", false), // Monday: week of 01-04
				// Monday 01:00 at UTC+2 is Sunday 23:00 UTC: week of 12-28.
				lookbackRow("CVE-2027-0004", "2027-01-04T01:00:00+02:00", "critical", false),
			},
			days: 10,
			// Wednesday 12:00 UTC given at UTC+5; since is Sunday 2026-12-27T12:00Z.
			now: "2027-01-06T17:00:00+05:00",
			want: LookbackCounts{
				Total:      7,
				PerWeek:    []WeekCount{wantWeek("2026-12-21", 1), wantWeek("2026-12-28", 5), wantWeek("2027-01-04", 1)},
				BySeverity: SeverityCounts{Critical: 7},
				InCISAKEV:  0,
				Samples: []string{
					"CVE-2027-0003", "CVE-2027-0002", "CVE-2027-0004", "CVE-2027-0001",
					"CVE-2026-0003", "CVE-2026-0002", "CVE-2026-0001",
				},
			},
		},
		{
			name: "weeks with no matches are included",
			rows: []dryRunCandidate{
				lookbackRow("CVE-2026-0001", "2026-11-13T16:00:00Z", "low", false),
				lookbackRow("CVE-2026-0002", "2026-12-08T09:00:00Z", "low", true),
			},
			days: 28,
			now:  "2026-12-11T15:00:00Z", // since is Friday 2026-11-13T15:00Z
			want: LookbackCounts{
				Total: 2,
				PerWeek: []WeekCount{
					wantWeek("2026-11-09", 1), wantWeek("2026-11-16", 0), wantWeek("2026-11-23", 0),
					wantWeek("2026-11-30", 0), wantWeek("2026-12-07", 1),
				},
				BySeverity: SeverityCounts{Low: 2},
				InCISAKEV:  1,
				Samples:    []string{"CVE-2026-0002", "CVE-2026-0001"},
			},
		},
		{
			// The rule DSL compares lower(severity) with no trimming, so a padded value
			// counts as unknown here too.
			name: "severity compares case-insensitively; NULL, unrecognised and padded values are unknown",
			rows: []dryRunCandidate{
				lookbackRow("CVE-2026-0001", "2026-12-01T00:00:00Z", "CRITICAL", true),
				lookbackRow("CVE-2026-0002", "2026-12-01T00:00:00Z", "Critical", false),
				lookbackRow("CVE-2026-0003", "2026-12-01T00:00:00Z", "high", false),
				lookbackRow("CVE-2026-0004", "2026-12-01T00:00:00Z", "Medium", true),
				lookbackRow("CVE-2026-0005", "2026-12-01T00:00:00Z", " LOW ", false),
				lookbackRow("CVE-2026-0006", "2026-12-01T00:00:00Z", "None", false),
				lookbackRow("CVE-2026-0007", "2026-12-01T00:00:00Z", "moderate", false),
				lookbackRow("CVE-2026-0008", "2026-12-01T00:00:00Z", "", false), // NULL
				{
					cveSummary:    cveSummary{CVEID: "CVE-2026-0009"},
					DatePublished: sql.NullTime{Time: lookbackTime("2026-12-01T00:00:00Z"), Valid: true},
					Severity:      sql.NullString{String: "", Valid: true}, // empty, not NULL
				},
				lookbackRow("CVE-2026-0010", "2026-12-01T00:00:00Z", "Low", false),
			},
			days: 14,
			now:  "2026-12-11T15:00:00Z",
			want: LookbackCounts{
				Total:      10,
				PerWeek:    []WeekCount{wantWeek("2026-11-23", 0), wantWeek("2026-11-30", 10), wantWeek("2026-12-07", 0)},
				BySeverity: SeverityCounts{Critical: 2, High: 1, Medium: 1, Low: 1, None: 1, Unknown: 4},
				InCISAKEV:  2,
				Samples: []string{
					"CVE-2026-0010", "CVE-2026-0009", "CVE-2026-0008", "CVE-2026-0007", "CVE-2026-0006",
					"CVE-2026-0005", "CVE-2026-0004", "CVE-2026-0003", "CVE-2026-0002", "CVE-2026-0001",
				},
			},
		},
		{
			name: "samples are the 10 newest by date_published, ties broken by cve_id descending",
			rows: []dryRunCandidate{
				lookbackRow("CVE-2026-0300", "2026-12-02T00:00:00Z", "", false),
				lookbackRow("CVE-2026-1000", "2026-12-10T00:00:00Z", "", false),
				lookbackRow("CVE-2026-9999", "", "", false), // NULL date: never sampled
				lookbackRow("CVE-2026-0999", "2026-12-10T00:00:00Z", "", false),
				lookbackRow("CVE-2026-0500", "2026-12-09T00:00:00Z", "", false),
				lookbackRow("CVE-2026-0100", "2026-12-04T00:00:00Z", "", false),
				lookbackRow("CVE-2026-1001", "2026-12-10T00:00:00Z", "", false),
				lookbackRow("CVE-2026-0600", "2026-12-08T00:00:00Z", "", false),
				lookbackRow("CVE-2026-9998", "2026-12-12T00:00:00Z", "", false), // after now: never sampled
				lookbackRow("CVE-2026-0200", "2026-12-03T00:00:00Z", "", false),
				lookbackRow("CVE-2026-2000", "2026-12-11T10:00:00Z", "", false),
				lookbackRow("CVE-2026-0800", "2026-12-06T00:00:00Z", "", false),
				lookbackRow("CVE-2026-0700", "2026-12-07T00:00:00Z", "", false),
				lookbackRow("CVE-2026-0900", "2026-12-05T00:00:00Z", "", false),
			},
			days: 14,
			now:  "2026-12-11T15:00:00Z",
			want: LookbackCounts{
				Total:      12,
				PerWeek:    []WeekCount{wantWeek("2026-11-23", 0), wantWeek("2026-11-30", 5), wantWeek("2026-12-07", 7)},
				BySeverity: SeverityCounts{Unknown: 12},
				InCISAKEV:  0,
				Samples: []string{
					"CVE-2026-2000", "CVE-2026-1001", "CVE-2026-1000", "CVE-2026-0999", "CVE-2026-0500",
					"CVE-2026-0600", "CVE-2026-0700", "CVE-2026-0800", "CVE-2026-0900", "CVE-2026-0100",
				},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			now := lookbackTime(tc.now)
			since := lookbackSince(now, tc.days)
			input := slices.Clone(tc.rows)

			got := aggregateLookback(tc.rows, tc.days, now)

			if got == nil {
				t.Fatal("aggregateLookback returned nil")
			}
			if got.Days != tc.days {
				t.Errorf("Days = %d, want %d", got.Days, tc.days)
			}
			if !got.Since.Equal(since) || got.Since.Location() != time.UTC {
				t.Errorf("Since = %s, want %s in UTC", got.Since, since)
			}
			if got.Basis != LookbackBasis {
				t.Errorf("Basis = %q, want %q", got.Basis, LookbackBasis)
			}
			if got.Partial {
				t.Error("Partial = true, want false")
			}
			if got.Counts == nil {
				t.Fatal("Counts = nil, want counts")
			}
			if got.Counts.Samples == nil {
				t.Error("Samples = nil, want a non-nil slice")
			}
			if !reflect.DeepEqual(*got.Counts, tc.want) {
				t.Errorf("Counts =\n  %+v\nwant\n  %+v", *got.Counts, tc.want)
			}
			if !reflect.DeepEqual(tc.rows, input) {
				t.Error("aggregateLookback reordered or changed its input rows")
			}
		})
	}
}

// TestAggregateLookback_ReversedWindow checks a negative days, whose window starts
// after now, counts nothing instead of panicking.
func TestAggregateLookback_ReversedWindow(t *testing.T) {
	t.Parallel()
	now := lookbackTime("2026-12-11T15:00:00Z")
	rows := []dryRunCandidate{
		lookbackRow("CVE-2026-0001", "2026-12-11T15:00:00Z", "high", true),
		lookbackRow("CVE-2026-0002", "2026-12-20T00:00:00Z", "high", true),
	}

	got := aggregateLookback(rows, -14, now)

	want := LookbackCounts{PerWeek: []WeekCount{}, Samples: []string{}}
	if got == nil || got.Counts == nil || !reflect.DeepEqual(*got.Counts, want) {
		t.Fatalf("aggregateLookback with days -14 = %+v, want counts %+v", got, want)
	}
}

func TestLookbackBasis(t *testing.T) {
	t.Parallel()
	if LookbackBasis != "current_data_published_in_window" {
		t.Fatalf("LookbackBasis = %q, want %q", LookbackBasis, "current_data_published_in_window")
	}
}
