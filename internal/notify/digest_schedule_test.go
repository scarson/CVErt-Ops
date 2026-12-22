// ABOUTME: Tests of the digest schedule: next runs across clock changes, missed runs and invalid schedules.
// ABOUTME: Pure function tests, no database. Instants are in UTC.
package notify

import (
	"database/sql"
	"strings"
	"testing"
	"time"

	"github.com/scarson/cvert-ops/internal/store"
)

// mustParseUTC parses an RFC 3339 instant or fatals the test.
func mustParseUTC(t *testing.T, s string) time.Time {
	t.Helper()
	parsed, err := time.Parse(time.RFC3339, s)
	if err != nil {
		t.Fatalf("parse %q: %v", s, err)
	}
	return parsed
}

func TestDigestSchedule_NextAfter(t *testing.T) {
	t.Parallel()
	daily := func(at, tz string) DigestSchedule {
		return DigestSchedule{Frequency: DigestDaily, TimeOfDay: at, Timezone: tz}
	}
	weekly := func(weekday, at, tz string) DigestSchedule {
		return DigestSchedule{Frequency: DigestWeekly, Weekday: weekday, TimeOfDay: at, Timezone: tz}
	}
	const newYork, havana = "America/New_York", "America/Havana"
	cases := []struct {
		name     string
		schedule DigestSchedule
		after    string
		want     string
	}{
		{"daily, regular day", daily("14:00:00", "UTC"), "2025-06-15T14:00:00Z", "2025-06-16T14:00:00Z"},
		{"daily, later today", daily("14:00", "UTC"), "2025-06-15T13:59:59Z", "2025-06-15T14:00:00Z"},
		{"daily, seconds", daily("14:00:30", "UTC"), "2025-06-15T14:00:00Z", "2025-06-15T14:00:30Z"},
		{"daily, exactly on the slot", daily("09:00", "UTC"), "2026-12-22T09:00:00Z", "2026-12-23T09:00:00Z"},
		{"daily, days late", daily("10:00", "UTC"), "2025-01-04T12:00:00Z", "2025-01-05T10:00:00Z"},
		{"daily, clocks go forward", daily("14:00", newYork), "2025-03-08T19:00:00Z", "2025-03-09T18:00:00Z"},
		{"daily, clocks go back", daily("14:00", newYork), "2025-11-01T18:00:00Z", "2025-11-02T19:00:00Z"},
		{"daily, to a skipped time", daily("02:30", newYork), "2026-03-07T07:30:00Z", "2026-03-08T06:30:00Z"},
		{"daily, from a skipped time", daily("02:30", newYork), "2026-03-08T06:30:00Z", "2026-03-09T06:30:00Z"},
		{"daily, to a repeated time", daily("01:30", newYork), "2026-10-31T05:30:00Z", "2026-11-01T05:30:00Z"},
		{"daily, from a repeated time", daily("01:30", newYork), "2026-11-01T05:30:00Z", "2026-11-02T06:30:00Z"},
		{"daily, between the two readings of a repeated time", daily("01:30", newYork), "2026-11-01T06:00:00Z", "2026-11-02T06:30:00Z"},
		{"daily, to a skipped time, clocks two hours forward", daily("01:30", "Antarctica/Troll"), "2026-03-28T01:30:00Z", "2026-03-29T01:30:00Z"},
		{"daily, from a skipped time, clocks two hours forward", daily("01:30", "Antarctica/Troll"), "2026-03-29T01:30:00Z", "2026-03-29T23:30:00Z"},
		{"daily, over a skipped date", daily("09:00", "Pacific/Apia"), "2011-12-29T19:00:00Z", "2011-12-30T19:00:00Z"},
		{"weekly, to a skipped date", weekly("friday", "09:00", "Pacific/Apia"), "2011-12-24T00:00:00Z", "2011-12-29T19:00:00Z"},
		{"weekly, from a skipped date", weekly("friday", "09:00", "Pacific/Apia"), "2011-12-29T19:00:00Z", "2012-01-05T19:00:00Z"},
		{"daily, over the year's end", daily("00:00", "Asia/Kathmandu"), "2026-12-31T18:14:59Z", "2026-12-31T18:15:00Z"},
		{"weekly, over the year's end", weekly("friday", "00:15", "Pacific/Chatham"), "2026-12-25T00:00:00Z", "2026-12-31T10:30:00Z"},
		{"weekly, clocks go forward", weekly("monday", "09:00", newYork), "2026-03-02T14:00:00Z", "2026-03-09T13:00:00Z"},
		{"weekly, to a skipped time moved to the day before", weekly("sunday", "00:30", havana), "2026-03-02T12:00:00Z", "2026-03-08T04:30:00Z"},
		{"weekly, from a skipped time moved to the day before", weekly("sunday", "00:30", havana), "2026-03-08T04:30:00Z", "2026-03-15T04:30:00Z"},
		{"weekly, weekday of the time zone", weekly("monday", "09:00", "Asia/Tokyo"), "2026-12-20T23:59:59Z", "2026-12-21T00:00:00Z"},
		{"weekly, weekday that is the day before in UTC", weekly("monday", "08:00", "Asia/Tokyo"), "2026-12-20T12:00:00Z", "2026-12-20T23:00:00Z"},
		{"weekly, exactly on the slot", weekly("monday", "09:00", "UTC"), "2026-12-21T09:00:00Z", "2026-12-28T09:00:00Z"},
		{"weekly, weeks late", weekly("monday", "09:00", "UTC"), "2026-12-22T12:00:00Z", "2026-12-28T09:00:00Z"},
		{"weekly, later today", weekly("tuesday", "13:00", "UTC"), "2026-12-22T12:00:00Z", "2026-12-22T13:00:00Z"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := tc.schedule.NextAfter(mustParseUTC(t, tc.after))
			if err != nil {
				t.Fatalf("NextAfter: %v", err)
			}
			if want := mustParseUTC(t, tc.want); !got.Equal(want) {
				t.Errorf("NextAfter(%s) = %s, want %s", tc.after, got.Format(time.RFC3339), tc.want)
			}
			if got.Location() != time.UTC {
				t.Errorf("NextAfter location = %v, want UTC", got.Location())
			}
		})
	}
}

func TestValidDigestTimezone(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]bool{
		"UTC":                            true,
		"America/New_York":               true,
		"America/Argentina/Buenos_Aires": true,
		"Asia/Calcutta":                  true, // an alias of Asia/Kolkata
		"US/Eastern":                     true,
		"Etc/GMT+5":                      true,
		"EST5EDT":                        true,
		"":                               false,
		" ":                              false,
		" UTC":                           false,
		"utc":                            false,
		"Local":                          false,
		"localtime":                      false,
		"posixrules":                     false,
		"Factory":                        false,
		"posix/UTC":                      false,
		"right/America/New_York":         false,
		"./UTC":                          false,
		"/UTC":                           false,
		"America//New_York":              false,
		"America/./New_York":             false,
		"America/New_York/":              false,
		"America/../UTC":                 false,
		"America":                        false,
		"Etc/Unknown":                    false,
		"+05:30":                         false,
	} {
		if got := ValidDigestTimezone(name); got != want {
			t.Errorf("ValidDigestTimezone(%q) = %v, want %v", name, got, want)
		}
	}
}

func TestDigestSchedule_NextAfter_Invalid(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name     string
		schedule DigestSchedule
		wantErr  string
	}{
		{"unknown time zone", DigestSchedule{Frequency: DigestDaily, TimeOfDay: "09:00", Timezone: "Invalid/Timezone"}, `invalid timezone "Invalid/Timezone"`},
		{"time that does not parse", DigestSchedule{Frequency: DigestDaily, TimeOfDay: "bad-time", Timezone: "UTC"}, `scheduled_time must be HH:MM or HH:MM:SS, got "bad-time"`},
		{"unknown frequency", DigestSchedule{Frequency: "monthly", TimeOfDay: "09:00", Timezone: "UTC"}, `invalid frequency "monthly"`},
		{"no frequency", DigestSchedule{TimeOfDay: "09:00", Timezone: "UTC"}, `invalid frequency ""`},
		{"weekly without a weekday", DigestSchedule{Frequency: DigestWeekly, TimeOfDay: "09:00", Timezone: "UTC"}, `invalid weekday ""`},
		{"weekday in another case", DigestSchedule{Frequency: DigestWeekly, Weekday: "Monday", TimeOfDay: "09:00", Timezone: "UTC"}, `invalid weekday "Monday"`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := tc.schedule.NextAfter(time.Now())
			if err == nil {
				t.Fatalf("NextAfter = %v, want an error", got)
			}
			if !strings.HasPrefix(err.Error(), tc.wantErr) {
				t.Errorf("NextAfter error = %q, want it to start with %q", err, tc.wantErr)
			}
		})
	}
}

// wallReading returns the date and time that clocks in loc show at instant, as a UTC time,
// so that two readings can be subtracted.
func wallReading(instant time.Time, loc *time.Location) time.Time {
	local := instant.In(loc)
	return time.Date(local.Year(), local.Month(), local.Day(), local.Hour(), local.Minute(), local.Second(), 0, time.UTC)
}

// TestDigestSchedule_NextAfter_OneRunPerPeriod chains a year of runs in time zones with
// different clock changes. The k-th run belongs to the k-th scheduled date: clocks show the
// scheduled time then, unless that time does not exist on that date, and then they
// show a time at most an hour away.
func TestDigestSchedule_NextAfter_OneRunPerPeriod(t *testing.T) {
	t.Parallel()
	zones := []string{"America/New_York", "America/Havana", "Australia/Lord_Howe", "Asia/Kolkata"}
	times := []string{"00:00", "00:30", "01:30", "02:00", "02:15", "02:30", "09:00", "23:59"}
	frequencies := []struct {
		name    string
		weekday string
		days    int
		runs    int
	}{
		{DigestDaily, "", 1, 365},
		{DigestWeekly, "sunday", 7, 52},
		{DigestWeekly, "monday", 7, 52},
	}
	for _, zone := range zones {
		loc, err := time.LoadLocation(zone)
		if err != nil {
			t.Fatalf("LoadLocation(%s): %v", zone, err)
		}
		for _, at := range times {
			hour, minute, _, err := parseTimeOfDay(at)
			if err != nil {
				t.Fatalf("parseTimeOfDay(%s): %v", at, err)
			}
			for _, freq := range frequencies {
				t.Run(strings.Join([]string{zone, at, freq.name, freq.weekday}, " "), func(t *testing.T) {
					t.Parallel()
					schedule := DigestSchedule{Frequency: freq.name, Weekday: freq.weekday, TimeOfDay: at, Timezone: zone}
					// Clocks do not change in the last days of a year in these zones, so
					// the first run is at the scheduled time.
					end := time.Date(2026, 12, 31, 23, 59, 59, 0, loc)
					run, err := schedule.NextAfter(time.Date(2025, 12, 31, 23, 59, 59, 0, loc))
					if err != nil {
						t.Fatalf("first run: %v", err)
					}
					first := wallReading(run, loc)
					if first.Hour() != hour || first.Minute() != minute {
						t.Fatalf("first run at %s, want %s", first, at)
					}
					if freq.name == DigestWeekly && !strings.EqualFold(first.Weekday().String(), freq.weekday) {
						t.Fatalf("first run on %s, want %s", first.Weekday(), freq.weekday)
					}
					runs := 0
					for k := 0; !run.After(end); k++ {
						runs++
						scheduled := first.AddDate(0, 0, k*freq.days)
						if off := wallReading(run, loc).Sub(scheduled); off != 0 {
							if off.Abs() > time.Hour {
								t.Errorf("run %d is %v away from %s", k, off, scheduled)
							}
							for m := -180; m <= 180; m++ {
								if wallReading(run.Add(time.Duration(m)*time.Minute), loc).Equal(scheduled) {
									t.Errorf("run %d is %v away from %s, a time that exists", k, off, scheduled)
								}
							}
						}
						next, err := schedule.NextAfter(run)
						if err != nil {
							t.Fatalf("run after %s: %v", run, err)
						}
						if !next.After(run) {
							t.Fatalf("run after %s is %s, not later", run, next)
						}
						run = next
					}
					if runs != freq.runs {
						t.Errorf("%d runs in 2026, want %d", runs, freq.runs)
					}
				})
			}
		}
	}
}

func TestNextRunAfter(t *testing.T) {
	t.Parallel()
	daily := store.ScheduledReportRow{
		Frequency:     DigestDaily,
		ScheduledTime: "09:00:00",
		Timezone:      "UTC",
		NextRunAt:     mustParseUTC(t, "2026-12-22T09:00:00Z"), // a Tuesday
	}
	weekly := daily
	weekly.Frequency = DigestWeekly
	weekly.Weekday = sql.NullString{String: "tuesday", Valid: true}
	cases := []struct {
		name   string
		report store.ScheduledReportRow
		now    string
		want   string
	}{
		// Reports are claimed by the database's clock, which can be ahead of the worker's.
		{"daily, worker clock behind the slot it runs", daily, "2026-12-22T08:59:58Z", "2026-12-23T09:00:00Z"},
		{"daily, on time", daily, "2026-12-22T09:00:40Z", "2026-12-23T09:00:00Z"},
		{"daily, three days late", daily, "2026-12-25T09:00:40Z", "2026-12-26T09:00:00Z"},
		{"weekly, worker clock behind the slot it runs", weekly, "2026-12-22T08:59:58Z", "2026-12-29T09:00:00Z"},
		{"weekly, on time", weekly, "2026-12-22T09:00:40Z", "2026-12-29T09:00:00Z"},
		{"weekly, three days late", weekly, "2026-12-25T09:00:40Z", "2026-12-29T09:00:00Z"},
		{"weekly, three weeks late", weekly, "2027-01-12T09:00:40Z", "2027-01-19T09:00:00Z"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := nextRunAfter(tc.report, mustParseUTC(t, tc.now))
			if err != nil {
				t.Fatalf("nextRunAfter: %v", err)
			}
			if want := mustParseUTC(t, tc.want); !got.Equal(want) {
				t.Errorf("nextRunAfter at %s = %s, want %s", tc.now, got.Format(time.RFC3339), tc.want)
			}
		})
	}
}

func TestDigestSchedule_Same(t *testing.T) {
	t.Parallel()
	base := DigestSchedule{Frequency: DigestWeekly, Weekday: "monday", TimeOfDay: "09:00:00", Timezone: "UTC"}
	with := func(change func(*DigestSchedule)) DigestSchedule {
		s := base
		change(&s)
		return s
	}
	for _, tc := range []struct {
		name  string
		other DigestSchedule
		want  bool
	}{
		{"identical", base, true},
		{"time without seconds", with(func(s *DigestSchedule) { s.TimeOfDay = "09:00" }), true},
		{"another second", with(func(s *DigestSchedule) { s.TimeOfDay = "09:00:01" }), false},
		{"another minute", with(func(s *DigestSchedule) { s.TimeOfDay = "09:01" }), false},
		{"another hour", with(func(s *DigestSchedule) { s.TimeOfDay = "21:00" }), false},
		{"a time that does not parse", with(func(s *DigestSchedule) { s.TimeOfDay = "9am" }), false},
		{"another weekday", with(func(s *DigestSchedule) { s.Weekday = "friday" }), false},
		{"another frequency", with(func(s *DigestSchedule) { s.Frequency, s.Weekday = DigestDaily, "" }), false},
		{"another time zone", with(func(s *DigestSchedule) { s.Timezone = "Asia/Tokyo" }), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := base.Same(tc.other); got != tc.want {
				t.Errorf("Same = %v, want %v", got, tc.want)
			}
			if got := tc.other.Same(base); got != tc.want {
				t.Errorf("Same, the other way round = %v, want %v", got, tc.want)
			}
		})
	}
	midnight := with(func(s *DigestSchedule) { s.TimeOfDay = "00:00" })
	if invalid := with(func(s *DigestSchedule) { s.TimeOfDay = "9am" }); midnight.Same(invalid) {
		t.Error("midnight is the same as a time that does not parse")
	}
}
