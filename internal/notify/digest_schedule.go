// ABOUTME: Computes when a scheduled report runs next: a time of day, daily or on one weekday.
// ABOUTME: Each run is built from its calendar date in the report's time zone, so clock changes do not move it.
package notify

import (
	"fmt"
	"path"
	"strings"
	"time"
)

// The values of a report's frequency.
const (
	DigestDaily  = "daily"
	DigestWeekly = "weekly"
)

// digestWeekdays maps the weekday names a weekly report can have to their values.
var digestWeekdays = map[string]time.Weekday{
	"sunday":    time.Sunday,
	"monday":    time.Monday,
	"tuesday":   time.Tuesday,
	"wednesday": time.Wednesday,
	"thursday":  time.Thursday,
	"friday":    time.Friday,
	"saturday":  time.Saturday,
}

// ValidDigestWeekday reports whether name is a weekday a weekly report can have: a
// lower-case English name.
func ValidDigestWeekday(name string) bool {
	_, ok := digestWeekdays[name]
	return ok
}

// ValidDigestTimezone reports whether name is an IANA time zone a report can run in.
// time.LoadLocation accepts more: "" as UTC, "Local" and "localtime" as the server's own
// zone, "posixrules", the placeholder "Factory", other spellings of a file's path such as
// "./UTC", and, on hosts that have them, copies of every zone under posix/ and right/, of
// which the second counts leap seconds.
func ValidDigestTimezone(name string) bool {
	switch first, _, _ := strings.Cut(name, "/"); first {
	case "", "Local", "localtime", "posixrules", "Factory", "posix", "right":
		return false
	}
	if path.Clean(name) != name {
		return false
	}
	_, err := time.LoadLocation(name)
	return err == nil
}

// DigestSchedule is when a report runs: a time of day in a time zone, every day or on
// one weekday.
type DigestSchedule struct {
	Frequency string // DigestDaily or DigestWeekly
	Weekday   string // lower-case English name, set only when weekly
	TimeOfDay string // "HH:MM" or "HH:MM:SS"
	Timezone  string // IANA name
}

// Same reports whether s and other run at the same times. "09:00" and "09:00:00" are one
// time of day. A time of day that does not parse is the same as no other text.
func (s DigestSchedule) Same(other DigestSchedule) bool {
	if s == other {
		return true
	}
	hour, minute, sec, err := parseTimeOfDay(s.TimeOfDay)
	if err != nil {
		return false
	}
	otherHour, otherMinute, otherSec, err := parseTimeOfDay(other.TimeOfDay)
	if err != nil {
		return false
	}
	return hour == otherHour && minute == otherMinute && sec == otherSec &&
		s.Frequency == other.Frequency && s.Weekday == other.Weekday && s.Timezone == other.Timezone
}

// NextAfter returns the schedule's first run strictly after t, in UTC. A run is on a
// calendar date of the time zone, at TimeOfDay. On a date whose clock change skips that
// time, the run is at one of the two readings time.Date can give, off by at most the size of
// the change: an hour nearly everywhere, two in Antarctica/Troll. On a date that a zone left
// out altogether (Pacific/Apia, 2011-12-30), it is the run of a day beside it.
// On a date that has the time twice, the run is at one of them only.
func (s DigestSchedule) NextAfter(t time.Time) (time.Time, error) {
	loc, err := time.LoadLocation(s.Timezone)
	if err != nil {
		return time.Time{}, fmt.Errorf("invalid timezone %q: %w", s.Timezone, err)
	}
	hour, minute, sec, err := parseTimeOfDay(s.TimeOfDay)
	if err != nil {
		return time.Time{}, err
	}
	var weekday time.Weekday
	switch s.Frequency {
	case DigestDaily:
	case DigestWeekly:
		var ok bool
		if weekday, ok = digestWeekdays[s.Weekday]; !ok {
			return time.Time{}, fmt.Errorf("invalid weekday %q", s.Weekday)
		}
	default:
		return time.Time{}, fmt.Errorf("invalid frequency %q", s.Frequency)
	}

	year, month, day := t.In(loc).Date()
	// A clock change can move a run across midnight, away from its calendar date. The
	// day before covers a run moved later. The eighth day covers t being a run that was
	// moved to the evening before its weekday: the next one is then eight dates on.
	for offset := -1; offset <= 8; offset++ {
		// The weekday is that of the calendar date, read at a UTC noon, not that of the run.
		date := time.Date(year, month, day+offset, 12, 0, 0, 0, time.UTC)
		if s.Frequency == DigestWeekly && date.Weekday() != weekday {
			continue
		}
		run := time.Date(date.Year(), date.Month(), date.Day(), hour, minute, sec, 0, loc)
		if run.After(t) {
			return run.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("no run of the %s schedule within 8 days after %s", s.Frequency, t.UTC().Format(time.RFC3339))
}
