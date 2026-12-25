// ABOUTME: Tracks the records that one feed run leaves out because they cannot be read or stored.
// ABOUTME: Decides when they are too many for the run to succeed, and reports them to the operator.
package ingest

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/scarson/cvert-ops/internal/feed"
	"github.com/scarson/cvert-ops/internal/metrics"
)

// leftOutCounts counts records that were left out.
type leftOutCounts struct {
	refused      int // records whose own data cannot be stored
	unreadable   int // records that the adapter could not read
	malformedIDs int // records of a custom feed whose CVE ID is malformed
}

// limited is how many of the records count towards the limit of a run. A malformed CVE ID
// does not: a custom feed can hold any number of them.
func (c leftOutCounts) limited() int {
	return c.refused + c.unreadable
}

// leftOutRecords is what one feed run left out. The records are not remembered between
// runs: one that a later run reads again is tried again.
type leftOutRecords struct {
	run    leftOutCounts // on every page read
	passed leftOutCounts // on the completed pages, which no later run reads again

	lastReason   error           // why the last refused or unreadable record was left out
	firstPage    json.RawMessage // the cursor that reads the page of the first such record
	runStart     json.RawMessage // the cursor the run started with
	continuesRun bool            // the run started where one that did not finish left off
}

// newLeftOutRecords starts the count of a run of the feed from cursor. lastSuccess is
// when the feed last succeeded, nil for never.
func newLeftOutRecords(ctx context.Context, st HandlerStore, feedName string, cursor json.RawMessage, lastSuccess *time.Time) (leftOutRecords, error) {
	l := leftOutRecords{runStart: cursor}
	if cursor == nil {
		return l, nil
	}
	successEnd, found, err := st.GetLastFeedSuccessCursor(ctx, feedName)
	if err != nil {
		return l, fmt.Errorf("find where the last successful run of %s ended: %w", feedName, err)
	}
	if found {
		l.continuesRun = !bytes.Equal(cursor, successEnd)
	} else {
		// The fetch log keeps a success only for its retention period.
		l.continuesRun = lastSuccess == nil
	}
	return l, nil
}

// refuse counts a record that the merge refused, read with pageCursor, and logs it.
func (l *leftOutRecords) refuse(feedName string, patch feed.CanonicalPatch, pageCursor json.RawMessage, reason error) {
	slog.Warn("feed record left out",
		"feed", feedName,
		"cve_id", feed.CutForLog(patch.CVEID),
		"source_id", feed.CutForLog(patch.SourceID),
		"error", reason,
	)
	if l.run.limited() == 0 {
		l.firstPage = pageCursor
	}
	l.run.refused++
	l.lastReason = reason
}

// addPage counts the records that the adapter left out of a page, read with pageCursor. The
// adapter has logged them.
func (l *leftOutRecords) addPage(page *feed.FetchResult, pageCursor json.RawMessage) {
	l.run.malformedIDs += page.MalformedIDs
	if page.Unreadable.Count == 0 {
		return
	}
	if l.run.limited() == 0 {
		l.firstPage = pageCursor
	}
	l.run.unreadable += page.Unreadable.Count
	l.lastReason = page.Unreadable.Last
}

// overLimit reports whether the run left out more records than any run may.
func (l *leftOutRecords) overLimit() bool {
	return l.run.limited() > feed.MaxLeftOutRecords
}

// completePage records that the run finished a page, so its cursor moves past it.
func (l *leftOutRecords) completePage() {
	l.passed = l.run
}

// tooMany returns an error when the refused and unreadable records point at a defect rather
// than at the records themselves, and the cursor from which a later run reads them all
// again. stored is how many records the run stored, unchanged ones included.
//
// They are too many above feed.MaxLeftOutRecords. In a run too small to get there they are
// too many when they are more than half of the records it tried. That does not hold for
// one record alone, because a feed whose only change is a bad record would stop there. Nor
// does it hold for a run that continues an earlier one: it reads only what was left of the
// feed, and two bad records on the last page would keep it from ever finishing.
func (l *leftOutRecords) tooMany(stored int32) (returnTo json.RawMessage, err error) {
	leftOut := l.run.limited()
	switch {
	case l.overLimit():
		returnTo = l.firstPage
	case leftOut >= 2 && leftOut > int(stored) && !l.continuesRun:
		// Not to the page: a run from there would count as one that continues.
		returnTo = l.runStart
	default:
		return nil, nil
	}
	cannotBe := "read or stored"
	switch {
	case l.run.unreadable == 0:
		cannotBe = "stored"
	case l.run.refused == 0:
		cannotBe = "read"
	}
	return returnTo, fmt.Errorf("%d records cannot be %s and %d were stored, which points at a defect and not at the records; the last one: %w",
		leftOut, cannotBe, stored, l.lastReason)
}

// summary describes the records left out for the feed's fetch log, or returns "" when
// there are none.
func (c leftOutCounts) summary() string {
	reasons := []struct {
		count             int
		one, many, listed string
	}{
		{c.refused, "its data cannot be stored", "their data cannot be stored", "data that cannot be stored"},
		{c.unreadable, "its data cannot be read", "their data cannot be read", "data that cannot be read"},
		{c.malformedIDs, "malformed CVE ID", "malformed CVE ID", "malformed CVE ID"},
	}
	total := 0
	var one, many string
	var listed []string
	for _, r := range reasons {
		if r.count > 0 {
			total += r.count
			one, many = r.one, r.many
			listed = append(listed, fmt.Sprintf("%s (%d)", r.listed, r.count))
		}
	}
	switch {
	case total == 0:
		return ""
	case total == 1:
		return "1 record left out: " + one
	case len(listed) == 1:
		return fmt.Sprintf("%d records left out: %s", total, many)
	default:
		return fmt.Sprintf("%d records left out: %s", total, strings.Join(listed, ", "))
	}
}

// appendTo returns failure, the reason a run failed, with the summary after it.
func (c leftOutCounts) appendTo(failure string) string {
	if summary := c.summary(); summary != "" {
		return failure + "; " + summary
	}
	return failure
}

// count adds the records to the feed's metrics.
func (c leftOutCounts) count(feedName string) {
	metrics.FeedRecordsLeftOutTotal.WithLabelValues(feedName, metrics.LeftOutRefused).Add(float64(c.refused))
	metrics.FeedRecordsLeftOutTotal.WithLabelValues(feedName, metrics.LeftOutUnreadable).Add(float64(c.unreadable))
	metrics.FeedRecordsLeftOutTotal.WithLabelValues(feedName, metrics.LeftOutMalformedID).Add(float64(c.malformedIDs))
}
