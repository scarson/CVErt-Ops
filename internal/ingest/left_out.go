// ABOUTME: Tracks the records that one feed run leaves out because they cannot be stored.
// ABOUTME: Decides when they are too many for the run to succeed, and reports them to the operator.
package ingest

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"time"

	"github.com/scarson/cvert-ops/internal/feed"
	"github.com/scarson/cvert-ops/internal/metrics"
)

// leftOutCounts counts records that were left out.
type leftOutCounts struct {
	refused      int // records whose own data cannot be stored
	malformedIDs int // records the adapter left out for their CVE ID
}

// leftOutRecords is what one feed run left out. The records are not remembered between
// runs: one that a later run reads again is tried again.
type leftOutRecords struct {
	run    leftOutCounts // on every page read
	passed leftOutCounts // on the completed pages, which no later run reads again

	lastRefusal  error           // the reason of the last refused record
	firstPage    json.RawMessage // the cursor that reads the page of the first refused record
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
	if l.run.refused == 0 {
		l.firstPage = pageCursor
	}
	l.run.refused++
	l.lastRefusal = reason
}

// completePage records that the run finished a page, so its cursor moves past it.
func (l *leftOutRecords) completePage() {
	l.passed = l.run
}

// tooMany returns an error when the refused records point at a defect rather than at the
// records themselves, and the cursor from which a later run reads them all again. stored
// is how many records the run stored, unchanged ones included.
//
// They are too many above feed.MaxLeftOutRecords. In a run too small to get there they are
// too many when they are more than half of the records it tried. That does not hold for
// one record alone, because a feed whose only change is a bad record would stop there. Nor
// does it hold for a run that continues an earlier one: it reads only what was left of the
// feed, and two bad records on the last page would keep it from ever finishing.
func (l *leftOutRecords) tooMany(stored int32) (returnTo json.RawMessage, err error) {
	switch {
	case l.run.refused > feed.MaxLeftOutRecords:
		returnTo = l.firstPage
	case l.run.refused >= 2 && l.run.refused > int(stored) && !l.continuesRun:
		// Not to the page: a run from there would count as one that continues.
		returnTo = l.runStart
	default:
		return nil, nil
	}
	return returnTo, fmt.Errorf("%d records cannot be stored and %d were stored, which points at a defect and not at the records; the last one: %w",
		l.run.refused, stored, l.lastRefusal)
}

// summary describes the records left out for the feed's fetch log, or returns "" when
// there are none.
func (c leftOutCounts) summary() string {
	switch {
	case c.malformedIDs == 0 && c.refused == 0:
		return ""
	case c.malformedIDs == 0 && c.refused == 1:
		return "1 record left out: its data cannot be stored"
	case c.malformedIDs == 1 && c.refused == 0:
		return "1 record left out: malformed CVE ID"
	case c.malformedIDs == 0:
		return fmt.Sprintf("%d records left out: their data cannot be stored", c.refused)
	case c.refused == 0:
		return fmt.Sprintf("%d records left out: malformed CVE ID", c.malformedIDs)
	default:
		return fmt.Sprintf("%d records left out: data that cannot be stored (%d), malformed CVE ID (%d)",
			c.refused+c.malformedIDs, c.refused, c.malformedIDs)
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
	metrics.FeedRecordsLeftOutTotal.WithLabelValues(feedName, metrics.LeftOutMalformedID).Add(float64(c.malformedIDs))
}
