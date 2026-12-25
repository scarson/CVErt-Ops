// ABOUTME: Tracks the records that one feed run leaves out because they cannot be stored.
// ABOUTME: Decides when they are too many for the run to succeed, and reports them to the operator.
package ingest

import (
	"encoding/json"
	"fmt"
	"log/slog"

	"github.com/scarson/cvert-ops/internal/feed"
	"github.com/scarson/cvert-ops/internal/metrics"
)

// leftOutRecords is what one feed run left out. Nothing is remembered between runs: a
// record that a later run reads again is tried again.
type leftOutRecords struct {
	refused      int             // records whose own data cannot be stored
	malformedIDs int             // records the adapter left out for their CVE ID
	lastRefusal  error           // the reason of the last refused record
	cursor       json.RawMessage // the cursor that reads the page of the first refused record
}

// refuse counts a record that the merge refused, read with pageCursor, and logs it.
func (l *leftOutRecords) refuse(feedName string, patch feed.CanonicalPatch, pageCursor json.RawMessage, reason error) {
	slog.Warn("feed record left out",
		"feed", feedName,
		"cve_id", feed.CutForLog(patch.CVEID),
		"source_id", feed.CutForLog(patch.SourceID),
		"error", reason,
	)
	if l.refused == 0 {
		l.cursor = pageCursor
	}
	l.refused++
	l.lastRefusal = reason
}

// tooMany returns an error when the refused records point at a defect rather than at the
// records themselves: they are over feed.MaxLeftOutRecords, or, for a run too small to get
// there, more than half of the records it tried. One record alone never does, because a
// feed whose only change is a bad record would otherwise stop there. stored is how many
// records the run stored.
func (l *leftOutRecords) tooMany(stored int32) error {
	if l.refused <= feed.MaxLeftOutRecords && (l.refused < 2 || l.refused <= int(stored)) {
		return nil
	}
	return fmt.Errorf("%d records cannot be stored and %d were stored, which points at a defect and not at the records; the last one: %w",
		l.refused, stored, l.lastRefusal)
}

// summary describes the records left out for the feed's fetch log, or returns "" when
// there are none.
func (l *leftOutRecords) summary() string {
	switch {
	case l.malformedIDs == 0 && l.refused == 0:
		return ""
	case l.malformedIDs == 0 && l.refused == 1:
		return "1 record left out: its data cannot be stored"
	case l.malformedIDs == 0:
		return fmt.Sprintf("%d records left out: their data cannot be stored", l.refused)
	case l.refused == 0:
		return fmt.Sprintf("%d records left out: malformed CVE ID", l.malformedIDs)
	default:
		return fmt.Sprintf("%d records left out: data that cannot be stored (%d), malformed CVE ID (%d)",
			l.refused+l.malformedIDs, l.refused, l.malformedIDs)
	}
}

// count adds the records to the feed's metrics.
func (l *leftOutRecords) count(feedName string) {
	metrics.FeedRecordsLeftOutTotal.WithLabelValues(feedName, metrics.LeftOutRefused).Add(float64(l.refused))
	metrics.FeedRecordsLeftOutTotal.WithLabelValues(feedName, metrics.LeftOutMalformedID).Add(float64(l.malformedIDs))
}
