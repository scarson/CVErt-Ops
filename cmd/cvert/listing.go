// ABOUTME: One page or --all of a list route, shared by cves search, events list and the watchlist lists: the output,
// ABOUTME: the continuation note on stderr for tables, and its suppression when the output it belongs to is not delivered.
package main

import (
	"bytes"
	"encoding/json"
	"fmt"

	"github.com/scarson/cvert-ops/internal/apiclient"
)

// listSpec is one list command's request and rendering.
type listSpec struct {
	// cursorFlag is the flag that takes the cursor back: --after for the
	// feed, --cursor otherwise.
	cursorFlag string
	// feed marks the alert event feed in feed order.
	feed bool
	// start is the cursor the command was given, nil for none.
	start *string
	// pageMax is the route's largest page; limit is --limit, nil when not given.
	pageMax int
	limit   *int64
	all     bool
	// fetch reads one page.
	fetch func(cursor *string, limit *int64) (raw []byte, unsupported []apiclient.UnsupportedValue, err error)
	// render writes items as a table.
	render func(items []json.RawMessage) error
	// fail reports a failed page and returns the command's exit. requested is
	// the limit the failed request asked for, 0 when it asked for none; resume
	// is the cursor of the last page read in this command, nil when none was.
	fail func(err error, requested int64, resume *string) error
}

// runList prints one page, or with --all every page within the walk's bounds.
func (inv *invocation) runList(s listSpec) error {
	if !s.all {
		raw, unsupported, err := s.fetch(s.start, s.limit)
		if err != nil {
			var requested int64
			if s.limit != nil {
				requested = *s.limit
			}
			return s.fail(err, requested, nil)
		}
		inv.noteUnsupported(unsupported)
		if s.feed {
			raw = withNullCursor(raw)
		}
		if inv.output != outputTable {
			inv.printRaw(raw)
			return nil
		}
		page, err := pageOf(raw)
		if err != nil {
			return inv.fail(err, false)
		}
		if err := s.render(page.Items); err != nil {
			return inv.fail(err, false)
		}
		inv.noteContinuation(continuation{cursor: page.NextCursor, flag: s.cursorFlag, feed: s.feed})
		return nil
	}
	walk, err := walkAll(s.start, walkBounds{pageLimit: s.pageMax, maxItems: maxWalkItems, maxBytes: inv.maxWalkBytes(), feed: s.feed},
		func(cursor *string, limit int) (listPage, error) {
			l := int64(limit)
			raw, unsupported, err := s.fetch(cursor, &l)
			if err != nil {
				return listPage{}, err
			}
			inv.noteUnsupported(unsupported)
			return pageOf(raw)
		})
	if err != nil && walk.pages == 0 {
		return s.fail(err, int64(walk.requested), nil)
	}
	if inv.output != outputTable {
		if perr := inv.printJSON(walk); perr != nil {
			return inv.fail(perr, false)
		}
	} else {
		if perr := s.render(walk.Items); perr != nil {
			return inv.fail(perr, false)
		}
		inv.noteContinuation(continuation{cursor: walk.NextCursor, flag: s.cursorFlag, feed: s.feed, stop: walk.stop,
			entries: len(walk.Items), maxBytes: inv.maxWalkBytes()})
	}
	if err != nil {
		return s.fail(err, int64(walk.requested), walk.NextCursor)
	}
	return nil
}

// maxWalkBytes is the byte bound of an --all walk: the encoded length of the
// items gathered, reached after the page that crosses it.
func (inv *invocation) maxWalkBytes() int {
	if inv.walkMaxBytes > 0 {
		return inv.walkMaxBytes
	}
	return int(apiclient.MaxResponseBytes)
}

// continuation is where a listing printed as a table can be continued from.
type continuation struct {
	cursor   *string
	flag     string
	feed     bool
	stop     walkStop
	entries  int
	maxBytes int
}

// noteContinuation says on stderr, for table output, which a script cannot
// read a cursor from, where the listing can be continued, and what stopped an
// --all walk with more to read. In feed order the cursor is where to resume,
// also when the poll has caught up. The note is written only when the table
// it belongs to is delivered: a cursor printed without its entries would lead
// past entries the caller never received.
func (inv *invocation) noteContinuation(c continuation) {
	if c.cursor == nil {
		return
	}
	stopped := ""
	switch c.stop {
	case walkStoppedAtItems:
		stopped = fmt.Sprintf("--all stopped at %d items with more to read; ", maxWalkItems)
	case walkStoppedAtBytes:
		stopped = fmt.Sprintf("--all stopped after %d entries at the %d-byte output bound with more to read; ", c.entries, c.maxBytes)
	}
	use := "continue with " + c.flag
	if c.feed {
		use = "resume from it with " + c.flag
	}
	inv.noteIfDelivered(fmt.Sprintf("cvert: note: %snext_cursor: %s (%s)\n", stopped, cleanText(*c.cursor), use), "")
}

// withNullCursor gives a feed page without a next_cursor member (a first poll
// that matched nothing) a next_cursor of null, keeping every other member and
// the rest of the bytes as the server sent them.
func withNullCursor(raw []byte) []byte {
	var members map[string]json.RawMessage
	if err := json.Unmarshal(raw, &members); err != nil {
		return raw
	}
	if _, ok := members["next_cursor"]; ok {
		return raw
	}
	trimmed := bytes.TrimRight(raw, " \t\r\n")
	if len(trimmed) < 2 || trimmed[len(trimmed)-1] != '}' {
		return raw
	}
	body := trimmed[:len(trimmed)-1]
	out := append([]byte{}, body...)
	if len(members) > 0 {
		out = append(out, ',')
	}
	return append(out, `"next_cursor":null}`...)
}

// listFailure reports a failed page of a list other than the feed and returns
// the exit: a refused cursor gets the advice to list again from the start.
func (inv *invocation) listFailure(err error) error {
	inv.reportError(err)
	if p, ok := err.(*apiclient.Problem); ok && apiclient.IsInvalidCursor(p) {
		fmt.Fprintln(&inv.stderr, "cvert: the server cannot use this --cursor: list again without --cursor")
	}
	return exitCodeError(exitCodeFor(err, false))
}
