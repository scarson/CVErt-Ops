// ABOUTME: One page or --all of a list route, shared by cves search, events list and the watchlist lists: the output,
// ABOUTME: the continuation note on stderr for tables, and its suppression when the output it belongs to is not delivered.
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"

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
	// advice is the command's advice after a failed page, nil for none.
	advice adviceFunc
}

// adviceFunc returns the advice lines, each starting "cvert: " and ending in
// a newline, after a failed page. requested is the limit the failed request
// asked for, 0 when it asked for none; resume is the cursor of the last page
// read in this command, nil when none was; generic asks for advice that names
// no cursor read in this command.
type adviceFunc func(err error, requested int64, resume *string, generic bool) string

// runList prints one page, or with --all every page within the walk's bounds.
func (inv *invocation) runList(s listSpec) error {
	if !s.all {
		raw, unsupported, err := s.fetch(s.start, s.limit)
		if err != nil {
			var requested int64
			if s.limit != nil {
				requested = *s.limit
			}
			return inv.reportListFailure(err, s.advice, requested, nil)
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
		return inv.reportListFailure(err, s.advice, int64(walk.requested), nil)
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
		return inv.reportListFailure(err, s.advice, int64(walk.requested), walk.NextCursor)
	}
	return nil
}

// reportListFailure reports a failed page and its advice and returns the exit,
// which the error's own type decides. After a page read in this command
// (resume not nil) the error's text and the advice can name a cursor that
// page gave: a redirect's location or a problem's detail can echo it. The
// whole report is then written only when the output holding that page is
// delivered, and otherwise replaced by a summary that keeps the failure's
// kind and status and advice that names no such cursor.
func (inv *invocation) reportListFailure(err error, advice adviceFunc, requested int64, resume *string) error {
	var report bytes.Buffer
	writeError(&report, err)
	if advice != nil {
		report.WriteString(advice(err, requested, resume, false))
	}
	if resume == nil {
		inv.stderr.Write(report.Bytes())
	} else {
		fallback := "cvert: " + failureSummary(err) + " (the details are withheld: they can name a cursor from output that was not delivered)\n"
		if advice != nil {
			fallback += advice(err, requested, resume, true)
		}
		inv.noteIfDelivered(report.String(), fallback)
	}
	return exitCodeError(exitCodeFor(err, false))
}

// failureSummary describes a failed request by its operation, kind and status
// alone, with no text a server or transport supplied.
func failureSummary(err error) string {
	switch e := err.(type) {
	case *apiclient.Problem:
		return fmt.Sprintf("%s: the server answered HTTP %d %s", e.Operation, e.Status, http.StatusText(e.Status))
	case *apiclient.RedirectError:
		return fmt.Sprintf("%s: the server answered HTTP %d, a redirect, which the client does not follow", e.Operation, e.Status)
	case *apiclient.BodyTooLargeError:
		return fmt.Sprintf("%s: the HTTP %d response body is larger than the %d-byte limit", e.Operation, e.Status, e.Limit)
	case *apiclient.DecodeError:
		return fmt.Sprintf("%s: the HTTP %d response is not a valid answer", e.Operation, e.Status)
	case *apiclient.TransportError:
		if e.ResponseReceived {
			return fmt.Sprintf("%s: reading the HTTP %d response failed", e.Operation, e.Status)
		}
		return fmt.Sprintf("%s: the request failed before a complete answer", e.Operation)
	default:
		return "the request failed"
	}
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
	// In feed order a full page carries a cursor whether or not anything
	// follows it, so a bound cannot tell that more remains.
	more := " with more to read; "
	if c.feed {
		more = "; poll again from next_cursor to learn whether more remains; "
	}
	stopped := ""
	switch c.stop {
	case walkStoppedAtItems:
		stopped = fmt.Sprintf("--all stopped at %d items", maxWalkItems) + more
	case walkStoppedAtBytes:
		stopped = fmt.Sprintf("--all stopped after %d entries at the %d-byte output bound", c.entries, c.maxBytes) + more
	}
	use := "continue with " + c.flag
	if c.feed {
		use = "resume from it with " + c.flag
	}
	inv.noteIfDelivered(fmt.Sprintf("cvert: note: %snext_cursor: %s (%s)\n", stopped, cleanText(*c.cursor), use), "")
}

// withNullCursor gives a feed page without a next_cursor member (a first poll
// that matched nothing) a next_cursor of null, inserted before the object's
// closing brace; every other byte, trailing whitespace included, is kept as
// the server sent it.
func withNullCursor(raw []byte) []byte {
	var members map[string]json.RawMessage
	if err := json.Unmarshal(raw, &members); err != nil {
		return raw
	}
	if _, ok := members["next_cursor"]; ok {
		return raw
	}
	end := len(bytes.TrimRight(raw, " \t\r\n")) - 1
	if end < 1 || raw[end] != '}' {
		return raw
	}
	out := append([]byte{}, raw[:end]...)
	if len(members) > 0 {
		out = append(out, ',')
	}
	out = append(out, `"next_cursor":null`...)
	return append(out, raw[end:]...)
}

// cursorListAdvice is the advice of a list paged with --cursor: a refused
// cursor means listing again from the start.
func cursorListAdvice(err error, _ int64, _ *string, _ bool) string {
	if p, ok := err.(*apiclient.Problem); ok && apiclient.IsInvalidCursor(p) {
		return "cvert: the server cannot use this --cursor: list again without --cursor\n"
	}
	return ""
}
