// ABOUTME: --all for list commands: follows next_cursor and gathers every item into one envelope, within an item and byte bound.
// ABOUTME: Never skips an entry it fetched: each page asks only for what is left, and the cursor printed is the last one given.
package main

import (
	"encoding/json"
)

// maxWalkItems is where --all stops, so a walk with no filter cannot read a
// whole corpus or feed by accident.
const maxWalkItems = 10000

// listPage is one page of a list route: its items as the server sent them,
// and the cursor to the next page, if any.
type listPage struct {
	Items      []json.RawMessage `json:"items"`
	NextCursor *string           `json:"next_cursor"`
}

// walkStop is what ended a walk that could have gone on.
type walkStop int

const (
	// walkComplete: the walk ended because nothing more was to be read.
	walkComplete walkStop = iota
	// walkStoppedAtItems: the item cap ended it.
	walkStoppedAtItems
	// walkStoppedAtBytes: the byte bound on the items gathered ended it.
	walkStoppedAtBytes
)

// walkResult is the envelope --all prints: every item gathered, in the order
// received (an entry that appears on two pages is kept twice), the cursor to
// continue from, and truncated when a bound ended a walk that could go on.
type walkResult struct {
	Items      []json.RawMessage `json:"items"`
	NextCursor *string           `json:"next_cursor"`
	Truncated  bool              `json:"truncated,omitempty"`
	// pages counts the pages read.
	pages int
	// requested is the limit the last request asked for, the failed one when
	// the walk ends on an error.
	requested int
	// bytes is the encoded length of the items gathered.
	bytes int
	stop  walkStop
}

// walkBounds are the limits of one walk. pageLimit is the route's largest
// page; maxItems and maxBytes bound what is gathered. feed marks the alert
// event feed in feed order, whose pages always carry a cursor, so a page
// shorter than its request means the walk has caught up.
type walkBounds struct {
	pageLimit, maxItems, maxBytes int
	feed                          bool
}

// walkAll follows the cursors from start, asking fetch for pages of at most
// b.pageLimit items. Each page asks for the smaller of b.pageLimit and what is
// left of b.maxItems, so no fetched item is discarded and the cursor at the
// stop skips nothing. After each page it decides in this order: it is
// complete on an empty page, a page with no cursor, or, in feed order, a page
// shorter than its request; otherwise it stops with Truncated when the items
// reach b.maxItems or their encoded length reaches b.maxBytes (after the page
// that crosses it); otherwise it reads on. NextCursor is the last cursor the
// server gave, or start when no page was read. On a failure it returns what
// it gathered with the error.
func walkAll(start *string, b walkBounds, fetch func(cursor *string, limit int) (listPage, error)) (walkResult, error) {
	out := walkResult{Items: []json.RawMessage{}, NextCursor: start}
	for {
		out.requested = min(b.pageLimit, b.maxItems-len(out.Items))
		page, err := fetch(out.NextCursor, out.requested)
		if err != nil {
			return out, err
		}
		out.pages++
		out.Items = append(out.Items, page.Items...)
		for _, item := range page.Items {
			out.bytes += len(item)
		}
		out.NextCursor = page.NextCursor
		switch {
		case len(page.Items) == 0 || page.NextCursor == nil || (b.feed && len(page.Items) < out.requested):
			return out, nil
		case len(out.Items) >= b.maxItems:
			out.Truncated, out.stop = true, walkStoppedAtItems
			return out, nil
		case out.bytes >= b.maxBytes:
			out.Truncated, out.stop = true, walkStoppedAtBytes
			return out, nil
		}
	}
}

// pageOf reads a list response's items and cursor from its raw body, which
// the client has already decoded into its model.
func pageOf(raw []byte) (listPage, error) {
	var page listPage
	err := json.Unmarshal(raw, &page)
	return page, err
}
