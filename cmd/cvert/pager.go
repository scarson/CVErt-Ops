// ABOUTME: --all for list commands: follows next_cursor and gathers every item into one envelope, stopping at 10,000.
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

// walkResult is the envelope --all prints: every item gathered, the cursor to
// continue from, and truncated when the stop ended a walk that could go on.
type walkResult struct {
	Items      []json.RawMessage `json:"items"`
	NextCursor *string           `json:"next_cursor"`
	Truncated  bool              `json:"truncated,omitempty"`
	// pages counts the pages read.
	pages int
}

// walkAll follows the cursors from start, asking fetch for pages of at most
// pageLimit items, until a page has no cursor, a page is empty, or maxItems
// are gathered. Each page asks for the smaller of pageLimit and what is left
// of maxItems, so no fetched item is discarded and the cursor at the stop
// skips nothing. NextCursor is the last cursor the server gave, or start when
// no page was read. On a failure it returns what it gathered with the error.
func walkAll(start *string, pageLimit, maxItems int, fetch func(cursor *string, limit int) (listPage, error)) (walkResult, error) {
	out := walkResult{Items: []json.RawMessage{}, NextCursor: start}
	for {
		page, err := fetch(out.NextCursor, min(pageLimit, maxItems-len(out.Items)))
		if err != nil {
			return out, err
		}
		out.pages++
		out.Items = append(out.Items, page.Items...)
		out.NextCursor = page.NextCursor
		switch {
		case len(page.Items) == 0 || page.NextCursor == nil:
			return out, nil
		case len(out.Items) >= maxItems:
			out.Truncated = true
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
