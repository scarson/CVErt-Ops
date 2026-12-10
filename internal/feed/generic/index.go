// ABOUTME: Parsers for the indexes that list a vendor's CSAF documents: changes.csv, ROLIE JSON feeds and RSS.
// ABOUTME: Each yields (document reference, last update time) entries for the generic adapter's CSAF walk.
package generic

import (
	"encoding/csv"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
)

// indexEntry is one document listed by a CSAF index. Ref is the document's
// URL as the index gives it: relative to the index for changes.csv, absolute
// for ROLIE and RSS.
type indexEntry struct {
	Ref     string
	Updated time.Time
}

// errTooManyEntries reports an index listing more entries, readable or not,
// than the limit.
func errTooManyEntries(limit int) error {
	return fmt.Errorf("index lists more than %d entries", limit)
}

// parseChangesCSV reads a CSAF directory's changes.csv: one "path,timestamp"
// row per document, fields quoted or not. A row whose timestamp cannot be read
// is skipped and counted. A row with other than two fields fails the parse, so
// an HTML error page is not mistaken for an empty index. More than limit rows
// fail the parse.
func parseChangesCSV(r io.Reader, limit int) (entries []indexEntry, skipped int, err error) {
	cr := csv.NewReader(r)
	cr.FieldsPerRecord = 2
	cr.LazyQuotes = true
	cr.ReuseRecord = true
	for rows := 0; ; rows++ {
		record, err := cr.Read()
		if errors.Is(err, io.EOF) {
			return entries, skipped, nil
		}
		if err != nil {
			return nil, 0, fmt.Errorf("parse changes.csv: %w", err)
		}
		if rows == limit {
			return nil, 0, errTooManyEntries(limit)
		}
		ref := strings.TrimSpace(record[0])
		updated, terr := time.Parse(time.RFC3339Nano, strings.TrimSpace(record[1]))
		if ref == "" || terr != nil {
			skipped++
			continue
		}
		entries = append(entries, indexEntry{Ref: strings.Clone(ref), Updated: updated.UTC()})
	}
}

// rolieEntry is the part of a ROLIE JSON feed entry (RFC 8322, CSAF 2.0
// §7.1.20) that names a document and its time.
type rolieEntry struct {
	Link []struct {
		Rel  string `json:"rel"`
		Href string `json:"href"`
	} `json:"link"`
	Updated string `json:"updated"`
	Content struct {
		Src string `json:"src"`
	} `json:"content"`
}

// parseROLIE reads a ROLIE JSON feed, {"feed": {..., "entry": [...]}}, one
// entry at a time (FEED-1), so the entry limit bounds memory as well as work.
// An entry's document is its content.src, or else its link with rel "self";
// its time is updated. Entries with neither a document nor a readable time
// are skipped and counted. More than limit entries fail the parse.
func parseROLIE(r io.Reader, limit int) (entries []indexEntry, skipped int, err error) {
	dec := json.NewDecoder(r)
	sawFeed := false
	err = walkJSONObject(dec, func(key string) (bool, error) {
		if key != "feed" {
			return false, nil
		}
		sawFeed = true
		return true, walkJSONObject(dec, func(key string) (bool, error) {
			if key != "entry" {
				return false, nil
			}
			if err := expectDelim(dec, '['); err != nil {
				return true, err
			}
			for count := 0; dec.More(); count++ {
				if count == limit {
					return true, errTooManyEntries(limit)
				}
				var e rolieEntry
				if err := dec.Decode(&e); err != nil {
					return true, err
				}
				if ref, updated, ok := e.document(); ok {
					entries = append(entries, indexEntry{Ref: ref, Updated: updated})
				} else {
					skipped++
				}
			}
			return true, expectDelim(dec, ']')
		})
	})
	if err != nil {
		return nil, 0, fmt.Errorf("parse ROLIE feed: %w", err)
	}
	if !sawFeed {
		return nil, 0, errors.New("parse ROLIE feed: no feed object")
	}
	return entries, skipped, nil
}

// document returns the entry's document reference and time, and whether it
// has both.
func (e rolieEntry) document() (string, time.Time, bool) {
	ref := strings.TrimSpace(e.Content.Src)
	if ref == "" {
		for _, l := range e.Link {
			if l.Rel == "self" {
				ref = strings.TrimSpace(l.Href)
				break
			}
		}
	}
	updated, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(e.Updated))
	if ref == "" || err != nil {
		return "", time.Time{}, false
	}
	return ref, updated.UTC(), true
}

// walkJSONObject reads one JSON object from dec, calling member for each key
// with the decoder positioned at its value. member returns true when it read
// the value itself; otherwise the value is skipped.
func walkJSONObject(dec *json.Decoder, member func(key string) (bool, error)) error {
	if err := expectDelim(dec, '{'); err != nil {
		return err
	}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		key, ok := tok.(string)
		if !ok {
			return fmt.Errorf("expected an object key, got %v", tok)
		}
		read, err := member(key)
		if err != nil {
			return err
		}
		if !read {
			if err := skipJSONValue(dec); err != nil {
				return err
			}
		}
	}
	return expectDelim(dec, '}')
}

// skipJSONValue reads past one JSON value token by token, without holding it.
func skipJSONValue(dec *json.Decoder) error {
	depth := 0
	for {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		if d, ok := tok.(json.Delim); ok {
			if d == '{' || d == '[' {
				depth++
			} else {
				depth--
			}
		}
		if depth == 0 {
			return nil
		}
	}
}

// expectDelim reads the next token and fails unless it is want.
func expectDelim(dec *json.Decoder, want json.Delim) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if d, ok := tok.(json.Delim); !ok || d != want {
		return fmt.Errorf("expected %q, got %v", want, tok)
	}
	return nil
}

// rssDateLayouts are the pubDate forms RSS 2.0 feeds use (RFC 822 dates with
// two- or one-digit days and numeric or named zones).
var rssDateLayouts = []string{
	time.RFC1123Z,
	time.RFC1123,
	"Mon, 2 Jan 2006 15:04:05 -0700",
	"Mon, 2 Jan 2006 15:04:05 MST",
}

func parseRSSDate(s string) (time.Time, error) {
	s = strings.TrimSpace(s)
	for _, layout := range rssDateLayouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("unrecognised RSS date %q", s)
}

// parseRSS reads an RSS 2.0 file whose items link to CSAF documents. An
// item's document is the text of its linkElement child in namespace linkNS
// (the empty string for an element with no namespace); its time is pubDate.
// Items missing either are skipped and counted. A file whose root element is
// not rss, or with more than limit items, fails the parse.
func parseRSS(r io.Reader, linkElement, linkNS string, limit int) (entries []indexEntry, skipped int, err error) {
	dec := xml.NewDecoder(r)
	sawRoot := false
	items := 0
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			if !sawRoot {
				return nil, 0, errors.New("parse RSS: empty document")
			}
			return entries, skipped, nil
		}
		if err != nil {
			return nil, 0, fmt.Errorf("parse RSS: %w", err)
		}
		start, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		if !sawRoot {
			if start.Name.Local != "rss" {
				return nil, 0, fmt.Errorf("parse RSS: root element is %q, not rss", start.Name.Local)
			}
			sawRoot = true
			continue
		}
		if start.Name.Local != "item" || start.Name.Space != "" {
			continue
		}
		if items == limit {
			return nil, 0, errTooManyEntries(limit)
		}
		items++
		ref, pubDate, err := readRSSItem(dec, linkElement, linkNS)
		if err != nil {
			return nil, 0, err
		}
		updated, terr := parseRSSDate(pubDate)
		if ref == "" || terr != nil {
			skipped++
			continue
		}
		entries = append(entries, indexEntry{Ref: ref, Updated: updated})
	}
}

// readRSSItem reads one item's children up to its end tag and returns the
// trimmed text of the link element and of pubDate.
func readRSSItem(dec *xml.Decoder, linkElement, linkNS string) (ref, pubDate string, err error) {
	for {
		tok, err := dec.Token()
		if err != nil {
			return "", "", fmt.Errorf("parse RSS item: %w", err)
		}
		switch t := tok.(type) {
		case xml.EndElement:
			if t.Name.Local == "item" && t.Name.Space == "" {
				return ref, pubDate, nil
			}
		case xml.StartElement:
			var text string
			if err := dec.DecodeElement(&text, &t); err != nil {
				return "", "", fmt.Errorf("parse RSS item %s: %w", t.Name.Local, err)
			}
			switch {
			case t.Name.Local == linkElement && t.Name.Space == linkNS:
				ref = strings.TrimSpace(text)
			case t.Name.Local == "pubDate" && t.Name.Space == "":
				pubDate = text
			}
		}
	}
}
