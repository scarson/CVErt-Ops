// ABOUTME: How many records a feed run may leave out because they cannot be read or stored.
// ABOUTME: Also counts a page's unreadable records and keeps a feed's text out of the log.
package feed

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
)

// MaxLeftOutRecords is how many records one feed run may leave out because they cannot be
// read or stored, and one search index rebuild because they cannot be stored. A few bad
// records upstream stay below it, while a defect that costs a share of all records soon
// goes above it: a job merges several thousand records, so one in a few hundred is enough.
//
// The number is the same for every run. A share would let a first import of hundreds of
// thousands of records lose thousands of them and succeed.
const MaxLeftOutRecords = 10

// maxLoggedBytes is longer than any real CVE ID or advisory ID in the feeds' data.
const maxLoggedBytes = 64

// CutForLog returns s, or the start of it when it is too long to log. An ID or a score is
// upstream text and can be megabytes long.
func CutForLog(s string) string {
	if len(s) <= maxLoggedBytes {
		return s
	}
	return strings.ToValidUTF8(s[:maxLoggedBytes], "") + "…"
}

// UnreadableRecords counts the records of one page that its adapter could not read: their
// JSON does not have the form the adapter expects, or they name no usable ID. A record that
// an adapter passes over by design, such as an advisory about no CVE in a feed that has
// such advisories, is not one of them.
type UnreadableRecords struct {
	Count int
	// Last is why the last of them could not be read. It holds no text of the record.
	Last error
}

// Add counts a record and logs msg with attrs and the reason. A page can hold any number of
// them, and one more than MaxLeftOutRecords fails the run, so it logs no more than that.
// attrs names the record: the caller cuts what comes from upstream with CutForLog.
func (u *UnreadableRecords) Add(log *slog.Logger, msg string, reason error, attrs ...any) {
	u.Count++
	u.Last = WithoutValues(reason)
	if u.Count <= MaxLeftOutRecords+1 {
		log.Warn(msg, append(attrs, "error", u.Last)...)
	}
}

// TooMany reports whether the page alone fails its run, so that an adapter need not read on.
func (u *UnreadableRecords) TooMany() bool {
	return u.Count > MaxLeftOutRecords
}

// WithoutValues returns err without the value it quotes: the message of a JSON type error
// holds a number in full, however long it is.
func WithoutValues(err error) error {
	typeErr, ok := errors.AsType[*json.UnmarshalTypeError](err)
	if !ok {
		return err
	}
	kind, _, _ := strings.Cut(typeErr.Value, " ")
	if typeErr.Field == "" {
		return fmt.Errorf("the record is a JSON %s", kind)
	}
	return fmt.Errorf("a JSON %s in field %s cannot be read as %s", kind, CutForLog(typeErr.Field), typeErr.Type)
}

var (
	errNoCVEID        = errors.New("the record has no CVE ID")
	errMalformedCVEID = errors.New("the record's CVE ID is malformed")
)

// CheckCVEID returns an error when id is not a CVE ID.
func CheckCVEID(id string) error {
	switch {
	case id == "":
		return errNoCVEID
	case !IsCVEID(id):
		return errMalformedCVEID
	}
	return nil
}

// DecodeRecord reads the next element of a JSON array into record. An element that has
// another form than record gives unreadable, and dec is then at the element after it: the
// decoder has read all of the element, and has filled in what it could of record. Any other
// failure gives err, and nothing after it can be read, because every later call returns it
// again.
func DecodeRecord(dec *json.Decoder, record any) (unreadable, err error) {
	err = dec.Decode(record)
	if _, ok := errors.AsType[*json.UnmarshalTypeError](err); ok {
		return err, nil
	}
	return nil, err
}
