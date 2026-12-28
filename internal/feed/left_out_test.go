// ABOUTME: Tests the count and the log of a page's unreadable records, and the cut of a feed's text for the log.
// ABOUTME: Covers JSON of another type in every place of a record, and which errors end the reading of a page.
package feed

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"testing"
)

func TestCutForLog(t *testing.T) {
	t.Parallel()
	atLimit := strings.Repeat("9", 64)
	for _, tc := range []struct{ id, want string }{
		{"", ""},
		{"CVE-2026-0001", "CVE-2026-0001"},
		{atLimit, atLimit},
		{atLimit + "9", atLimit + "…"},
		{strings.Repeat("9", 63) + "é", strings.Repeat("9", 63) + "…"},
	} {
		if got := CutForLog(tc.id); got != tc.want {
			t.Errorf("CutForLog(%q) = %q, want %q", tc.id, got, tc.want)
		}
	}
}

// An element of another type costs the page that element. The decoder reads the ones after
// it, whatever the type error is about, and the reason holds nothing of the element.
func TestDecodeRecord_ElementAfterATypeErrorIsRead(t *testing.T) {
	t.Parallel()
	type inner struct {
		Score float64  `json:"score"`
		Tags  []string `json:"tags"`
	}
	type record struct {
		ID    string  `json:"id"`
		Inner inner   `json:"inner"`
		List  []inner `json:"list"`
	}
	long := strings.Repeat("8", 200) + "e999"
	for bad, want := range map[string]string{
		`"text"`:                           "the record is a JSON string",
		`[1,["]"]]`:                        "the record is a JSON array",
		`{"id":{"a":[1,"}"]}}`:             "a JSON object in field id cannot be read as string",
		`{"list":[{},{"tags":[1,"x"]}]}`:   "a JSON number in field list.1.tags.0 cannot be read as string",
		`{"inner":{"score":"text"}}`:       "a JSON string in field inner.score cannot be read as float64",
		`{"inner":{"score":` + long + `}}`: "a JSON number in field inner.score cannot be read as float64",
	} {
		dec := json.NewDecoder(strings.NewReader(`[{"id":"a"},` + bad + `,{"id":"b"}]`))
		if err := ExpectDelim(dec, '['); err != nil {
			t.Fatal(err)
		}
		var ids []string
		var unreadable UnreadableRecords
		for dec.More() {
			var r record
			reason, err := DecodeRecord(dec, &r)
			if err != nil {
				t.Fatalf("%s: %v", bad, err)
			}
			if reason != nil {
				unreadable.Add(slog.New(slog.DiscardHandler), "skipped", reason)
				continue
			}
			ids = append(ids, r.ID)
		}
		if !slices.Equal(ids, []string{"a", "b"}) || unreadable.Count != 1 {
			t.Errorf("%s: read %v and counted %d, want a and b, and 1", bad, ids, unreadable.Count)
			continue
		}
		if got := unreadable.Last.Error(); got != want {
			t.Errorf("%s: reason %q, want %q", bad, got, want)
		}
	}
}

// Malformed JSON ends the page: it is an error, not an unreadable record.
func TestDecodeRecord_MalformedJSONIsAnError(t *testing.T) {
	t.Parallel()
	for _, body := range []string{`{BAD}`, `{"id":"a" 1}`, `{"id":"\uZZZZ"}`, `{"id":`} {
		reason, err := DecodeRecord(json.NewDecoder(strings.NewReader(body)), new(struct{ ID string }))
		if reason != nil || err == nil {
			t.Errorf("%s: reason %v, error %v; want an error only", body, reason, err)
		}
	}
}

// The error of an answer that has something else in place of the records goes to the operator,
// so it says what it is and holds none of its text.
func TestExpectDelim_ErrorHoldsNoTextOfTheAnswer(t *testing.T) {
	t.Parallel()
	for body, want := range map[string]string{
		`"text of the answer"`: `expected "[", got a string`,
		`1234567890`:           `expected "[", got a float64`,
		`true`:                 `expected "[", got a bool`,
		`null`:                 `expected "[", got null`,
		`{}`:                   `expected "[", got "{"`,
	} {
		if err := ExpectDelim(json.NewDecoder(strings.NewReader(body)), '['); err == nil || err.Error() != want {
			t.Errorf("%s: error %v, want %q", body, err, want)
		}
	}
}

func TestUnreadableRecords_LogsUpToTheLimit(t *testing.T) {
	t.Parallel()
	var logs bytes.Buffer
	var u UnreadableRecords
	for i := range 500 {
		if u.TooMany() != (i > MaxLeftOutRecords) {
			t.Fatalf("TooMany() = %v after %d records", u.TooMany(), i)
		}
		u.Add(slog.New(slog.NewTextHandler(&logs, nil)), "skipped", fmt.Errorf("reason %d", i), "position", i)
	}
	if u.Count != 500 || u.Last.Error() != "reason 499" {
		t.Errorf("counted %d, the last for %q; want 500 and reason 499", u.Count, u.Last)
	}
	if n := strings.Count(logs.String(), "level=WARN"); n != MaxLeftOutRecords+1 || !strings.Contains(logs.String(), `error="reason 3" position=3`) && !strings.Contains(logs.String(), `position=3 error="reason 3"`) {
		t.Errorf("%d warnings, want %d with their attributes: %s", n, MaxLeftOutRecords+1, logs.String())
	}
}

func TestCheckCVEID(t *testing.T) {
	t.Parallel()
	for id, want := range map[string]error{
		"CVE-2026-0001": nil, "": errNoCVEID, "CVE-2026-X": errMalformedCVEID, "cve-2026-0001": errMalformedCVEID, " CVE-2026-0001": errMalformedCVEID,
	} {
		if got := CheckCVEID(id); !errors.Is(got, want) {
			t.Errorf("CheckCVEID(%q) = %v, want %v", id, got, want)
		}
	}
}
