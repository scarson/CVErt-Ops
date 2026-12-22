// ABOUTME: Tests the wording of json/v2 decode errors, for each JSON kind and each kind of target.
// ABOUTME: The errors come from real decodes, so a change in what the library reports fails here.
package jsontype_test

import (
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/jsontype"
)

type name string

// nested decodes itself with a decode of its own, as a type with UnmarshalJSONFrom can.
type nested int

func (n *nested) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	val, err := dec.ReadValue()
	if err != nil {
		return err
	}
	return jsonv2.Unmarshal(val, (*int)(n))
}

func TestMismatch(t *testing.T) {
	t.Parallel()
	type object struct {
		Text    name           `json:"text"`
		Pointer *string        `json:"pointer"`
		Number  int            `json:"number"`
		Small   uint8          `json:"small"`
		Score   float64        `json:"score"`
		Flag    bool           `json:"flag"`
		List    []string       `json:"list"`
		Objects []struct{}     `json:"objects"`
		Counts  map[string]int `json:"counts"`
		ID      uuid.UUID      `json:"id"`
		Time    time.Time      `json:"time"`
		Nested  nested         `json:"nested"`
	}
	for _, tc := range []struct{ body, pointer, want string }{
		{`5`, "", "must be an object, not a number"},
		{`[]`, "", "must be an object, not an array"},
		{`{"text":5}`, "/text", "must be a string, not a number"},
		{`{"text":true}`, "/text", "must be a string, not true or false"},
		{`{"text":false}`, "/text", "must be a string, not true or false"},
		{`{"text":{}}`, "/text", "must be a string, not an object"},
		{`{"text":["a"]}`, "/text", "must be a string, not an array"},
		{`{"pointer":1}`, "/pointer", "must be a string, not a number"},
		{`{"number":"5"}`, "/number", "must be a whole number, not a string"},
		{`{"number":1.5}`, "/number", "must be a whole number in the allowed range"},
		{`{"number":99999999999999999999}`, "/number", "must be a whole number in the allowed range"},
		{`{"small":300}`, "/small", "must be a whole number in the allowed range"},
		{`{"score":"high"}`, "/score", "must be a number, not a string"},
		{`{"score":1e999}`, "/score", "must be a number in the allowed range"},
		{`{"flag":"yes"}`, "/flag", "must be true or false, not a string"},
		{`{"list":{}}`, "/list", "must be an array, not an object"},
		{`{"list":["a",2]}`, "/list/1", "must be a string, not a number"},
		{`{"objects":[5]}`, "/objects/0", "must be an object, not a number"},
		{`{"counts":[]}`, "/counts", "must be an object, not an array"},
		{`{"id":"x"}`, "/id", "is not a valid value"},
		{`{"id":5}`, "/id", "must be a string, not a number"},
		{`{"time":"x"}`, "/time", "is not a valid value"},
		{`{"nested":"5"}`, "/nested", "must be a whole number, not a string"},
	} {
		err := jsonv2.Unmarshal([]byte(tc.body), new(object))
		semErr, ok := errors.AsType[*jsonv2.SemanticError](err)
		if !ok {
			t.Errorf("%s: error %v, want a *json.SemanticError", tc.body, err)
			continue
		}
		if got := jsontype.Mismatch(semErr); got != tc.want || string(semErr.JSONPointer) != tc.pointer {
			t.Errorf("%s: at %q: %q, want at %q: %q", tc.body, semErr.JSONPointer, got, tc.pointer, tc.want)
		}
		if got := jsontype.Mismatch(semErr); strings.Contains(got, "Go ") || strings.Contains(got, "json: ") {
			t.Errorf("%s: %q has the library's text", tc.body, got)
		}
	}
}
