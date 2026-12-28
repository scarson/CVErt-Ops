// ABOUTME: Tests that a JSON body cut short is told apart from one with a syntax error.
// ABOUTME: Covers every point a response array of records can end at.
package feed_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/scarson/cvert-ops/internal/feed"
)

func TestIsTruncatedJSON(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, body string
		want       bool
	}{
		{"after the opening bracket", `[`, true},
		{"inside a record", `[{"id":"a`, true},
		{"after a record", `[{"id":"a"}`, true},
		{"after a comma", `[{"id":"a"},`, true},
		{"whitespace after a comma", "[{\"id\":\"a\"},\n ", true},
		{"syntax error in a record", `[{"id":"a"},{INVALID},{"id":"b"}]`, false},
		{"missing comma", `[{"id":"a"} {"id":"b"}]`, false},
		{"wrong type of record", `[7]`, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			dec := json.NewDecoder(strings.NewReader(tt.body))
			if _, err := dec.Token(); err != nil {
				t.Fatalf("opening bracket: %v", err)
			}
			var err error
			for err == nil && dec.More() {
				err = dec.Decode(new(struct {
					ID string `json:"id"`
				}))
			}
			if err == nil {
				t.Fatal("decoded the body without an error")
			}
			if got := feed.IsTruncatedJSON(err); got != tt.want {
				t.Errorf("IsTruncatedJSON(%T %v) = %v, want %v", err, err, got, tt.want)
			}
		})
	}
}
