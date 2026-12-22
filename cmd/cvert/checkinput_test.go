// ABOUTME: Tests of check's input reading: purl lines, and the strict decoding of JSON input,
// ABOUTME: which refuses every fault with its position before anything is sent.
package main

import (
	"errors"
	"strings"
	"testing"
)

func TestParsePurlsSkipsBlankAndCommentLines(t *testing.T) {
	items, err := parsePurls([]byte("# scanner output\r\npkg:npm/a@1.0.0\r\n\n   \n  pkg:npm/b@2.0.0  \n#pkg:npm/c@3\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 2 || deref(items[0].Purl) != "pkg:npm/a@1.0.0" || deref(items[1].Purl) != "pkg:npm/b@2.0.0" {
		t.Errorf("items = %+v, want the two purls in order", items)
	}
	for name, input := range map[string]string{"empty": "", "only comments and blanks": "# a\n\n  \n#b\n"} {
		if _, err := parsePurls([]byte(input)); err == nil || !strings.Contains(err.Error(), "no purl") {
			t.Errorf("%s: err = %v, want no purl", name, err)
		}
	}
}

func TestParsePurlsSkipsOneLeadingByteOrderMark(t *testing.T) {
	const bom = "\ufeff"
	for name, tc := range map[string]struct{ input, want string }{
		"before a purl":         {bom + "pkg:npm/a@1\npkg:npm/b@2\n", "pkg:npm/a@1 pkg:npm/b@2"},
		"before a comment":      {bom + "# scanner output\npkg:npm/a@1\n", "pkg:npm/a@1"},
		"only the first of two": {bom + bom + "pkg:npm/a@1\n", bom + "pkg:npm/a@1"},
		"not on a later line":   {"pkg:npm/a@1\n" + bom + "pkg:npm/b@2\n", "pkg:npm/a@1 " + bom + "pkg:npm/b@2"},
	} {
		items, err := parsePurls([]byte(tc.input))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		var got []string
		for _, it := range items {
			got = append(got, deref(it.Purl))
		}
		if strings.Join(got, " ") != tc.want {
			t.Errorf("%s: purls %q, want %q", name, got, tc.want)
		}
	}
	if _, err := parsePurls([]byte(bom)); err == nil || !strings.Contains(err.Error(), "no purl") {
		t.Errorf("only a byte order mark: err = %v, want no purl", err)
	}
}

func TestParseJSONItemsAcceptsBothShapes(t *testing.T) {
	for name, input := range map[string]string{
		"bare array": `[{"purl":"pkg:npm/a@1"}, {"ecosystem":"npm","name":"b","version":"2","id":"x"}, {"cpe":"cpe:2.3:a:v:p:1:*:*:*:*:*:*:*","version":null}]`,
		"envelope":   ` {"items": [{"purl":"pkg:npm/a@1"},{"ecosystem":"npm","name":"b","version":"2","id":"x"},{"cpe":"cpe:2.3:a:v:p:1:*:*:*:*:*:*:*","purl":null}]} `,
	} {
		items, err := parseJSONItems([]byte(input))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if len(items) != 3 || deref(items[0].Purl) != "pkg:npm/a@1" || deref(items[1].Ecosystem) != "npm" ||
			deref(items[1].Name) != "b" || deref(items[1].Version) != "2" || deref(items[1].Id) != "x" ||
			deref(items[2].Cpe) == "" || items[2].Version != nil || items[2].Purl != nil {
			t.Errorf("%s: items = %+v", name, items)
		}
	}
}

func TestParseJSONItemsRefusesEachFaultWithItsPosition(t *testing.T) {
	cases := []struct {
		name, input, want string
	}{
		{"not JSON", `[{"purl":`, "not valid JSON"},
		{"not JSON at all", `purls`, "not valid JSON"},
		{"text after the value", `[{"purl":"a"}] x`, "after the one JSON value"},
		{"a second value", `[{"purl":"a"}] []`, "after the one JSON value"},
		{"a string", `"pkg:npm/a@1"`, "array or an object"},
		{"a number", `42`, "array or an object"},
		{"null", `null`, "array or an object"},
		{"no items member", `{}`, "no items member"},
		{"items null", `{"items":null}`, "$.items is null"},
		{"items an object", `{"items":{"purl":"a"}}`, "$.items is not an array"},
		{"$schema", `{"$schema":"x","items":[{"purl":"a"}]}`, `"$schema"`},
		{"epss_threshold", `{"items":[{"purl":"a"}],"epss_threshold":0.5}`, `"epss_threshold"`},
		{"items repeated", `{"items":[{"purl":"a"}],"items":[{"purl":"b"}]}`, "repeated"},
		{"empty array", `[]`, "no item"},
		{"empty items", `{"items":[]}`, "no item"},
		{"an element that is a number", `[{"purl":"a"},1]`, "$[1] is not an object"},
		{"an element that is a string", `{"items":["pkg:npm/a@1"]}`, "$.items[0] is not an object"},
		{"a case variant", `[{"Purl":"a"}]`, `$[0]: "Purl" is not a member`},
		{"an unknown member", `[{"purl":"a","scope":"dev"}]`, `$[0]: "scope" is not a member`},
		{"a repeated member", `[{"purl":"a","purl":"b"}]`, `$[0]: "purl" is repeated`},
		{"a number member", `[{"purl":1}]`, "$[0].purl must be a string"},
		{"a boolean member", `[{"purl":"a","version":true}]`, "$[0].version must be a string"},
		{"an object member", `[{"id":{},"purl":"a"}]`, "$[0].id must be a string"},
		{"an array member", `[{"purl":["a"]}]`, "$[0].purl must be a string"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseJSONItems([]byte(tc.input))
			var ue *usageError
			if !errors.As(err, &ue) {
				t.Fatalf("err = %v, want a usage error", err)
			}
			if !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), "byte offset ") {
				t.Errorf("err = %q, want it to name %q and a byte position", err, tc.want)
			}
		})
	}
}

func TestParseJSONItemsNamesTheByteOfTheFault(t *testing.T) {
	_, err := parseJSONItems([]byte(`[{"purl":"a"}, {"purl":"b", "Version":"1"}]`))
	if err == nil || !strings.Contains(err.Error(), "byte offset 28") {
		t.Errorf("err = %v, want the fault at byte offset 28, where \"Version\" starts", err)
	}
}
