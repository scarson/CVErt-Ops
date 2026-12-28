// ABOUTME: Tests of the rule vocabulary generator, the drift test among them: the file committed in web/ must be exactly
// ABOUTME: what the generator writes from the live field registry, so a field change cannot leave the SPA behind.
package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/scarson/cvert-ops/internal/alert/dsl"
)

func TestUIVocabularyCurrent(t *testing.T) {
	t.Parallel()
	want, err := render()
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	path := filepath.Join("..", "..", "..", "..", "..", "web", "src", "lib", "alertRules", vocabularyFile)
	committed, err := os.ReadFile(path) //nolint:gosec // G304: a fixed path in the repository
	if err != nil {
		t.Fatalf("read the committed vocabulary: %v (regenerate it: go generate ./internal/alert/dsl/)", err)
	}
	if !bytes.Equal(committed, want) {
		t.Errorf("%s is not the generator's output for the current field registry: "+
			"regenerate it with go generate ./internal/alert/dsl/ (committed %d bytes, generated %d)", path, len(committed), len(want))
	}
}

func TestRender_EveryFieldOnce(t *testing.T) {
	t.Parallel()
	out, err := render()
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	fields := dsl.ExportFieldDescriptions()
	for _, f := range fields {
		if n := strings.Count(string(out), "{ name: '"+f.Name+"',"); n != 1 {
			t.Errorf("field %s appears %d times, want once", f.Name, n)
		}
	}
	if n := strings.Count(string(out), "{ name: '"); n != len(fields) {
		t.Errorf("%d fields written, want the registry's %d", n, len(fields))
	}
}

func TestValueType(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		typeDesc string
		enum     []string
		want     string // "" wants an error
	}{
		{"number", nil, "number"},
		{"string array", nil, "stringList"},
		{"affected product", []string{"npm"}, "ecosystem"},
		{"affected product", nil, "text"},
		{"hologram", nil, ""},
		{"", nil, ""},
	} {
		got, err := valueType(dsl.FieldDescription{Name: "f", TypeDesc: tc.typeDesc, EnumValues: tc.enum})
		if got != tc.want || (err != nil) != (tc.want == "") {
			t.Errorf("valueType(%q, %v) = %q, %v; want %q", tc.typeDesc, tc.enum, got, err, tc.want)
		}
	}
}
