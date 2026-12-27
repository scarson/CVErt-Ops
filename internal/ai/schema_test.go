// ABOUTME: Tests for the DSL schema description builder used in NL search system prompts.
// ABOUTME: Validates field coverage, operator presence, determinism, and prompt version stability.
package ai_test

import (
	"strings"
	"testing"

	"github.com/scarson/cvert-ops/internal/ai"
)

func TestBuildSchemaDescription_ContainsAllFields(t *testing.T) {
	t.Parallel()
	desc := ai.BuildSchemaDescription()
	expectedFields := []string{
		"cve_id", "severity", "cvss_v3_score", "cvss_v4_score",
		"epss_score", "date_published", "date_modified_source_max",
		"cwe_ids", "in_cisa_kev", "exploit_available",
		"affected.ecosystem", "affected.package",
		"description_primary", "fts_query",
	}
	for _, f := range expectedFields {
		if !strings.Contains(desc, f) {
			t.Errorf("schema description missing field %q", f)
		}
	}
}

func TestBuildSchemaDescription_ContainsOperators(t *testing.T) {
	t.Parallel()
	desc := ai.BuildSchemaDescription()
	for _, op := range []string{"eq", "gte", "in", "contains", "matches"} {
		if !strings.Contains(desc, op) {
			t.Errorf("schema description missing operator %q", op)
		}
	}
}

func TestBuildSchemaDescription_Deterministic(t *testing.T) {
	t.Parallel()
	d1 := ai.BuildSchemaDescription()
	d2 := ai.BuildSchemaDescription()
	if d1 != d2 {
		t.Error("BuildSchemaDescription is not deterministic")
	}
}

func TestPromptVersion_Stable(t *testing.T) {
	t.Parallel()
	for name, version := range map[string]func() string{"query": ai.QueryPromptVersion, "summary": ai.SummaryPromptVersion} {
		v1, v2 := version(), version()
		if v1 != v2 {
			t.Errorf("%s prompt version not stable: %q vs %q", name, v1, v2)
		}
		if len(v1) != 8 {
			t.Errorf("%s prompt version length = %d, want 8", name, len(v1))
		}
	}
}

func TestBuildSchemaDescription_NullableAnnotation(t *testing.T) {
	t.Parallel()
	desc := ai.BuildSchemaDescription()
	// At least one nullable field should produce "Nullable: true".
	if !strings.Contains(desc, "Nullable: true") {
		t.Error("schema description missing Nullable annotation")
	}
}

func TestBuildSchemaDescription_EnumValues(t *testing.T) {
	t.Parallel()
	desc := ai.BuildSchemaDescription()
	// severity has enum values: critical, high, medium, low, none.
	if !strings.Contains(desc, "Values:") {
		t.Error("schema description missing Values annotation for enum fields")
	}
	if !strings.Contains(desc, "critical") {
		t.Error("schema description missing 'critical' enum value for severity")
	}
}

// TestBuildSchemaDescription_ProductAndPackageNotes checks the product field and
// the notes on product values, package correlation and exact package match.
func TestBuildSchemaDescription_ProductAndPackageNotes(t *testing.T) {
	t.Parallel()
	desc := ai.BuildSchemaDescription()
	for _, want := range []string{
		"affected.cpe_product (type: CPE vendor:product)",
		"- \"affected.cpe_product\" takes \"vendor:product\" from a CPE name, such as \"nodejs:node.js\".\n",
		"- In an \"and\" rule, \"affected.ecosystem\" and \"affected.package\" describe the same package, so name the package's ecosystem with it.\n",
		"- \"affected.package\" with \"eq\" matches a whole package name.\n",
	} {
		if !strings.Contains(desc, want) {
			t.Errorf("schema description missing %q", want)
		}
	}
}

// TestBuildSchemaDescription_KEVFieldNotes checks the KEV fields and the notes
// that describe ransomware use and the KEV dates' storage at 00:00 UTC.
func TestBuildSchemaDescription_KEVFieldNotes(t *testing.T) {
	t.Parallel()
	desc := ai.BuildSchemaDescription()
	for _, want := range []string{
		"- kev_ransomware_use (type: boolean)\n",
		"- kev_date_added (type: datetime (RFC 3339))\n",
		"- kev_due_date (type: datetime (RFC 3339))\n",
		"- \"kev_ransomware_use\" is true when CISA KEV lists known ransomware campaign use of the CVE, and false for every CVE not in KEV; for KEV entries without known ransomware use, combine \"kev_ransomware_use\" eq false with \"in_cisa_kev\" eq true.\n",
		"- \"kev_date_added\" and \"kev_due_date\" are the dates CISA added the CVE to KEV and set for remediation, at 00:00 UTC (e.g., \"2024-08-19T00:00:00Z\").\n",
	} {
		if !strings.Contains(desc, want) {
			t.Errorf("schema description missing %q", want)
		}
	}
}

// TestBuildSchemaDescription_TextSearchLimit checks that the model is told how many text search
// conditions a query may hold, which fields and operators count, and what to use instead.
func TestBuildSchemaDescription_TextSearchLimit(t *testing.T) {
	t.Parallel()
	want := "- A query holds at most 10 text search conditions: \"fts_query\", and contains, starts_with and ends_with on \"description_primary\" and \"affected.package\". To search for more words, put them in one \"fts_query\" value, joined with \"or\" when any of them is enough; to name several packages, use \"affected.package\" with \"in\".\n"
	if desc := ai.BuildSchemaDescription(); !strings.Contains(desc, want) {
		t.Errorf("schema description missing %q", want)
	}
}

func TestBuildSchemaDescription_FieldsSortedByName(t *testing.T) {
	t.Parallel()
	desc := ai.BuildSchemaDescription()
	// Extract field names from "- fieldname (type: ...)" lines.
	lines := strings.Split(desc, "\n")
	var fieldNames []string
	for _, l := range lines {
		if strings.HasPrefix(l, "- ") {
			paren := strings.Index(l, " (type:")
			if paren > 2 {
				fieldNames = append(fieldNames, l[2:paren])
			}
		}
	}
	if len(fieldNames) < 5 {
		t.Fatalf("expected at least 5 fields, got %d", len(fieldNames))
	}
	for i := 1; i < len(fieldNames); i++ {
		if fieldNames[i-1] > fieldNames[i] {
			t.Errorf("fields not sorted: %q > %q", fieldNames[i-1], fieldNames[i])
		}
	}
}

// TestBuildSchemaDescription_ListNote checks that the model is told what a list value must
// hold, because a query with an empty list or a null item is refused.
func TestBuildSchemaDescription_ListNote(t *testing.T) {
	t.Parallel()
	const note = "The value of in, not_in, contains_any and contains_all is an array of at least one string, and none of its items is null."
	if desc := ai.BuildSchemaDescription(); !strings.Contains(desc, note) {
		t.Errorf("schema description lacks %q", note)
	}
}
