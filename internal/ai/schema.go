// ABOUTME: Generates the DSL schema description for the NL search system prompt.
// ABOUTME: Iterates the DSL field registry in deterministic order for stable prompt versioning.
package ai

import (
	"crypto/sha256"
	"fmt"
	"sort"
	"strings"
	"sync"

	"github.com/scarson/cvert-ops/internal/alert/dsl"
)

var (
	schemaOnce     sync.Once
	schemaDesc     string
	queryPromptVer string
)

// BuildSchemaDescription generates a text description of all queryable
// fields, their types, valid operators, and enum values. The output is
// deterministic (sorted by field name) so that the prompt version hash
// is stable across process restarts.
func BuildSchemaDescription() string {
	schemaOnce.Do(buildSchema)
	return schemaDesc
}

// QueryPromptVersion returns the version of the NL search system prompt. It
// changes automatically when the schema changes.
func QueryPromptVersion() string {
	schemaOnce.Do(buildSchema)
	return queryPromptVer
}

// SummaryPromptVersion returns the version of the summary system prompt.
func SummaryPromptVersion() string {
	return promptVersion(summarizeSystemPrompt)
}

// promptVersion returns the first 8 hex characters of the SHA-256 hash of a
// system prompt. It is part of the cache key, so an answer is served only for
// the prompt that produced it.
func promptVersion(prompt string) string {
	h := sha256.Sum256([]byte(prompt))
	return fmt.Sprintf("%x", h[:4])
}

func buildSchema() {
	fields := dsl.ExportFieldDescriptions()
	sort.Slice(fields, func(i, j int) bool {
		return fields[i].Name < fields[j].Name
	})

	var b strings.Builder
	b.WriteString("You translate natural language queries about CVEs into structured JSON.\n")
	b.WriteString("Output a JSON object with \"logic\" (\"and\" or \"or\") and \"conditions\" array.\n")
	b.WriteString("Each condition has \"field\", \"operator\", and \"value\".\n\n")
	b.WriteString("Available fields:\n\n")

	for _, f := range fields {
		fmt.Fprintf(&b, "- %s (type: %s)\n", f.Name, f.TypeDesc)
		fmt.Fprintf(&b, "  Operators: %s\n", strings.Join(f.ValidOps, ", "))
		if len(f.EnumValues) > 0 {
			fmt.Fprintf(&b, "  Values: %s\n", strings.Join(f.EnumValues, ", "))
		}
		if f.Nullable {
			b.WriteString("  Nullable: true\n")
		}
		b.WriteByte('\n')
	}

	b.WriteString("Notes:\n")
	b.WriteString("- Use \"fts_query\" with \"matches\" for full-text search across CVE descriptions.\n")
	fmt.Fprintf(&b, "- A query holds at most %d text search conditions: \"fts_query\", and contains, starts_with and ends_with on \"description_primary\" and \"affected.package\". To search for more words, put them in one \"fts_query\" value, joined with \"or\" when any of them is enough; to name several packages, use \"affected.package\" with \"in\".\n", dsl.MaxTextSearches)
	b.WriteString("- Use \"severity\" with values: critical, high, medium, low, none.\n")
	b.WriteString("- Date values must be RFC 3339 format (e.g., \"2024-01-01T00:00:00Z\").\n")
	b.WriteString("- For numeric ranges, use gte/lte (e.g., cvss_v3_score gte 7.0).\n")
	b.WriteString("- The value of in, not_in, contains_any and contains_all is an array of at least one string, and none of its items is null. Leave a condition out rather than give it an empty array.\n")
	b.WriteString("- Use \"and\" logic unless the user explicitly says \"or\".\n")
	b.WriteString("- \"affected.cpe_product\" takes \"vendor:product\" from a CPE name, such as \"nodejs:node.js\".\n")
	b.WriteString("- In an \"and\" rule, \"affected.ecosystem\" and \"affected.package\" describe the same package, so name the package's ecosystem with it.\n")
	b.WriteString("- \"affected.package\" with \"eq\" matches a whole package name.\n")
	b.WriteString("- \"kev_ransomware_use\" is true when CISA KEV lists known ransomware campaign use of the CVE, and false for every CVE not in KEV; for KEV entries without known ransomware use, combine \"kev_ransomware_use\" eq false with \"in_cisa_kev\" eq true.\n")
	b.WriteString("- \"kev_date_added\" and \"kev_due_date\" are the dates CISA added the CVE to KEV and set for remediation, at 00:00 UTC (e.g., \"2024-08-19T00:00:00Z\").\n")

	schemaDesc = b.String()
	queryPromptVer = promptVersion(schemaDesc)
}
