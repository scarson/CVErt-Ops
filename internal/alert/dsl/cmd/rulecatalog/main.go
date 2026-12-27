// ABOUTME: Generates the alert rule language reference the MCP rule tools describe, from the DSL's field registry
// ABOUTME: plus the rules the registry does not carry; run by go generate in internal/mcpserver, which commits the output.
package main

import (
	"bytes"
	"flag"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/scarson/cvert-ops/internal/alert/dsl"
)

// referenceFile is the generated file's name in internal/mcpserver.
const referenceFile = "rulelanguage.txt"

// header opens the reference.
const header = `Alert rule language (generated from the server's field registry; fields sorted by name).

A rule is {"logic": "and" or "or", "conditions": [...], "watchlist_ids": [...]}. conditions is a non-empty array of at most 100 objects, each with exactly the keys "field", "operator" and "value", spelled in lower case ("op" is not a key; any other key, or a key in another case, is refused).

Fields (name, value type, operators; enum values where the field has a fixed set):
`

// rules are the rules the registry does not carry: shapes, limits and how conditions combine.
const rules = `
Values:
- in, not_in, contains_any and contains_all take a JSON array of at least one string. An empty array, null for the array and a null item are each refused, on every field: leave a condition out to not filter on its field. Every other operator takes one value of the field's type: a number for a number field, an RFC 3339 string such as "2024-01-01T00:00:00Z" for a datetime field, true or false for a boolean field, a string otherwise.
- A boolean field takes only eq.
- A field marked nullable can lack a value on a CVE. No operator takes null as its value.
- A value of eq, neq, in, not_in, contains_any or contains_all must not start or end with white space. contains, starts_with, ends_with, regex and matches keep the spaces of their value.
- affected.ecosystem takes the listed base names, compared exactly (case included), and for a base that takes one, a release suffix after a colon, such as Debian:13 or Ubuntu:26.04:LTS.
- affected.package eq and in are exact matches: every name, each member of an in list included, must not be blank, and names are compared folded for the row's ecosystem (lower case, and for PyPI with runs of "-", "_" and "." treated as one separator).
- affected.cpe_product takes a literal CPE vendor:product pair as a CPE 2.3 name writes it, such as "nodejs:node.js": at most 255 characters of printable ASCII with no spaces, special characters escaped with a backslash as NVD writes them (in JSON, each backslash doubled: "notepad-plus-plus:notepad\\+\\+"), no "*", "-" or pattern with an unescaped "*" or "?", and no trailing unescaped backslash.
- One text value, an item of a list included, has at most 255 characters; a value of description_primary (contains, starts_with, ends_with) and of fts_query has at most 1000. A list holds at most 10000 values; a list of cwe_ids or affected.ecosystem holds at most 1000, and a rule names at most 1000 ecosystems in all its conditions together.
- A rule may hold at most 10 text search conditions: every fts_query condition, and every contains, starts_with and ends_with condition on description_primary and affected.package. To search for more words, put them in one fts_query value, joined with "or" when any of them is enough; to name several packages, use affected.package in.
- A rule may name at most 50 products in total: each condition's values are counted after normalisation and de-duplication within that condition, and the counts are summed, so the same product in two conditions counts twice.
- fts_query matches refuses an empty string.
- regex matches case-insensitively unless the pattern sets its own flags, such as (?-i). A pattern is at most 256 bytes.

How conditions combine:
- A regex is checked only on the CVEs the rule's other conditions or its watchlists select, so a regex rule needs a condition that narrows them, or watchlist IDs. The narrowing conditions are: severity eq or in; in_cisa_kev eq with the value true; date_published or date_modified_source_max gt, gte or eq; affected.ecosystem or affected.cpe_product eq or in; any affected.package condition; fts_query matches.
- An "or" rule cannot combine regex conditions with conditions of another operator: put the regex conditions in a rule of their own.
- Under "and", at most 10 set conditions: each affected.cpe_product and affected.package condition counts, and each positive affected.ecosystem condition (eq or in) counts only when the rule has no affected.package condition.
- Under "and", the positive affected.ecosystem conditions must hold on the same affected package row as each affected.package condition, while separate affected.package conditions may match different rows of the CVE. Positive ecosystem conditions beside a package condition that no ecosystem satisfies together are a validation error, not a rule that matches nothing.
- A negative ecosystem condition (neq or not_in) applies to the whole CVE: it means the CVE has no affected package row in that ecosystem.
- watchlist_ids restricts the rule to CVEs that match an item of those watchlists. It is an extra AND filter, also for an "or" rule.

Example, a package in one ecosystem:
{"logic": "and", "conditions": [{"field": "affected.ecosystem", "operator": "eq", "value": "npm"}, {"field": "affected.package", "operator": "eq", "value": "lodash"}, {"field": "cvss_v3_score", "operator": "gte", "value": 7}], "watchlist_ids": []}
`

// render returns the reference: the header, one entry per registered field sorted by
// name, and the rules.
func render() []byte {
	fields := dsl.ExportFieldDescriptions()
	sort.Slice(fields, func(i, j int) bool { return fields[i].Name < fields[j].Name })
	var b bytes.Buffer
	b.WriteString(header)
	for _, f := range fields {
		fmt.Fprintf(&b, "- %s (%s", f.Name, f.TypeDesc)
		if f.Nullable {
			b.WriteString(", nullable")
		}
		fmt.Fprintf(&b, "): %s", strings.Join(f.ValidOps, ", "))
		if len(f.EnumValues) > 0 {
			fmt.Fprintf(&b, "; values: %s", strings.Join(f.EnumValues, ", "))
		}
		b.WriteString(".\n")
	}
	b.WriteString(rules)
	return b.Bytes()
}

func main() {
	out := flag.String("o", "", "the file to write the reference to")
	flag.Parse()
	if *out == "" {
		fmt.Fprintln(os.Stderr, "rulecatalog: give -o FILE")
		os.Exit(2)
	}
	if err := os.WriteFile(*out, render(), 0o644); err != nil { //nolint:gosec // G306: a source file of the repository, read by everyone who builds it
		fmt.Fprintln(os.Stderr, "rulecatalog:", err)
		os.Exit(1)
	}
}
