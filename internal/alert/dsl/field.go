// ABOUTME: Field registry for the alert DSL — maps field names to kinds, SQL expressions, and valid operators.
// ABOUTME: Used by the validator (semantic checks) and compiler (SQL/PostFilter generation).
package dsl

import (
	"slices"

	"github.com/scarson/cvert-ops/internal/ecosystem"
)

type fieldKind int

const (
	kindString   fieldKind = iota // eq/neq/in/not_in; string scalar or array
	kindEnum                      // eq/neq/in/not_in; validated against enumValues
	kindFloat                     // gt/gte/lt/lte/eq/neq; float64 value
	kindTime                      // gt/gte/lt/lte/eq/neq; RFC 3339 string → time.Time
	kindBool                      // eq only; bool value
	kindStrArray                  // contains_any/contains_all; []string value
	kindText                      // contains/starts_with/ends_with/regex; string value
	kindAffected                  // EXISTS subquery on cve_affected_packages
	kindFTS                       // matches; websearch_to_tsquery
	kindProduct                   // affected.cpe_product: eq/in; CPE vendor:product
)

type fieldSpec struct {
	kind       fieldKind
	sqlExpr    string // unaliased column reference; empty for kindAffected
	validOps   []string
	nullable   bool
	enumValues []string // non-nil for kindEnum and kindAffected with enum sub-fields
}

var severityEnum = []string{"critical", "high", "medium", "low", "none"}
var ecosystemEnum = ecosystem.Names()

var numericOps = []string{"gt", "gte", "lt", "lte", "eq", "neq"}
var setOps = []string{"eq", "neq", "in", "not_in"}
var arrayOps = []string{"contains_any", "contains_all"}
var textOps = []string{"contains", "starts_with", "ends_with", "regex"}

// packageOps adds exact match to the substring operators: eq and in compare
// names after folding for the row's ecosystem (ecosystem.FoldPackageName).
var packageOps = []string{"contains", "starts_with", "ends_with", "eq", "in"}
var ftsOps = []string{"matches"}

// TextSearchOps are the operators that look for a text inside a text, on every field that takes
// them. A rule holds at most MaxTextSearches conditions with one. A regex is not among them: it
// is checked in this process, on the CVEs that the other conditions select.
var TextSearchOps = []string{"contains", "starts_with", "ends_with", "matches"}

// fields is the authoritative registry of all supported DSL fields.
var fields = map[string]fieldSpec{
	"cve_id": {kindString, "cves.cve_id", append(setOps, "regex"), false, nil},
	// Rule values are lowercase, and feeds store severity in either case.
	"severity":                 {kindEnum, "lower(cves.severity)", setOps, false, severityEnum},
	"cvss_v3_score":            {kindFloat, "cves.cvss_v3_score", numericOps, true, nil},
	"cvss_v4_score":            {kindFloat, "cves.cvss_v4_score", numericOps, true, nil},
	"epss_score":               {kindFloat, "cves.epss_score", numericOps, true, nil},
	"date_published":           {kindTime, "cves.date_published", numericOps, true, nil},
	"date_modified_source_max": {kindTime, "cves.date_modified_source_max", numericOps, false, nil},
	"cwe_ids":                  {kindStrArray, "cves.cwe_ids", arrayOps, false, nil},
	"in_cisa_kev":              {kindBool, "cves.in_cisa_kev", []string{"eq"}, false, nil},
	"kev_ransomware_use":       {kindBool, "cves.kev_ransomware_use", []string{"eq"}, false, nil},
	"kev_date_added":           {kindTime, "cves.kev_date_added", numericOps, true, nil}, // a calendar date, stored at 00:00 UTC
	"kev_due_date":             {kindTime, "cves.kev_due_date", numericOps, true, nil},   // a calendar date, stored at 00:00 UTC
	"exploit_available":        {kindBool, "cves.exploit_available", []string{"eq"}, false, nil},
	"affected.ecosystem":       {kindAffected, "", setOps, false, ecosystemEnum},
	"affected.package":         {kindAffected, "", packageOps, false, nil},
	"affected.cpe_product":     {kindProduct, "", []string{"eq", "in"}, false, nil},
	"description_primary":      {kindText, "cves.description_primary", textOps, false, nil},
	"fts_query":                {kindFTS, "", ftsOps, false, nil},
}

// Limits on the values of a condition, which bound the work of one rule's query. Validate applies
// them to a new rule. Compile does not: a stored rule over one is evaluated as long as the
// database takes it.
const (
	// maxTextLength is for a text to find in a description, and for a search text.
	maxTextLength = 1000
	// maxValueLength is for any other text value: an identifier, a name or a time.
	maxValueLength = 255
	// maxListItems is for a list whose values are looked up in a hash table or an index.
	maxListItems = 10000
	// maxComparedItems is for a list of CWE IDs or ecosystems, whose values are compared one by
	// one, and for the ecosystem values of all of a rule's conditions together.
	maxComparedItems = 1000
)

// valueLimits returns the most characters of one value of the field and the most values of a
// list, each 0 when there is none to apply here: a number is not text, and products are limited
// by their parser and for the whole rule. A regex pattern has a limit of its own (maxRegexLength).
func (s fieldSpec) valueLimits() (length, items int) {
	length, items = maxValueLength, maxListItems
	switch s.kind {
	case kindFloat, kindBool:
		length = 0
	case kindProduct: // check.ParseProductValue and maxProducts
		return 0, 0
	case kindText, kindFTS:
		length = maxTextLength
	case kindStrArray:
		items = maxComparedItems
	case kindAffected:
		if s.enumValues != nil { // affected.ecosystem
			items = maxComparedItems
		}
	}
	return length, items
}

// FieldDescription describes a queryable field for external consumers.
type FieldDescription struct {
	Name       string
	TypeDesc   string
	ValidOps   []string
	EnumValues []string
	Nullable   bool
	MaxLength  int // the most characters of one value; 0 when the value is not text or its parser has the limit
	MaxItems   int // the most values of a list; 0 when the field takes none or limits them for the whole rule
}

// ExportFieldDescriptions returns a description of every registered field.
func ExportFieldDescriptions() []FieldDescription {
	result := make([]FieldDescription, 0, len(fields))
	for name, spec := range fields {
		fd := FieldDescription{
			Name:     name,
			ValidOps: spec.validOps,
			Nullable: spec.nullable,
		}
		fd.MaxLength, fd.MaxItems = spec.valueLimits()
		if !slices.ContainsFunc(spec.validOps, takesList) {
			fd.MaxItems = 0
		}
		switch spec.kind {
		case kindFloat:
			fd.TypeDesc = "number"
		case kindTime:
			fd.TypeDesc = "datetime (RFC 3339)"
		case kindBool:
			fd.TypeDesc = "boolean"
		case kindString:
			fd.TypeDesc = "string"
		case kindEnum:
			fd.TypeDesc = "enum"
			fd.EnumValues = spec.enumValues
		case kindStrArray:
			fd.TypeDesc = "string array"
		case kindText:
			fd.TypeDesc = "text"
		case kindAffected:
			fd.TypeDesc = "affected product"
			fd.EnumValues = spec.enumValues
		case kindFTS:
			fd.TypeDesc = "full-text search"
		case kindProduct:
			fd.TypeDesc = "CPE vendor:product"
		}
		result = append(result, fd)
	}
	return result
}
