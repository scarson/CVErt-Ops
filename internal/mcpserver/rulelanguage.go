// ABOUTME: The alert rule language reference that validate_rule and dry_run_rule describe, embedded from a file the
// ABOUTME: generator in internal/alert/dsl/cmd/rulecatalog writes; this package never imports the DSL itself.
package mcpserver

import _ "embed"

// ruleLanguageReference is the generated reference: every registered field with its type,
// operators and values, and the rules the registry does not carry. TestRuleCatalogCurrent
// (internal/alert/dsl/cmd/rulecatalog) fails when it differs from the live registry.
//
//go:generate go run ../alert/dsl/cmd/rulecatalog -o rulelanguage.txt
//go:embed rulelanguage.txt
var ruleLanguageReference string
