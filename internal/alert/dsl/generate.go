// ABOUTME: Generates the SPA's rule vocabulary from the field registry.
// ABOUTME: A test in cmd/uivocabulary fails when the committed file is out of step with the registry.
package dsl

//go:generate go run ./cmd/uivocabulary -o ../../../web/src/lib/alertRules/vocabulary.gen.ts
