// ABOUTME: LLMClient interface and supporting types for AI-powered features.
// ABOUTME: Abstracts vendor (Gemini) behind an interface for testability.
package ai

import (
	"context"
	"encoding/json"
	"errors"
)

// ErrAnswerCut is wrapped by the error for an answer that reached its token limit before the
// model had finished it.
var ErrAnswerCut = errors.New("the answer was cut off at its token limit")

// ErrModelNotFound is wrapped by the error for a call to a model that the vendor does not have,
// or no longer has.
var ErrModelNotFound = errors.New("the model does not exist or was shut down")

// ErrAnswerUnread is wrapped by the error for a call that the vendor answered with something
// that cannot be read. Its token counts are unknown, and the vendor may bill it.
var ErrAnswerUnread = errors.New("the response cannot be read")

// LLMClient abstracts the LLM vendor for structured query generation and
// CVE summarization. An answer that the model did not finish (blocked, or cut off
// at its token limit, which is ErrAnswerCut) is an error. Its text must not be in the
// error, and the result beside the error still carries the token counts, which the
// vendor bills.
type LLMClient interface {
	// GenerateStructuredQuery sends a natural language query with a schema
	// description and returns structured DSL JSON.
	GenerateStructuredQuery(ctx context.Context, prompt string) (GenerateResult, error)
	// Summarize generates a plain-text summary of a CVE from structured input.
	Summarize(ctx context.Context, input CVESummaryInput) (SummarizeResult, error)
}

// GenerateResult holds the LLM response for a structured query request.
type GenerateResult struct {
	QueryJSON    json.RawMessage
	InputTokens  int
	OutputTokens int
}

// SummarizeResult holds the LLM response for a summarization request.
type SummarizeResult struct {
	Summary      string
	InputTokens  int
	OutputTokens int
}

// CVESummaryInput contains the sanitized CVE fields sent to the LLM.
type CVESummaryInput struct {
	CVEID            string   `json:"cve_id"`
	Severity         string   `json:"severity"`
	CVSSV3Score      *float64 `json:"cvss_v3_score,omitempty"`
	CVSSV4Score      *float64 `json:"cvss_v4_score,omitempty"`
	EPSSScore        *float64 `json:"epss_score,omitempty"`
	CWEIDs           []string `json:"cwe_ids,omitempty"`
	AffectedPackages []string `json:"affected_packages,omitempty"` // as "name (ecosystem)"
	// AffectedPackagesOmitted counts the affected packages that AffectedPackages leaves out.
	AffectedPackagesOmitted int    `json:"affected_packages_omitted,omitempty"`
	Description             string `json:"description"`
	InCISAKEV               bool   `json:"in_cisa_kev"`
	ExploitAvailable        bool   `json:"exploit_available"`
}
