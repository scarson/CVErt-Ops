// ABOUTME: Test-only setters on Evaluator, compiled into this package's test binary alone.
// ABOUTME: Tests fix the dry-run clock, shorten the dry-run statement timeout and shrink the batch chunk size through them.
package alert

import "time"

// SetChunkSize replaces the number of candidates evaluateRuleInChunks gives each
// evaluateRule call, so a test can split a few candidates into several chunks.
func (e *Evaluator) SetChunkSize(n int) {
	e.chunkSize = n
}

// SetClock replaces the clock a dry-run reads once per call to end its look-back window.
func (e *Evaluator) SetClock(now func() time.Time) {
	e.now = now
}

// SetDryRunTimeoutMS replaces the statement timeout of the dry-run transaction.
func (e *Evaluator) SetDryRunTimeoutMS(ms int) {
	e.dryRunTimeoutMS = ms
}
