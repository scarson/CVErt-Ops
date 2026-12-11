// ABOUTME: Test-only setters on Evaluator, compiled into this package's test binary alone.
// ABOUTME: Tests fix the dry-run clock and shorten the dry-run statement timeout through them.
package alert

import "time"

// SetClock replaces the clock a dry-run reads once per call to end its look-back window.
func (e *Evaluator) SetClock(now func() time.Time) {
	e.now = now
}

// SetDryRunTimeoutMS replaces the statement timeout of the dry-run transaction.
func (e *Evaluator) SetDryRunTimeoutMS(ms int) {
	e.dryRunTimeoutMS = ms
}
