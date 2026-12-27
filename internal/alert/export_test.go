// ABOUTME: Test-only setters on Evaluator, compiled into this package's test binary alone.
// ABOUTME: Tests set the evaluator's clock, shorten the dry-run statement timeout and shrink the chunk size and candidate cap through them.
package alert

import (
	"fmt"
	"time"

	"github.com/scarson/cvert-ops/internal/alert/dsl"
)

// SetChunkSize replaces the number of candidates that evaluateRuleInChunks and
// evaluateChangedCVEs give each evaluateRule call, so a test can split a few candidates into
// several chunks.
func (e *Evaluator) SetChunkSize(n int) {
	e.chunkSize = n
}

// SetRunSlice replaces how long a batch or EPSS run starts chunks. With 0, a run evaluates one
// chunk.
func (e *Evaluator) SetRunSlice(d time.Duration) {
	e.runSlice = d
}

// SetClock replaces the clock a dry-run reads once per call to end its look-back window, and
// an activation scan reads at the start and end of each pass over the changed CVEs.
func (e *Evaluator) SetClock(now func() time.Time) {
	e.now = now
}

// SetDryRunTimeoutMS replaces the statement timeout of the dry-run transaction.
func (e *Evaluator) SetDryRunTimeoutMS(ms int) {
	e.dryRunTimeoutMS = ms
}

// SetCandidateCap replaces the candidate cap and, with it, the chunk size, so a test can
// cross the cap with a few CVEs. It panics if n is not positive. A test that runs an
// activation scan must not use it: the scan does not act on a partial page, so a cap below
// its page size would drop candidates without failing.
func (e *Evaluator) SetCandidateCap(n int) {
	if n <= 0 {
		panic(fmt.Sprintf("SetCandidateCap(%d): the cap must be positive", n))
	}
	e.maxCandidates = n
	e.chunkSize = n
}

// candidateQuery builds the statement queryCandidates runs for an evaluator with the cap
// New sets. The keptingest measurements build their statements with it.
func candidateQuery(compiled *dsl.CompiledRule, candidateIDs []string) (string, []any, error) {
	return candidateSelect(compiled, candidateIDs, candidateColumns, candidateCap)
}
