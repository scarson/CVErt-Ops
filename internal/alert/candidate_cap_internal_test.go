// ABOUTME: Tests of the candidate cap itself: the value New sets, the test-only setter, and the
// ABOUTME: SQL LIMIT each candidate statement carries. The runs over the cap are tested elsewhere.
package alert

import (
	"log/slog"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/alert/dsl"
)

func newUnconnectedEvaluator() *Evaluator {
	return New(nil, nil, nil, slog.New(slog.DiscardHandler), 0)
}

// TestNew_CandidateCapIsFiveThousand checks the cap and the chunk size of an evaluator
// built as production builds it (PLAN.md §10.2 sets the cap), and that an activation page
// fits under the cap: the activation scan does not act on a partial page.
func TestNew_CandidateCapIsFiveThousand(t *testing.T) {
	t.Parallel()
	e := newUnconnectedEvaluator()
	if e.maxCandidates != 5000 {
		t.Errorf("maxCandidates = %d, want 5000", e.maxCandidates)
	}
	if e.chunkSize != 5000 {
		t.Errorf("chunkSize = %d, want 5000", e.chunkSize)
	}
	if activationBatch > e.maxCandidates {
		t.Errorf("activation page of %d CVEs does not fit under the candidate cap %d", activationBatch, e.maxCandidates)
	}
}

func TestSetCandidateCap(t *testing.T) {
	t.Parallel()
	t.Run("sets the cap and the chunk size together", func(t *testing.T) {
		e := newUnconnectedEvaluator()
		e.SetCandidateCap(3)
		if e.maxCandidates != 3 || e.chunkSize != 3 {
			t.Errorf("maxCandidates = %d, chunkSize = %d; want 3 and 3", e.maxCandidates, e.chunkSize)
		}
	})
	for _, n := range []int{0, -1} {
		t.Run("refuses "+map[int]string{0: "zero", -1: "a negative cap"}[n], func(t *testing.T) {
			e := newUnconnectedEvaluator()
			func() {
				defer func() {
					if recover() == nil {
						t.Errorf("SetCandidateCap(%d) did not panic", n)
					}
				}()
				e.SetCandidateCap(n)
			}()
			if e.maxCandidates != 5000 || e.chunkSize != 5000 {
				t.Errorf("maxCandidates = %d, chunkSize = %d after a refused cap; want both unchanged at 5000", e.maxCandidates, e.chunkSize)
			}
		})
	}
}

// TestCandidateSelect_LimitIsOnePastCap checks the LIMIT each path's statement sends to
// Postgres. The overflow check counts the rows it is given, so a LIMIT far above the cap
// changes no result and only this test would show it.
func TestCandidateSelect_LimitIsOnePastCap(t *testing.T) {
	t.Parallel()
	conditions, err := dsl.ParseConditions([]byte(`[{"field":"cvss_v3_score","operator":"gte","value":1.0}]`))
	if err != nil {
		t.Fatalf("ParseConditions: %v", err)
	}
	compiled, err := dsl.Compile(dsl.Rule{Logic: dsl.LogicAnd, Conditions: conditions}, uuid.New(), 1, uuid.New(), nil)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	defaultQuery, _, err := candidateQuery(compiled, nil)
	if err != nil {
		t.Fatalf("candidateQuery: %v", err)
	}
	if !strings.HasSuffix(defaultQuery, " LIMIT 5001") {
		t.Errorf("dry-run statement at the default cap does not end in LIMIT 5001: %s", defaultQuery)
	}

	ids := []string{"CVE-2026-1000"}
	paths := []struct {
		name         string
		candidateIDs []string
		columns      []string
	}{
		{"evaluation", ids, evaluationColumns},
		{"dry-run", nil, candidateColumns},
		{"look-back", nil, lookbackColumns},
	}
	for _, p := range paths {
		for _, limit := range []struct {
			maxCandidates int
			want          string
		}{{candidateCap, " LIMIT 5001"}, {3, " LIMIT 4"}} {
			t.Run(p.name+limit.want, func(t *testing.T) {
				query, _, err := candidateSelect(compiled, p.candidateIDs, p.columns, limit.maxCandidates)
				if err != nil {
					t.Fatalf("candidateSelect: %v", err)
				}
				if !strings.HasSuffix(query, limit.want) {
					t.Errorf("statement for a cap of %d does not end in %q: %s", limit.maxCandidates, limit.want, query)
				}
			})
		}
	}
}
