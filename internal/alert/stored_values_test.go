// ABOUTME: Integration tests for stored alert rules that cannot be evaluated: lists without values, refused queries.
// ABOUTME: On every evaluation path such a rule must go to status=error and record no alert event.
package alert_test

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/alert"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// TestStoredListWithoutValuesFailsClosed writes rules through the store, which does not check
// them. Read as SQL reads them, "not_in" and "contains_all" of nothing match every CVE, and a
// null beside a value is ignored or matches nothing.
func TestStoredListWithoutValuesFailsClosed(t *testing.T) {
	t.Parallel()
	const (
		noItem   = "value must list at least one item"
		nullList = "value must be an array of strings, not null"
		nullItem = "value[1] must be a string, not null"
	)
	rules := []struct{ logic, conditions, problem string }{
		{"and", `[{"field":"severity","operator":"not_in","value":[]}]`, noItem},
		{"and", `[{"field":"severity","operator":"in","value":["critical",null]}]`, nullItem},
		{"and", `[{"field":"cve_id","operator":"not_in","value":null}]`, nullList},
		{"and", `[{"field":"cwe_ids","operator":"contains_all","value":[]}]`, noItem},
		{"or", `[{"field":"severity","operator":"eq","value":"critical"},{"field":"affected.ecosystem","operator":"not_in","value":["npm",null]}]`, nullItem},
	}

	for path, evaluate := range map[string]func(ctx context.Context, ev *alert.Evaluator, orgID, ruleID uuid.UUID) error{
		"realtime": func(ctx context.Context, ev *alert.Evaluator, _, _ uuid.UUID) error {
			return ev.EvaluateRealtime(ctx, "CVE-2025-90031")
		},
		"batch": func(ctx context.Context, ev *alert.Evaluator, _, _ uuid.UUID) error {
			return ev.EvaluateBatch(ctx)
		},
		"activation": func(ctx context.Context, ev *alert.Evaluator, orgID, ruleID uuid.UUID) error {
			return ev.EvaluateActivation(ctx, ruleID, orgID)
		},
	} {
		t.Run(path, func(t *testing.T) {
			t.Parallel()
			tdb := testutil.NewTestDB(t)
			ctx := context.Background()
			ingestTargetedCVE(t, ctx, tdb, "CVE-2025-90031", "CRITICAL", time.Date(2025, 6, 1, 0, 0, 0, 0, time.UTC))
			orgID := tdb.MustCreateOrg(t, ctx, "stored values").ID
			status := "active"
			if path == "activation" {
				status = "activating"
			}
			store := func(logic, conditions string) uuid.UUID {
				id := mustRule(t, ctx, tdb.Store, orgID, logic, conditions, nil).ID
				if err := tdb.SetAlertRuleStatus(ctx, orgID, id, status); err != nil {
					t.Fatalf("set status: %v", err)
				}
				return id
			}

			for _, rule := range rules {
				id := store(rule.logic, rule.conditions)
				ev, logBuf := newLoggedEvaluator(tdb, tdb.Store)
				err := evaluate(ctx, ev, orgID, id)
				if err != nil && path != "activation" {
					t.Fatalf("%s: %v", rule.conditions, err)
				}
				if s := getRuleStatus(t, tdb.DB(), id); s != "error" {
					t.Errorf("%s: status = %q, want error", rule.conditions, s)
				}
				if n := countRuleEvents(t, ctx, tdb, id); n != 0 {
					t.Errorf("%s: %d alert events, want 0", rule.conditions, n)
				}
				said := logBuf.String()
				if err != nil {
					said += err.Error()
				}
				if !strings.Contains(said, rule.problem) || !strings.Contains(said, id.String()) {
					t.Errorf("%s: want the rule ID and %q in the log or the error, got %q", rule.conditions, rule.problem, said)
				}
			}

			// A sound rule still fires.
			sound := store("and", `[{"field":"severity","operator":"in","value":["critical"]}]`)
			ev, _ := newLoggedEvaluator(tdb, tdb.Store)
			if err := evaluate(ctx, ev, orgID, sound); err != nil {
				t.Fatalf("sound rule: %v", err)
			}
			if n := countRuleEvents(t, ctx, tdb, sound); n != 1 {
				t.Errorf("sound rule: %d alert events, want 1", n)
			}
		})
	}
}

// TestStoredRulesWithoutValuesDoNotDisturbOthers evaluates one change while many rules of two
// orgs cannot be evaluated. The sound rules among them fire in the same run, each broken rule
// is logged once, also when the CVE changes again, and rules that do not run are left alone.
func TestStoredRulesWithoutValuesDoNotDisturbOthers(t *testing.T) {
	t.Parallel()
	tdb := testutil.NewTestDB(t)
	ctx := context.Background()
	const cveID = "CVE-2025-90032"
	ingestTargetedCVE(t, ctx, tdb, cveID, "CRITICAL", time.Date(2025, 6, 1, 0, 0, 0, 0, time.UTC))

	const (
		noItem = `[{"field":"severity","operator":"not_in","value":[]}]`
		sound  = `[{"field":"severity","operator":"in","value":["critical"]}]`
	)
	store := func(orgID uuid.UUID, conditions, status string) uuid.UUID {
		id := mustRule(t, ctx, tdb.Store, orgID, "and", conditions, nil).ID
		if err := tdb.SetAlertRuleStatus(ctx, orgID, id, status); err != nil {
			t.Fatalf("set status: %v", err)
		}
		return id
	}
	broken := map[string][]uuid.UUID{} // by status
	var fires []uuid.UUID
	for _, name := range []string{"first org", "second org"} {
		orgID := tdb.MustCreateOrg(t, ctx, name).ID
		for range 10 {
			broken["active"] = append(broken["active"], store(orgID, noItem, "active"))
			fires = append(fires, store(orgID, sound, "active"))
		}
		for _, status := range []string{"activating", "disabled", "draft", "error"} {
			broken[status] = append(broken[status], store(orgID, noItem, status))
		}
	}

	ev, logBuf := newLoggedEvaluator(tdb, tdb.Store)
	for range 2 {
		if err := ev.EvaluateRealtime(ctx, cveID); err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range fires {
		if s, n := getRuleStatus(t, tdb.DB(), id), countRuleEvents(t, ctx, tdb, id); s != "active" || n != 1 {
			t.Errorf("sound rule: status %q with %d alert events, want active with 1", s, n)
		}
	}
	for status, ids := range broken {
		want, wantLines := status, 0
		if status == "active" {
			want, wantLines = "error", 1
		}
		for _, id := range ids {
			if s, n := getRuleStatus(t, tdb.DB(), id), countRuleEvents(t, ctx, tdb, id); s != want || n != 0 {
				t.Errorf("rule without values, %s before: status %q with %d alert events, want %q with none", status, s, n, want)
			}
			if n := linesWith(logBuf.String(), id.String()); n != wantLines {
				t.Errorf("rule without values, %s before: %d log lines, want %d", status, n, wantLines)
			}
		}
	}
}

// TestStoredRuleRefusedByDatabase evaluates a stored rule that compiles and whose query the
// database refuses, here through a limit set low. The rule goes to error on every path, its run
// is recorded, and the shared cursor moves on: the rule would fail again at the next run.
func TestStoredRuleRefusedByDatabase(t *testing.T) {
	t.Parallel()
	const cveID = "CVE-2025-90033"
	for path, evaluate := range map[string]func(ctx context.Context, ev *alert.Evaluator, orgID, ruleID uuid.UUID) error{
		"realtime": func(ctx context.Context, ev *alert.Evaluator, _, _ uuid.UUID) error {
			return ev.EvaluateRealtime(ctx, cveID)
		},
		"batch": func(ctx context.Context, ev *alert.Evaluator, _, _ uuid.UUID) error {
			return ev.EvaluateBatch(ctx)
		},
		"activation": func(ctx context.Context, ev *alert.Evaluator, orgID, ruleID uuid.UUID) error {
			return ev.EvaluateActivation(ctx, ruleID, orgID)
		},
	} {
		t.Run(path, func(t *testing.T) {
			t.Parallel()
			tdb := testutil.NewTestDB(t)
			ctx := context.Background()
			ingestTargetedCVE(t, ctx, tdb, cveID, "CRITICAL", time.Date(2025, 6, 1, 0, 0, 0, 0, time.UTC))
			orgID := tdb.MustCreateOrg(t, ctx, "refused query").ID
			status := "active"
			if path == "activation" {
				status = "activating"
			}
			store := func(conditions string) uuid.UUID {
				id := mustRule(t, ctx, tdb.Store, orgID, "and", conditions, nil).ID
				if err := tdb.SetAlertRuleStatus(ctx, orgID, id, status); err != nil {
					t.Fatalf("set status: %v", err)
				}
				return id
			}
			refused := store(`[{"field":"fts_query","operator":"matches","value":"` + strings.Repeat("a1 ", 1000) + `"}]`)
			sound := store(`[{"field":"severity","operator":"eq","value":"critical"}]`)

			db, err := sql.Open("pgx", tdb.URL+"&max_stack_depth=100kB")
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close() //nolint:errcheck // test cleanup
			var logBuf bytes.Buffer
			ev := alert.New(db, tdb.Store, alert.NewRuleCache(), slog.New(slog.NewTextHandler(&logBuf, nil)), 0)

			err = evaluate(ctx, ev, orgID, refused)
			if path == "activation" {
				if !errors.Is(err, alert.ErrQueryRefused) {
					t.Errorf("activation error = %v, want ErrQueryRefused", err)
				}
				err = evaluate(ctx, ev, orgID, sound)
			}
			if err != nil {
				t.Fatal(err)
			}
			if s, run := getRuleStatus(t, tdb.DB(), refused), getLatestRunStatus(t, tdb.DB(), refused); s != "error" || run != "error" {
				t.Errorf("refused rule: status %q, run %q, want error for both", s, run)
			}
			if s, n := getRuleStatus(t, tdb.DB(), sound), countRuleEvents(t, ctx, tdb, sound); s != "active" || n != 1 {
				t.Errorf("sound rule: status %q with %d alert events, want active with 1", s, n)
			}
			if path == "batch" && getCursorSince(t, tdb.DB(), "alert:batch").IsZero() {
				t.Error("the batch cursor is held by a rule that no later run can evaluate")
			}
			if path != "activation" && linesWith(logBuf.String(), refused.String()) != 1 {
				t.Errorf("want the refused rule in one log line, got %q", logBuf.String())
			}
		})
	}
}

func linesWith(text, part string) (n int) {
	for line := range strings.Lines(text) {
		if strings.Contains(line, part) {
			n++
		}
	}
	return n
}
