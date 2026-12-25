// ABOUTME: Checks that the evaluation of a match in the transaction that writes its event agrees with the first evaluation.
// ABOUTME: Runs a rule for every field and operator, and for each kind of watchlist item, over the seeded corpus.
package alert_test

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/alert"
	"github.com/scarson/cvert-ops/internal/alert/dsl"
	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// recheckConditions holds, for each field and operator, a value that some CVEs of the corpus
// match and others do not.
var recheckConditions = map[string]map[string]string{
	"cve_id": {
		"eq": `"CVE-2021-44228"`, "neq": `"CVE-2021-44228"`, "in": `["CVE-2021-44228","CVE-2017-5638"]`,
		"not_in": `["CVE-2021-44228","CVE-2017-5638"]`, "regex": `"^(CVE|GHSA)-.*8"`,
	},
	"severity":                 {"eq": `"critical"`, "neq": `"critical"`, "in": `["high","critical"]`, "not_in": `["high","critical"]`},
	"cvss_v3_score":            {"gt": `7.5`, "gte": `9.8`, "lt": `7.5`, "lte": `7.5`, "eq": `9.8`, "neq": `9.8`},
	"cvss_v4_score":            {"gt": `8.7`, "gte": `9.2`, "lt": `8.7`, "lte": `8.7`, "eq": `9.3`, "neq": `9.3`},
	"epss_score":               {"gt": `0.9`, "gte": `0.9`, "lt": `0.1`, "lte": `0.1`, "eq": `0.94358`, "neq": `0.94358`},
	"date_published":           recheckDates("2021-12-10T00:00:00Z"),
	"date_modified_source_max": recheckDates("2026-03-15T22:42:30.084692Z"),
	"cwe_ids":                  {"contains_any": `["CWE-79","CWE-22"]`, "contains_all": `["CWE-20","CWE-502"]`},
	"in_cisa_kev":              {"eq": `true`},
	"kev_ransomware_use":       {"eq": `true`},
	"kev_date_added":           recheckDates("2024-01-08T00:00:00Z"),
	"kev_due_date":             recheckDates("2024-01-29T00:00:00Z"),
	"exploit_available":        {"eq": `true`},
	"affected.ecosystem":       {"eq": `"Debian:11"`, "neq": `"Debian:11"`, "in": `["Alpine","npm"]`, "not_in": `["Alpine","npm"]`},
	"affected.package":         {"contains": `"babel"`, "starts_with": `"php"`, "ends_with": `"log4j2"`, "eq": `"cacti"`, "in": `["cacti","jenkins"]`},
	"affected.cpe_product":     {"eq": `"google:chrome"`, "in": `["google:chrome","apache:log4j"]`},
	"description_primary":      {"contains": `"Chrome"`, "starts_with": `"Out of"`, "ends_with": `"."`, "regex": `"(?i)jwt|log4j"`},
	"fts_query":                {"matches": `"memory access"`},
}

// recheckDates compares a date field with date, a value that the field has in the corpus.
func recheckDates(date string) map[string]string {
	conditions := map[string]string{}
	for _, op := range []string{"gt", "gte", "lt", "lte", "eq", "neq"} {
		conditions[op] = `"` + date + `"`
	}
	return conditions
}

// TestEvaluation_RecheckAgreesWithFirstReading evaluates each rule over the whole corpus on the
// batch and EPSS paths. A rule's candidates are matched together, and each match is judged
// again on its own when its event is written, or with its page in a suspended organization.
// No CVE changes meanwhile, so the CVEs that a dry run matches are exactly those with an open
// event at the end. Each rule begins with an open event for every second CVE, so that matches
// are recorded and events are resolved.
func TestEvaluation_RecheckAgreesWithFirstReading(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tdb := testutil.NewCorpusDB(t)
	db := tdb.DB()
	ev, logBuf := newLoggedEvaluator(tdb, tdb.Store)
	orgID := tdb.MustCreateOrg(t, ctx, "RecheckAgreement").ID
	suspendedOrg := tdb.MustCreateOrg(t, ctx, "RecheckAgreementSuspended").ID
	setSuspended(t, db, suspendedOrg, true)

	ev.SetRunSlice(time.Hour)

	var corpus []store.AlertEventMatch
	rows, err := db.QueryContext(ctx, `SELECT cve_id, material_hash FROM cves ORDER BY cve_id`)
	if err != nil {
		t.Fatalf("read corpus: %v", err)
	}
	defer rows.Close() //nolint:errcheck // read to the end below
	for rows.Next() {
		var m store.AlertEventMatch
		if err := rows.Scan(&m.CVEID, &m.MaterialHash); err != nil {
			t.Fatalf("scan CVE: %v", err)
		}
		corpus = append(corpus, m)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("read corpus: %v", err)
	}

	type ruleCase struct {
		name, logic, conditions string
		items                   []store.CreateWatchlistItemParams
		epss                    bool
	}
	var cases []ruleCase
	for _, field := range dsl.ExportFieldDescriptions() {
		for _, op := range field.ValidOps {
			value, ok := recheckConditions[field.Name][op]
			if !ok {
				t.Errorf("no condition for %s %s", field.Name, op)
				continue
			}
			c := ruleCase{name: field.Name + " " + op, logic: "and", epss: field.Name == "epss_score"}
			c.conditions = fmt.Sprintf(`[{"field":%q,"operator":%q,"value":%s}]`, field.Name, op, value)
			if op == "regex" {
				c.conditions = c.conditions[:len(c.conditions)-1] + `,{"field":"date_published","operator":"gt","value":"2000-01-01T00:00:00Z"}]`
			}
			cases = append(cases, c)
		}
	}
	const all = `[{"field":"date_published","operator":"gt","value":"2000-01-01T00:00:00Z"}]`
	cases = append(cases,
		ruleCase{name: "or", logic: "or", conditions: `[{"field":"affected.package","operator":"eq","value":"cacti"},{"field":"severity","operator":"eq","value":"low"}]`},
		ruleCase{name: "two regexes", logic: "and", conditions: `[{"field":"cve_id","operator":"regex","value":"^CVE"},{"field":"description_primary","operator":"regex","value":"(?i)log4j"},{"field":"date_published","operator":"gt","value":"2000-01-01T00:00:00Z"}]`},
		ruleCase{name: "package list", logic: "and", conditions: all, items: []store.CreateWatchlistItemParams{packageItem("Debian:11", "cacti"), packageItem("Bitnami", "jenkins")}},
		ruleCase{name: "CPE list", logic: "and", conditions: all, items: []store.CreateWatchlistItemParams{cpeItem("cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*")}},
		ruleCase{name: "CVE list", logic: "and", conditions: all, items: []store.CreateWatchlistItemParams{cveItem("CVE-2021-44228")}},
	)

	type evaluated struct {
		name string
		id   uuid.UUID
		want int
	}
	var rules []evaluated
	for _, c := range cases {
		for _, org := range []uuid.UUID{orgID, suspendedOrg} {
			params := store.CreateAlertRuleParams{Name: uuid.NewString(), Logic: c.logic, Conditions: json.RawMessage(c.conditions), HasEpssCondition: c.epss, Status: "active"}
			if c.items != nil {
				params.WatchlistIds = []uuid.UUID{watchlistOf(t, ctx, tdb, org, c.items...)}
			}
			rule, err := tdb.CreateAlertRule(ctx, org, params)
			if err != nil {
				t.Fatalf("%s: CreateAlertRule: %v", c.name, err)
			}
			dry, err := ev.DryRun(ctx, rule.ID, org, alert.DryRunOptions{})
			if err != nil {
				t.Fatalf("%s: DryRun: %v", c.name, err)
			}
			if dry.MatchCount == 0 || dry.MatchCount >= len(corpus) {
				t.Errorf("%s: a dry run matches %d of %d CVEs, want some and not all", c.name, dry.MatchCount, len(corpus))
			}
			if _, err := tdb.RecordActivationAlertEvents(ctx, org, rule.ID, everySecond(corpus)); err != nil {
				t.Fatalf("%s: RecordActivationAlertEvents: %v", c.name, err)
			}
			rules = append(rules, evaluated{fmt.Sprintf("%s, suspended=%v", c.name, org == suspendedOrg), rule.ID, dry.MatchCount})
		}
	}

	if err := ev.EvaluateBatch(ctx); err != nil {
		t.Fatalf("EvaluateBatch: %v", err)
	}
	if err := ev.EvaluateEPSS(ctx); err != nil {
		t.Fatalf("EvaluateEPSS: %v", err)
	}
	if logBuf.Len() > 0 {
		t.Errorf("evaluation logged errors:\n%s", logBuf)
	}
	for _, r := range rules {
		open := queryCVEIDs(t, ctx, db, `SELECT cve_id FROM alert_events WHERE rule_id = $1 AND last_match_state ORDER BY cve_id`, r.id)
		if len(open) != r.want {
			t.Errorf("%s: %d CVEs have an open event, a dry run matches %d: %v", r.name, len(open), r.want, open)
		}
	}
}

// recordCounter is an evaluator's store that counts the matches passed to the event writers.
type recordCounter struct {
	store.AlertRuleStore
	matches int
}

func (s *recordCounter) RecordAlertEvent(ctx context.Context, orgID, ruleID uuid.UUID, cveID, materialHash string, payload json.RawMessage, recheck *store.AlertRecheck) (uuid.UUID, bool, error) {
	s.matches++
	return s.AlertRuleStore.RecordAlertEvent(ctx, orgID, ruleID, cveID, materialHash, payload, recheck)
}

func (s *recordCounter) RecordSuspendedOrgAlertEvents(ctx context.Context, orgID, ruleID uuid.UUID, matches []store.AlertEventMatch, recheck *store.AlertRecheck) (int64, bool, error) {
	s.matches += len(matches)
	return s.AlertRuleStore.RecordSuspendedOrgAlertEvents(ctx, orgID, ruleID, matches, recheck)
}

// TestEvaluateBatch_OpenEventIsNotWrittenAgain evaluates the same CVE twice. Each write judges
// the CVE again, which costs a query, and every batch run evaluates the CVEs of the rescan
// window again.
func TestEvaluateBatch_OpenEventIsNotWrittenAgain(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for _, suspended := range []bool{false, true} {
		t.Run(fmt.Sprintf("suspended=%v", suspended), func(t *testing.T) {
			t.Parallel()
			f := newResolutionFixture(t)
			rule := f.activeBoundRule(t, ctx, highScoreCondition)
			const cveID = "CVE-2026-95101"
			f.ingestScore(t, ctx, cveID, 9.0)
			setSuspended(t, f.tdb.DB(), f.orgID, suspended)
			counter := &recordCounter{AlertRuleStore: f.tdb.Store}
			ev, logBuf := f.evaluatorOver(counter)
			for run, want := range []int{1, 0} {
				counter.matches = 0
				if err := ev.EvaluateBatch(ctx); err != nil {
					t.Fatalf("EvaluateBatch: %v", err)
				}
				if counter.matches != want {
					t.Errorf("run %d wrote %d matches, want %d", run+1, counter.matches, want)
				}
			}
			if open, _ := eventStates(t, f.tdb.DB(), rule.ID, cveID); open != 1 {
				t.Errorf("%d open events, want 1", open)
			}
			if logBuf.Len() > 0 {
				t.Errorf("evaluation logged errors:\n%s", logBuf)
			}
		})
	}
}
