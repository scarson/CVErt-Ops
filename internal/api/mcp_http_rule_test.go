// ABOUTME: TestMCPHTTP's rule tool cases over the corpus database: a saved rule listed and dry-run, the same rule
// ABOUTME: unsaved, validation beside a dry-run for a missing or foreign watchlist, no event written, no watch-key access.
package api

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/mcpserver"
	"github.com/scarson/cvert-ops/internal/store"
)

func testMCPHTTPRuleTools(t *testing.T, f *mcpHTTPFixture, endpoint string) {
	ctx := context.Background()
	orgID, userID := f.newOrg(t, "owner", 600)
	key := f.newKey(t, orgID, userID, "member", "full")
	rule, err := f.db.CreateAlertRule(ctx, orgID, store.CreateAlertRuleParams{Name: "log4shell", Logic: "and",
		Conditions: json.RawMessage(log4shellConditions), Status: "active"})
	if err != nil {
		t.Fatalf("create rule: %v", err)
	}
	eventsBefore, err := f.db.ListAlertEvents(ctx, orgID, store.ListAlertEventsParams{Limit: 100})
	if err != nil {
		t.Fatalf("list events: %v", err)
	}
	session, _ := connectWithKey(t, t.Context(), endpoint, key.raw, "")

	// The saved rule is listed with its whole definition.
	res, got := callMCPTool(t, session, mcpserver.ToolListRules, map[string]any{"status": "active"})
	items, _ := got["items"].([]any)
	if res.IsError || len(items) != 1 {
		t.Fatalf("list_rules = %v (error %v), want the one active rule", got, res.IsError)
	}
	entry := items[0].(map[string]any)
	conditions, _ := json.Marshal(entry["conditions"])
	if entry["id"] != rule.ID.String() || entry["definition_complete"] != true || string(conditions) != log4shellConditions {
		t.Errorf("listed rule %v, want %s with its whole definition", entry, rule.ID)
	}

	// The saved rule and the same rule unsaved find the one analysed record, none published
	// in the last 30 days.
	saved := map[string]any{"rule_id": rule.ID.String(), "lookback_days": 30}
	unsaved := map[string]any{"rule": map[string]any{"logic": "and", "conditions": json.RawMessage(log4shellConditions)}, "lookback_days": 30}
	for name, args := range map[string]map[string]any{"saved": saved, "unsaved": unsaved} {
		res, got := callMCPTool(t, session, mcpserver.ToolDryRunRule, args)
		samples, _ := got["sample_cves"].([]any)
		lookback, _ := got["lookback"].(map[string]any)
		if res.IsError || got["match_count"] != float64(1) || got["partial"] != false || len(samples) != 1 ||
			samples[0].(map[string]any)["cve_id"] != "CVE-2021-44228" {
			t.Errorf("%s dry-run = %v (error %v), want one match, CVE-2021-44228", name, got, res.IsError)
		}
		if lookback["partial"] != false || lookback["total"] != float64(0) || lookback["days"] != float64(30) {
			t.Errorf("%s dry-run lookback = %v, want a complete 30-day window with no match", name, lookback)
		}
	}

	// Validation counts watchlist IDs; the unsaved dry-run checks them: a missing and a
	// foreign watchlist are valid to the one and refused by the other.
	otherOrg, _ := f.newOrg(t, "owner", 0)
	foreign := f.watchlist(t, otherOrg, "foreign")
	for name, id := range map[string]string{"missing": uuid.NewString(), "foreign": foreign.String()} {
		ids := []any{id}
		res, got := callMCPTool(t, session, mcpserver.ToolValidateRule, map[string]any{"logic": "and",
			"conditions": json.RawMessage(log4shellConditions), "watchlist_ids": ids})
		if res.IsError || got["valid"] != true {
			t.Errorf("validation with a %s watchlist = %v (error %v), want valid", name, got, res.IsError)
		}
		res, got = callMCPTool(t, session, mcpserver.ToolDryRunRule, map[string]any{"rule": map[string]any{"logic": "and",
			"conditions": json.RawMessage(log4shellConditions), "watchlist_ids": ids}})
		errs, _ := got["errors"].([]any)
		if !res.IsError || got["status"] != float64(http.StatusUnprocessableEntity) || len(errs) == 0 ||
			errs[0].(map[string]any)["location"] != "body.watchlist_ids" {
			t.Errorf("dry-run with a %s watchlist = %v, want a 422 at body.watchlist_ids", name, got)
		}
	}

	// No dry-run writes an event.
	eventsAfter, err := f.db.ListAlertEvents(ctx, orgID, store.ListAlertEventsParams{Limit: 100})
	if err != nil {
		t.Fatalf("list events: %v", err)
	}
	if len(eventsAfter) != len(eventsBefore) {
		t.Errorf("events %d after the dry-runs, %d before", len(eventsAfter), len(eventsBefore))
	}

	// A watch-scope key of the same org cannot call the rule tools.
	watch := f.newKey(t, orgID, userID, "member", "watch")
	watchSession, _ := connectWithKey(t, t.Context(), endpoint, watch.raw, "")
	for name, args := range map[string]map[string]any{mcpserver.ToolListRules: {}, mcpserver.ToolDryRunRule: saved,
		mcpserver.ToolValidateRule: mcpRuleToolCalls[mcpserver.ToolValidateRule]} {
		assertUnknownTool(t, "watch key", watchSession, name, args)
	}
}
