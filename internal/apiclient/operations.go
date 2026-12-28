// ABOUTME: One thin method per API operation the CLI and the MCP server call, each through the shared execution path.
// ABOUTME: Methods take generated parameter and body types and return the generated success model in a Result.
package apiclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	openapi_types "github.com/oapi-codegen/runtime/types"

	"github.com/scarson/cvert-ops/internal/apiclient/gen"
)

// jsonContentType is the content type of every request body.
const jsonContentType = "application/json"

// NoContent is the value of a Result for an operation that answers with no
// body, such as a delete.
type NoContent struct{}

// Rule is an alert rule as the rule routes take it. Conditions are carried as
// the caller's raw JSON, byte for byte, so a large integer in a condition is
// not turned into a float. A nil WatchlistIDs is sent as [].
type Rule struct {
	Logic        string
	Conditions   json.RawMessage
	WatchlistIDs []string
}

// Whoami returns the caller's identity: the key's org, effective role, scope
// and rate limit, and the server's version. For an API key, the identity,
// role, scope and rate limit must be present.
func (c *Client) Whoami(exec *Execution) (*Result[gen.CallerIdentity], error) {
	return run(c, exec, OpWhoami, func(ctx context.Context, gc *gen.Client, ed ...gen.RequestEditorFn) (*http.Response, error) {
		return gc.Whoami(ctx, ed...)
	}, whoamiRules, checkWhoami)
}

// ListCVEs searches CVEs.
func (c *Client) ListCVEs(exec *Execution, params *gen.ListCvesParams) (*Result[gen.ListCVEsBody], error) {
	return run[gen.ListCVEsBody](c, exec, OpListCVEs, func(ctx context.Context, gc *gen.Client, ed ...gen.RequestEditorFn) (*http.Response, error) {
		return gc.ListCves(ctx, params, ed...)
	}, nil, nil)
}

// RecordIDFault says in plain words why id cannot name a stored record, or
// returns "" when it can. A blank ID is most often an unset variable, and a URL
// resolves the path segments . and .. to another path.
func RecordIDFault(id string) string {
	switch strings.TrimSpace(id) {
	case "":
		return "is blank"
	case ".", "..":
		return "is a part of a URL path, not the ID of a record"
	}
	return ""
}

// lookUp calls op, a lookup of one record by id. An id with a RecordIDFault is
// an *InputError, with nothing sent.
func lookUp[T any](c *Client, exec *Execution, op Operation, id string, call callFunc) (*Result[T], error) {
	if fault := RecordIDFault(id); fault != "" {
		return nil, &InputError{Operation: op, Field: "id", Reason: fault}
	}
	return run[T](c, exec, op, call, nil, nil)
}

// GetCVE returns one stored record by its ID, which may be an advisory ID
// that is not a CVE ID.
func (c *Client) GetCVE(exec *Execution, id string) (*Result[gen.CVEDetail], error) {
	return lookUp[gen.CVEDetail](c, exec, OpGetCVE, id, func(ctx context.Context, gc *gen.Client, ed ...gen.RequestEditorFn) (*http.Response, error) {
		return gc.GetCve(ctx, id, ed...)
	})
}

// GetCVESources returns a CVE's per-source payloads.
func (c *Client) GetCVESources(exec *Execution, id string) (*Result[gen.GetCVESourcesBody], error) {
	return lookUp[gen.GetCVESourcesBody](c, exec, OpGetCVESources, id, func(ctx context.Context, gc *gen.Client, ed ...gen.RequestEditorFn) (*http.Response, error) {
		return gc.GetCveSources(ctx, id, ed...)
	})
}

// GetCVEFixStatus returns a CVE's fix status per distribution release.
func (c *Client) GetCVEFixStatus(exec *Execution, id string) (*Result[gen.CVEFixStatus], error) {
	return lookUp[gen.CVEFixStatus](c, exec, OpGetCVEFixStatus, id, func(ctx context.Context, gc *gen.Client, ed ...gen.RequestEditorFn) (*http.Response, error) {
		return gc.GetCveFixStatus(ctx, id, ed...)
	})
}

// ListAlertEvents lists an org's alert events. A page that lacks a required member, or a
// feed page without the position it must carry, is a *DecodeError, never a page.
func (c *Client) ListAlertEvents(exec *Execution, orgID openapi_types.UUID, params *gen.ListAlertEventsParams) (*Result[gen.SpecListAlertEventsOutputBody], error) {
	return run(c, exec, OpListAlertEvents, func(ctx context.Context, gc *gen.Client, ed ...gen.RequestEditorFn) (*http.Response, error) {
		return gc.ListAlertEvents(ctx, orgID, params, ed...)
	}, alertEventRules, checkAlertEvents(params))
}

// ListAlertRules lists an org's alert rules.
func (c *Client) ListAlertRules(exec *Execution, orgID openapi_types.UUID, params *gen.ListAlertRulesParams) (*Result[gen.SpecListAlertRulesOutputBody], error) {
	return runChecked(c, exec, OpListAlertRules, 0, func(ctx context.Context, gc *gen.Client, ed ...gen.RequestEditorFn) (*http.Response, error) {
		return gc.ListAlertRules(ctx, orgID, params, ed...)
	}, alertRuleListAnswer)
}

// ValidateAlertRule validates a rule's DSL without storing it. The answer must say it is
// valid exactly when it lists no error (validationAnswer); any other is a *DecodeError.
func (c *Client) ValidateAlertRule(exec *Execution, orgID openapi_types.UUID, rule Rule) (*Result[gen.ValidateRuleResponse], error) {
	body, err := encodeRule(OpValidateAlertRule, rule, nil)
	if err != nil {
		return nil, err
	}
	return runChecked(c, exec, OpValidateAlertRule, 0, func(ctx context.Context, gc *gen.Client, ed ...gen.RequestEditorFn) (*http.Response, error) {
		return gc.ValidateAlertRuleWithBody(ctx, orgID, jsonContentType, bytes.NewReader(body), ed...)
	}, validationAnswer)
}

// DryRunUnsavedAlertRule evaluates a rule that is not saved. lookbackDays,
// when not nil, adds the server's look-back block. Counts that contradict each other, or
// a look-back block other than the one asked for, are a *DecodeError (dryRunAnswer).
func (c *Client) DryRunUnsavedAlertRule(exec *Execution, orgID openapi_types.UUID, rule Rule, lookbackDays *int64) (*Result[gen.DryRunResponse], error) {
	body, err := encodeRule(OpDryRunUnsavedAlertRule, rule, lookbackDays)
	if err != nil {
		return nil, err
	}
	return runChecked(c, exec, OpDryRunUnsavedAlertRule, 0, func(ctx context.Context, gc *gen.Client, ed ...gen.RequestEditorFn) (*http.Response, error) {
		return gc.DryRunUnsavedAlertRuleWithBody(ctx, orgID, jsonContentType, bytes.NewReader(body), ed...)
	}, dryRunAnswer(lookbackDays, true))
}

// DryRunAlertRule evaluates a saved rule. With a nil lookbackDays no body is
// sent; otherwise the body is {"lookback_days": N}. Its answer is held to
// DryRunUnsavedAlertRule's checks.
func (c *Client) DryRunAlertRule(exec *Execution, orgID, ruleID openapi_types.UUID, lookbackDays *int64) (*Result[gen.DryRunResponse], error) {
	var body []byte
	if lookbackDays != nil {
		var err error
		if body, err = json.Marshal(struct {
			LookbackDays int64 `json:"lookback_days"`
		}{*lookbackDays}); err != nil {
			return nil, err
		}
	}
	return runChecked(c, exec, OpDryRunAlertRule, 0, func(ctx context.Context, gc *gen.Client, ed ...gen.RequestEditorFn) (*http.Response, error) {
		var r io.Reader
		if body != nil {
			r = bytes.NewReader(body)
		}
		return gc.DryRunAlertRuleWithBody(ctx, orgID, ruleID, jsonContentType, r, ed...)
	}, dryRunAnswer(lookbackDays, true))
}

// ListWatchlists lists an org's watchlists. A page that lacks a required member is a
// *DecodeError.
func (c *Client) ListWatchlists(exec *Execution, orgID openapi_types.UUID, params *gen.ListWatchlistsParams) (*Result[gen.SpecListWatchlistsOutputBody], error) {
	return run[gen.SpecListWatchlistsOutputBody](c, exec, OpListWatchlists, func(ctx context.Context, gc *gen.Client, ed ...gen.RequestEditorFn) (*http.Response, error) {
		return gc.ListWatchlists(ctx, orgID, params, ed...)
	}, watchlistRules, nil)
}

// GetWatchlist returns one watchlist.
func (c *Client) GetWatchlist(exec *Execution, orgID, watchlistID openapi_types.UUID) (*Result[gen.WatchlistEntry], error) {
	return run[gen.WatchlistEntry](c, exec, OpGetWatchlist, func(ctx context.Context, gc *gen.Client, ed ...gen.RequestEditorFn) (*http.Response, error) {
		return gc.GetWatchlist(ctx, orgID, watchlistID, ed...)
	}, nil, nil)
}

// ListWatchlistItems lists a watchlist's items. A page that lacks a required member, or
// holds an item of a known type without its type's fields, is a *DecodeError.
func (c *Client) ListWatchlistItems(exec *Execution, orgID, watchlistID openapi_types.UUID, params *gen.ListWatchlistItemsParams) (*Result[gen.SpecListWatchlistItemsOutputBody], error) {
	return run(c, exec, OpListWatchlistItems, func(ctx context.Context, gc *gen.Client, ed ...gen.RequestEditorFn) (*http.Response, error) {
		return gc.ListWatchlistItems(ctx, orgID, watchlistID, params, ed...)
	}, watchlistItemRules, checkWatchlistItems)
}

// CreateWatchlistItem adds one item. It is never resent after a connection
// failure. A 409 with IsWatchlistItemExists means the item is already there.
// The answer must be a 201 describing the item asked for; any other success
// is a *DecodeError, after which the item's outcome is unknown.
func (c *Client) CreateWatchlistItem(exec *Execution, orgID, watchlistID openapi_types.UUID, item gen.CreateWatchlistItemBody) (*Result[gen.WatchlistItemEntry], error) {
	body, err := json.Marshal(item)
	if err != nil {
		return nil, err
	}
	return runExpecting(c, exec, OpCreateWatchlistItem, statusItemCreated, func(ctx context.Context, gc *gen.Client, ed ...gen.RequestEditorFn) (*http.Response, error) {
		return gc.CreateWatchlistItemWithBody(ctx, orgID, watchlistID, jsonContentType, bytes.NewReader(body), ed...)
	}, watchlistItemRule, checkAddedItem(item))
}

// ReplaceWatchlistItems replaces a watchlist's whole item list. A nil items
// is refused before any request: only an explicitly empty list clears the
// watchlist. A result whose Retried is true carries the last response's
// counts, which may all be unchanged. The answer must be a 200 whose added and
// unchanged counts cover every distinct item sent; any other success is a
// *DecodeError, after which the replace's outcome is unknown.
func (c *Client) ReplaceWatchlistItems(exec *Execution, orgID, watchlistID openapi_types.UUID, items []gen.CreateWatchlistItemBody) (*Result[gen.WatchlistItemsReplaced], error) {
	if items == nil {
		return nil, &InputError{Operation: OpReplaceWatchlistItems, Field: "items",
			Reason: "is nil: send an explicitly empty list to clear the watchlist"}
	}
	body, err := json.Marshal(gen.ReplaceWatchlistItemsBody{Items: items})
	if err != nil {
		return nil, err
	}
	return runExpecting(c, exec, OpReplaceWatchlistItems, statusItemsReplace, func(ctx context.Context, gc *gen.Client, ed ...gen.RequestEditorFn) (*http.Response, error) {
		return gc.ReplaceWatchlistItemsWithBody(ctx, orgID, watchlistID, jsonContentType, bytes.NewReader(body), ed...)
	}, watchlistItemsReplacedRule, checkReplaceCounts(distinctItems(items)))
}

// ReplaceWatchlistCVEItems replaces only a watchlist's CVE items. A nil
// cveIDs is refused before any request: only an explicitly empty list removes
// every CVE item. The answer must be a 200 whose added and unchanged counts
// cover every distinct CVE ID sent, compared in upper case.
func (c *Client) ReplaceWatchlistCVEItems(exec *Execution, orgID, watchlistID openapi_types.UUID, cveIDs []string) (*Result[gen.WatchlistItemsReplaced], error) {
	if cveIDs == nil {
		return nil, &InputError{Operation: OpReplaceWatchlistCVEItems, Field: "cve_ids",
			Reason: "is nil: send an explicitly empty list to remove every CVE item"}
	}
	body, err := json.Marshal(gen.ReplaceWatchlistCVEItemsBody{CveIds: cveIDs})
	if err != nil {
		return nil, err
	}
	return runExpecting(c, exec, OpReplaceWatchlistCVEItems, statusItemsReplace, func(ctx context.Context, gc *gen.Client, ed ...gen.RequestEditorFn) (*http.Response, error) {
		return gc.ReplaceWatchlistCveItemsWithBody(ctx, orgID, watchlistID, jsonContentType, bytes.NewReader(body), ed...)
	}, watchlistItemsReplacedRule, checkReplaceCounts(distinctCVEs(cveIDs)))
}

// DeleteWatchlistItem removes one item. It is never resent after a connection
// failure: a repeat of a delete that succeeded answers 404. A success other
// than 204 is a *DecodeError, after which the item's outcome is unknown.
func (c *Client) DeleteWatchlistItem(exec *Execution, orgID, watchlistID, itemID openapi_types.UUID) (*Result[NoContent], error) {
	return runExpecting[NoContent](c, exec, OpDeleteWatchlistItem, statusItemDeleted, func(ctx context.Context, gc *gen.Client, ed ...gen.RequestEditorFn) (*http.Response, error) {
		return gc.DeleteWatchlistItem(ctx, orgID, watchlistID, itemID, ed...)
	}, nil, nil)
}

// encodeRule builds a rule request's outer object, carrying the conditions as
// the caller's bytes. lookbackDays is added when not nil.
func encodeRule(op Operation, rule Rule, lookbackDays *int64) ([]byte, error) {
	if len(rule.Conditions) == 0 || !json.Valid(rule.Conditions) {
		return nil, &InputError{Operation: op, Field: "conditions", Reason: "is not one valid JSON value"}
	}
	logic, err := json.Marshal(rule.Logic)
	if err != nil {
		return nil, err
	}
	ids := rule.WatchlistIDs
	if ids == nil {
		ids = []string{}
	}
	watchlists, err := json.Marshal(ids)
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	b.WriteString(`{"logic":`)
	b.Write(logic)
	b.WriteString(`,"conditions":`)
	b.Write(rule.Conditions)
	b.WriteString(`,"watchlist_ids":`)
	b.Write(watchlists)
	if lookbackDays != nil {
		days, err := json.Marshal(*lookbackDays)
		if err != nil {
			return nil, err
		}
		b.WriteString(`,"lookback_days":`)
		b.Write(days)
	}
	b.WriteString(`}`)
	return b.Bytes(), nil
}

// whoamiRules are the members a whoami answer must have: the identity and
// server, and for an API key the key's role and scope and the org's ID, role,
// suspension and rate limit.
var whoamiRules = map[string]objectRule{
	"":                  {schema: "CallerIdentity", required: []string{"principal", "user_id", "server"}, optional: []string{"$schema", "api_key", "org", "orgs"}},
	"server":            {schema: "CallerServer", required: []string{"version"}},
	"api_key":           {schema: "CallerAPIKey", required: []string{"id", "name", "role", "scope", "expires_at"}, nullable: []string{"expires_at"}},
	"org":               {schema: "CallerOrg", required: []string{"id", "name", "role", "tier", "suspended", "rate_limit"}},
	"org.rate_limit":    {schema: "CallerRateLimit", required: []string{"scope", "requests_per_minute", "burst"}},
	"orgs[]":            {schema: "CallerOrg", required: []string{"id", "name", "role", "tier", "suspended", "rate_limit"}},
	"orgs[].rate_limit": {schema: "CallerRateLimit", required: []string{"scope", "requests_per_minute", "burst"}},
}

// checkWhoami requires, on the decoded value, the key and the org of an API
// key principal.
func checkWhoami(v *gen.CallerIdentity) error {
	if v.Principal == gen.CallerIdentityPrincipalApiKey && (v.ApiKey == nil || v.Org == nil) {
		return errors.New("api_key and org are required when principal is api_key")
	}
	return nil
}
