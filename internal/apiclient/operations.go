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
// role, scope and rate limit must be present; an unknown role or scope is kept
// as received and listed in the result's Unsupported.
func (c *Client) Whoami(exec *Execution) (*Result[gen.CallerIdentity], error) {
	return run(c, exec, OpWhoami, func(ctx context.Context, gc *gen.Client, ed ...gen.RequestEditorFn) (*http.Response, error) {
		return gc.Whoami(ctx, ed...)
	}, validateWhoami)
}

// ListCVEs searches CVEs.
func (c *Client) ListCVEs(exec *Execution, params *gen.ListCvesParams) (*Result[gen.ListCVEsBody], error) {
	return run[gen.ListCVEsBody](c, exec, OpListCVEs, func(ctx context.Context, gc *gen.Client, ed ...gen.RequestEditorFn) (*http.Response, error) {
		return gc.ListCves(ctx, params, ed...)
	}, nil)
}

// GetCVE returns one stored record by its ID, which may be an advisory ID
// that is not a CVE ID.
func (c *Client) GetCVE(exec *Execution, id string) (*Result[gen.CVEDetail], error) {
	return run[gen.CVEDetail](c, exec, OpGetCVE, func(ctx context.Context, gc *gen.Client, ed ...gen.RequestEditorFn) (*http.Response, error) {
		return gc.GetCve(ctx, id, ed...)
	}, nil)
}

// GetCVESources returns a CVE's per-source payloads.
func (c *Client) GetCVESources(exec *Execution, id string) (*Result[gen.GetCVESourcesBody], error) {
	return run[gen.GetCVESourcesBody](c, exec, OpGetCVESources, func(ctx context.Context, gc *gen.Client, ed ...gen.RequestEditorFn) (*http.Response, error) {
		return gc.GetCveSources(ctx, id, ed...)
	}, nil)
}

// GetCVEFixStatus returns a CVE's fix status per distribution release.
func (c *Client) GetCVEFixStatus(exec *Execution, id string) (*Result[gen.CVEFixStatus], error) {
	return run[gen.CVEFixStatus](c, exec, OpGetCVEFixStatus, func(ctx context.Context, gc *gen.Client, ed ...gen.RequestEditorFn) (*http.Response, error) {
		return gc.GetCveFixStatus(ctx, id, ed...)
	}, nil)
}

// ListAlertEvents lists an org's alert events.
func (c *Client) ListAlertEvents(exec *Execution, orgID openapi_types.UUID, params *gen.ListAlertEventsParams) (*Result[gen.SpecListAlertEventsOutputBody], error) {
	return run[gen.SpecListAlertEventsOutputBody](c, exec, OpListAlertEvents, func(ctx context.Context, gc *gen.Client, ed ...gen.RequestEditorFn) (*http.Response, error) {
		return gc.ListAlertEvents(ctx, orgID, params, ed...)
	}, nil)
}

// ListAlertRules lists an org's alert rules.
func (c *Client) ListAlertRules(exec *Execution, orgID openapi_types.UUID, params *gen.ListAlertRulesParams) (*Result[gen.SpecListAlertRulesOutputBody], error) {
	return run[gen.SpecListAlertRulesOutputBody](c, exec, OpListAlertRules, func(ctx context.Context, gc *gen.Client, ed ...gen.RequestEditorFn) (*http.Response, error) {
		return gc.ListAlertRules(ctx, orgID, params, ed...)
	}, nil)
}

// ValidateAlertRule validates a rule's DSL without storing it.
func (c *Client) ValidateAlertRule(exec *Execution, orgID openapi_types.UUID, rule Rule) (*Result[gen.ValidateRuleResponse], error) {
	body, err := encodeRule(OpValidateAlertRule, rule, nil)
	if err != nil {
		return nil, err
	}
	return run[gen.ValidateRuleResponse](c, exec, OpValidateAlertRule, func(ctx context.Context, gc *gen.Client, ed ...gen.RequestEditorFn) (*http.Response, error) {
		return gc.ValidateAlertRuleWithBody(ctx, orgID, jsonContentType, bytes.NewReader(body), ed...)
	}, nil)
}

// DryRunUnsavedAlertRule evaluates a rule that is not saved. lookbackDays,
// when not nil, adds the server's look-back block.
func (c *Client) DryRunUnsavedAlertRule(exec *Execution, orgID openapi_types.UUID, rule Rule, lookbackDays *int64) (*Result[gen.DryRunResponse], error) {
	body, err := encodeRule(OpDryRunUnsavedAlertRule, rule, lookbackDays)
	if err != nil {
		return nil, err
	}
	return run[gen.DryRunResponse](c, exec, OpDryRunUnsavedAlertRule, func(ctx context.Context, gc *gen.Client, ed ...gen.RequestEditorFn) (*http.Response, error) {
		return gc.DryRunUnsavedAlertRuleWithBody(ctx, orgID, jsonContentType, bytes.NewReader(body), ed...)
	}, nil)
}

// DryRunAlertRule evaluates a saved rule. With a nil lookbackDays no body is
// sent; otherwise the body is {"lookback_days": N}.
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
	return run[gen.DryRunResponse](c, exec, OpDryRunAlertRule, func(ctx context.Context, gc *gen.Client, ed ...gen.RequestEditorFn) (*http.Response, error) {
		var r io.Reader
		if body != nil {
			r = bytes.NewReader(body)
		}
		return gc.DryRunAlertRuleWithBody(ctx, orgID, ruleID, jsonContentType, r, ed...)
	}, nil)
}

// ListWatchlists lists an org's watchlists.
func (c *Client) ListWatchlists(exec *Execution, orgID openapi_types.UUID, params *gen.ListWatchlistsParams) (*Result[gen.SpecListWatchlistsOutputBody], error) {
	return run[gen.SpecListWatchlistsOutputBody](c, exec, OpListWatchlists, func(ctx context.Context, gc *gen.Client, ed ...gen.RequestEditorFn) (*http.Response, error) {
		return gc.ListWatchlists(ctx, orgID, params, ed...)
	}, nil)
}

// GetWatchlist returns one watchlist.
func (c *Client) GetWatchlist(exec *Execution, orgID, watchlistID openapi_types.UUID) (*Result[gen.WatchlistEntry], error) {
	return run[gen.WatchlistEntry](c, exec, OpGetWatchlist, func(ctx context.Context, gc *gen.Client, ed ...gen.RequestEditorFn) (*http.Response, error) {
		return gc.GetWatchlist(ctx, orgID, watchlistID, ed...)
	}, nil)
}

// ListWatchlistItems lists a watchlist's items.
func (c *Client) ListWatchlistItems(exec *Execution, orgID, watchlistID openapi_types.UUID, params *gen.ListWatchlistItemsParams) (*Result[gen.SpecListWatchlistItemsOutputBody], error) {
	return run[gen.SpecListWatchlistItemsOutputBody](c, exec, OpListWatchlistItems, func(ctx context.Context, gc *gen.Client, ed ...gen.RequestEditorFn) (*http.Response, error) {
		return gc.ListWatchlistItems(ctx, orgID, watchlistID, params, ed...)
	}, nil)
}

// CreateWatchlistItem adds one item. It is never resent after a connection
// failure. A 409 with IsWatchlistItemExists means the item is already there.
func (c *Client) CreateWatchlistItem(exec *Execution, orgID, watchlistID openapi_types.UUID, item gen.CreateWatchlistItemBody) (*Result[gen.WatchlistItemEntry], error) {
	body, err := json.Marshal(item)
	if err != nil {
		return nil, err
	}
	return run[gen.WatchlistItemEntry](c, exec, OpCreateWatchlistItem, func(ctx context.Context, gc *gen.Client, ed ...gen.RequestEditorFn) (*http.Response, error) {
		return gc.CreateWatchlistItemWithBody(ctx, orgID, watchlistID, jsonContentType, bytes.NewReader(body), ed...)
	}, nil)
}

// ReplaceWatchlistItems replaces a watchlist's whole item list. A nil items
// is refused before any request: only an explicitly empty list clears the
// watchlist. A result whose Retried is true carries the last response's
// counts, which may all be unchanged.
func (c *Client) ReplaceWatchlistItems(exec *Execution, orgID, watchlistID openapi_types.UUID, items []gen.CreateWatchlistItemBody) (*Result[gen.WatchlistItemsReplaced], error) {
	if items == nil {
		return nil, &InputError{Operation: OpReplaceWatchlistItems, Field: "items",
			Reason: "is nil: send an explicitly empty list to clear the watchlist"}
	}
	body, err := json.Marshal(gen.ReplaceWatchlistItemsBody{Items: items})
	if err != nil {
		return nil, err
	}
	return run[gen.WatchlistItemsReplaced](c, exec, OpReplaceWatchlistItems, func(ctx context.Context, gc *gen.Client, ed ...gen.RequestEditorFn) (*http.Response, error) {
		return gc.ReplaceWatchlistItemsWithBody(ctx, orgID, watchlistID, jsonContentType, bytes.NewReader(body), ed...)
	}, nil)
}

// ReplaceWatchlistCVEItems replaces only a watchlist's CVE items. A nil
// cveIDs is refused before any request: only an explicitly empty list removes
// every CVE item.
func (c *Client) ReplaceWatchlistCVEItems(exec *Execution, orgID, watchlistID openapi_types.UUID, cveIDs []string) (*Result[gen.WatchlistItemsReplaced], error) {
	if cveIDs == nil {
		return nil, &InputError{Operation: OpReplaceWatchlistCVEItems, Field: "cve_ids",
			Reason: "is nil: send an explicitly empty list to remove every CVE item"}
	}
	body, err := json.Marshal(gen.ReplaceWatchlistCVEItemsBody{CveIds: cveIDs})
	if err != nil {
		return nil, err
	}
	return run[gen.WatchlistItemsReplaced](c, exec, OpReplaceWatchlistCVEItems, func(ctx context.Context, gc *gen.Client, ed ...gen.RequestEditorFn) (*http.Response, error) {
		return gc.ReplaceWatchlistCveItemsWithBody(ctx, orgID, watchlistID, jsonContentType, bytes.NewReader(body), ed...)
	}, nil)
}

// DeleteWatchlistItem removes one item. It is never resent after a connection
// failure: a repeat of a delete that succeeded answers 404.
func (c *Client) DeleteWatchlistItem(exec *Execution, orgID, watchlistID, itemID openapi_types.UUID) (*Result[NoContent], error) {
	return run[NoContent](c, exec, OpDeleteWatchlistItem, func(ctx context.Context, gc *gen.Client, ed ...gen.RequestEditorFn) (*http.Response, error) {
		return gc.DeleteWatchlistItem(ctx, orgID, watchlistID, itemID, ed...)
	}, nil)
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

// validateWhoami requires, for an API key, the fields a zero value would
// misreport: the principal, user and server; the key's role and scope; the
// org's ID, role, suspension and rate limit. Unknown enum values are listed.
func validateWhoami(raw []byte, v *gen.CallerIdentity) ([]UnsupportedValue, error) {
	root, err := members(raw, "")
	if err != nil {
		return nil, err
	}
	if err := require(root, "", "principal", "user_id", "server"); err != nil {
		return nil, err
	}
	server, err := members(root["server"], "server")
	if err != nil {
		return nil, err
	}
	if err := require(server, "server", "version"); err != nil {
		return nil, err
	}
	var unsupported []UnsupportedValue
	note := func(path string, value string, valid bool) {
		if !valid {
			unsupported = append(unsupported, UnsupportedValue{Path: path, Value: value})
		}
	}
	note("principal", string(v.Principal), v.Principal.Valid())
	if v.Principal != gen.CallerIdentityPrincipalApiKey {
		return unsupported, nil
	}
	if err := require(root, "", "api_key", "org"); err != nil {
		return nil, err
	}
	key, err := members(root["api_key"], "api_key")
	if err != nil {
		return nil, err
	}
	if err := require(key, "api_key", "id", "role", "scope"); err != nil {
		return nil, err
	}
	org, err := members(root["org"], "org")
	if err != nil {
		return nil, err
	}
	if err := require(org, "org", "id", "role", "suspended", "rate_limit"); err != nil {
		return nil, err
	}
	rate, err := members(org["rate_limit"], "org.rate_limit")
	if err != nil {
		return nil, err
	}
	if err := require(rate, "org.rate_limit", "requests_per_minute", "burst"); err != nil {
		return nil, err
	}
	note("api_key.role", string(v.ApiKey.Role), v.ApiKey.Role.Valid())
	note("api_key.scope", string(v.ApiKey.Scope), v.ApiKey.Scope.Valid())
	note("org.role", string(v.Org.Role), v.Org.Role.Valid())
	if _, ok := rate["scope"]; ok {
		note("org.rate_limit.scope", string(v.Org.RateLimit.Scope), v.Org.RateLimit.Scope.Valid())
	}
	return unsupported, nil
}

// members decodes a JSON object into its raw members. path names the object
// in an error.
func members(raw json.RawMessage, path string) (map[string]json.RawMessage, error) {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil || m == nil {
		return nil, errors.New(pathText(path) + " is not a JSON object")
	}
	return m, nil
}

// require fails when any named member is absent or null.
func require(m map[string]json.RawMessage, path string, names ...string) error {
	for _, name := range names {
		v, ok := m[name]
		if !ok || string(bytes.TrimSpace(v)) == "null" {
			return errors.New(joinPath(path, name) + " is missing or null")
		}
	}
	return nil
}

func joinPath(path, name string) string {
	if path == "" {
		return name
	}
	return path + "." + name
}

func pathText(path string) string {
	if path == "" {
		return "the body"
	}
	return path
}
