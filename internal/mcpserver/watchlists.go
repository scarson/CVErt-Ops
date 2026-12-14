// ABOUTME: The list_watchlists and list_watchlist_items tools: an org's watchlists and one watchlist's items, each
// ABOUTME: projected with cleaned names and an item's value by type, and smaller pages when a page does not fit.
package mcpserver

import (
	"fmt"
	"unicode/utf8"

	"github.com/google/jsonschema-go/jsonschema"
	"github.com/google/uuid"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/scarson/cvert-ops/internal/apiclient"
	"github.com/scarson/cvert-ops/internal/apiclient/gen"
)

// Page sizes of the two watchlist routes: each one's default is its largest page.
const (
	watchlistsMaxLimit     = 20
	watchlistItemsMaxLimit = 50
)

// watchlistItemTypes are the item_type input's values, in the order the schema lists them.
var watchlistItemTypes = []string{"package", "cpe", "cve"}

// continuationNote describes next_cursor and continuation_unavailable for both tools.
const continuationNote = `- next_cursor: present when another page follows; absent on the last page. Pass it as cursor for the next page, with the same inputs. When a page does not fit this tool's result budget, the tool asks again from the same cursor for a page of half as many entries, so a page can hold fewer entries than limit while next_cursor is present; these smaller pages skip no entry. The list can change between requests, so paging is not a snapshot.
- continuation_unavailable: true, with no next_cursor, when the server's cursor for the next page is longer than the 2,048 characters this tool accepts as cursor. More entries may follow, and this tool cannot page to them.

A cursor the server cannot decode is refused with status 400 and type urn:cvert:error:invalid_cursor: list again from the first page, without cursor. Each request this tool sends that the org's rate limiter admits spends one request of the org's rate limit, a request for a smaller page included; a request the limiter refuses spends none. A refused request (status 429, type urn:cvert:error:rate_limited, with retry_after_seconds) is a tool error with no page. Keep the cursor you sent and the other inputs, and wait retry_after_seconds before you call again. If the call is refused again, send a smaller limit, down to 1: a page too large for this tool's result budget takes more than one request, and a smaller limit can need only one.`

const listWatchlistsDescription = `List the org's watchlists (GET /api/v1/orgs/{org_id}/watchlists), newest first by creation time.

Inputs:
- cursor: the next_cursor of an earlier call, 1 to 2,048 characters.
- limit: watchlists per page, 1 to 20, default 20.

Result:
- items: one entry per watchlist:
  - id: the watchlist's ID (a UUID); pass it to list_watchlist_items as watchlist_id.
  - name: written by a member of the org, with HTML tags removed, ordinary inline markdown links reduced to their text, and control and format characters other than tabs and newlines removed (other markup can remain).
  - item_count: the number of items on the watchlist.
  - url: the watchlist's page in the web UI.
  - created_at: when it was created (RFC 3339, UTC).
  The watchlist's description is not returned.
` + continuationNote + `

` + memberTextNote + " " + failureNote

const listWatchlistItemsDescription = `List one watchlist's items (GET /api/v1/orgs/{org_id}/watchlists/{id}/items), ordered by item ID. A watchlist that does not exist in the org, or has been deleted, is a tool error with status 404.

Inputs:
- watchlist_id: the watchlist's ID (a UUID), as list_watchlists gives it.
- item_type: package, cpe or cve: only items of this type.
- cursor: the next_cursor of an earlier call, 1 to 2,048 characters.
- limit: items per page, 1 to 50, default 50.

Result:
- items: one entry per item:
  - id: the item's ID (a UUID).
  - item_type: package, cpe or cve.
  - value: the item in one string: the CVE ID of a cve item, ecosystem/package_name of a package item, the CPE of a cpe item. It does not carry a package's namespace. It is null for an item_type this tool does not know: such an item keeps its item_type as received, has a null value, holds only the fields this tool knows, and is counted in unsupported_values; never read it as a CVE item.
  - the type's own fields as stored: ecosystem, package_name and namespace (when it has one) for a package item, cpe_normalized for a cpe item, cve_id for a cve item. These are this route's names: list_alert_events names a matched item's ID item_id and its CPE cpe.
  - created_at: when the item was added (RFC 3339, UTC).
` + continuationNote + `
- unsupported_values: present when the server's answer holds values this tool's client does not know, such as an item_type; each one shown is as received.

Ecosystems, package names, namespaces, CPEs and CVE IDs are returned as stored.

` + memberTextNote + " " + failureNote

// watchlistsInput is list_watchlists' input.
type watchlistsInput struct {
	Cursor *string `json:"cursor,omitempty"`
	Limit  *int64  `json:"limit,omitempty"`
}

// watchlistItemsInput is list_watchlist_items' input.
type watchlistItemsInput struct {
	WatchlistID string  `json:"watchlist_id"`
	ItemType    *string `json:"item_type,omitempty"`
	Cursor      *string `json:"cursor,omitempty"`
	Limit       *int64  `json:"limit,omitempty"`
}

var watchlistsSchema = closedObject(map[string]*jsonschema.Schema{
	"cursor": boundedString(listMaxCursor, "The next_cursor of an earlier call."),
	"limit":  pageLimit(watchlistsMaxLimit, "Watchlists per page, 1 to 20, default 20."),
})

var watchlistItemsSchema = func() *jsonschema.Schema {
	types := make([]any, len(watchlistItemTypes))
	for i, s := range watchlistItemTypes {
		types[i] = s
	}
	return closedObject(map[string]*jsonschema.Schema{
		"watchlist_id": uuidString("The watchlist's ID."),
		"item_type":    {Type: "string", Enum: types, Description: "Only items of this type."},
		"cursor":       boundedString(listMaxCursor, "The next_cursor of an earlier call."),
		"limit":        pageLimit(watchlistItemsMaxLimit, "Items per page, 1 to 50, default 50."),
	}, "watchlist_id")
}()

func listWatchlistsTool() toolDef {
	return toolDef{
		tool: &mcp.Tool{
			Name:        ToolListWatchlists,
			Description: listWatchlistsDescription,
			InputSchema: watchlistsSchema,
			Annotations: readOnlyAnnotations(),
		},
		routes: []apiRoute{{operation: apiclient.OpListWatchlists, minRole: "viewer", watch: true}},
		add:    addTool((*Catalog).listWatchlists),
	}
}

func listWatchlistItemsTool() toolDef {
	return toolDef{
		tool: &mcp.Tool{
			Name:        ToolListWatchlistItems,
			Description: listWatchlistItemsDescription,
			InputSchema: watchlistItemsSchema,
			Annotations: readOnlyAnnotations(),
		},
		routes: []apiRoute{{operation: apiclient.OpListWatchlistItems, minRole: "viewer", watch: true}},
		add:    addTool((*Catalog).listWatchlistItems),
	}
}

// watchlistEntry is one projected watchlist.
type watchlistEntry struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	ItemCount int64  `json:"item_count"`
	URL       string `json:"url"`
	CreatedAt string `json:"created_at"`
}

// watchlistsResult is list_watchlists' result.
type watchlistsResult struct {
	Items                   []watchlistEntry `json:"items"`
	NextCursor              *string          `json:"next_cursor,omitempty"`
	ContinuationUnavailable bool             `json:"continuation_unavailable,omitempty"`
}

// watchlistItemEntry is one projected watchlist item, with the item route's names.
type watchlistItemEntry struct {
	ID            string  `json:"id"`
	ItemType      string  `json:"item_type"`
	Value         *string `json:"value"`
	Ecosystem     *string `json:"ecosystem,omitempty"`
	PackageName   *string `json:"package_name,omitempty"`
	Namespace     *string `json:"namespace,omitempty"`
	CPENormalized *string `json:"cpe_normalized,omitempty"`
	CVEID         *string `json:"cve_id,omitempty"`
	CreatedAt     string  `json:"created_at"`
}

// watchlistItemsResult is list_watchlist_items' result.
type watchlistItemsResult struct {
	Items                   []watchlistItemEntry `json:"items"`
	NextCursor              *string              `json:"next_cursor,omitempty"`
	ContinuationUnavailable bool                 `json:"continuation_unavailable,omitempty"`
	UnsupportedValues       int                  `json:"unsupported_values,omitempty"`
}

// listContinuation returns the cursor a page returns, and whether the server's cursor was
// too long for the cursor input to accept, which leaves it out. An empty cursor is none.
func listContinuation(next *string) (*string, bool) {
	switch {
	case next == nil || *next == "":
		return nil, false
	case utf8.RuneCountInString(*next) > listMaxCursor:
		return nil, true
	default:
		return next, false
	}
}

// fetchFitting fetches pages from one position with fetch until one fits the budget, each
// asking for half the entries the page before held, and returns it, so the cursor returned is
// that of the page shown. fetch returns the projected page, its number of entries and its
// request ID. A page of one entry that does not fit is refused with result_too_large: the
// entries of these lists have no nested data to cut.
func fetchFitting[P any](c *Catalog, exec *apiclient.Execution, op apiclient.Operation, limit int64, fetch func(limit int64) (P, int, string, error)) (*mcp.CallToolResult, outcome) {
	for {
		page, n, requestID, err := fetch(limit)
		if err != nil {
			return errorOutcome(c.describeCallError(exec.Context(), err))
		}
		if encodedLen(page) <= ResultBudget {
			return renderOutcome(page)
		}
		if n > 1 && limit > 1 {
			limit = min(limit, int64(n)) / 2
			continue
		}
		return errorOutcome(errorBody{Kind: kindResultTooLarge, Operation: string(op), RequestID: requestID, Message: fmt.Sprintf(
			"An entry of this list is larger than this tool's result budget of %d characters. No next_cursor is returned.", ResultBudget)})
	}
}

func (c *Catalog) listWatchlists(exec *apiclient.Execution, call Call, in watchlistsInput) (*mcp.CallToolResult, outcome) {
	limit := int64(watchlistsMaxLimit)
	if in.Limit != nil {
		limit = *in.Limit
	}
	return fetchFitting(c, exec, apiclient.OpListWatchlists, limit, func(limit int64) (watchlistsResult, int, string, error) {
		res, err := call.Client.ListWatchlists(exec, call.Caller.OrgID, &gen.ListWatchlistsParams{Cursor: in.Cursor, Limit: &limit})
		if err != nil {
			return watchlistsResult{}, 0, "", err
		}
		out := watchlistsResult{Items: make([]watchlistEntry, 0, len(res.Value.Items))}
		out.NextCursor, out.ContinuationUnavailable = listContinuation(res.Value.NextCursor)
		for _, w := range res.Value.Items {
			// A watchlist name is at most 255 characters in the database, so cleanName's cut
			// at maxNameChars never shortens it.
			name, _ := cleanName(w.Name)
			out.Items = append(out.Items, watchlistEntry{ID: w.Id.String(), Name: name, ItemCount: w.ItemCount,
				URL: c.watchlistURL(w.Id.String()), CreatedAt: formatTime(w.CreatedAt)})
		}
		return out, len(out.Items), res.RequestID, nil
	})
}

func (c *Catalog) listWatchlistItems(exec *apiclient.Execution, call Call, in watchlistItemsInput) (*mcp.CallToolResult, outcome) {
	watchlistID, err := uuid.Parse(in.WatchlistID)
	if err != nil {
		return errorOutcome(errorBody{Kind: kindInvalidInput, Operation: string(apiclient.OpListWatchlistItems), Field: "watchlist_id",
			Reason: "is not a UUID", Message: "The tool refused the input before sending any request."})
	}
	limit := int64(watchlistItemsMaxLimit)
	if in.Limit != nil {
		limit = *in.Limit
	}
	params := gen.ListWatchlistItemsParams{Cursor: in.Cursor}
	if in.ItemType != nil {
		t := gen.ListWatchlistItemsParamsItemType(*in.ItemType)
		params.ItemType = &t
	}
	return fetchFitting(c, exec, apiclient.OpListWatchlistItems, limit, func(limit int64) (watchlistItemsResult, int, string, error) {
		p := params
		p.Limit = &limit
		res, err := call.Client.ListWatchlistItems(exec, call.Caller.OrgID, watchlistID, &p)
		if err != nil {
			return watchlistItemsResult{}, 0, "", err
		}
		out := watchlistItemsResult{Items: make([]watchlistItemEntry, 0, len(res.Value.Items)), UnsupportedValues: len(res.Unsupported)}
		out.NextCursor, out.ContinuationUnavailable = listContinuation(res.Value.NextCursor)
		for _, item := range res.Value.Items {
			out.Items = append(out.Items, watchlistItemEntry{
				ID: item.Id.String(), ItemType: string(item.ItemType), Value: watchlistItemValue(item),
				Ecosystem: item.Ecosystem, PackageName: item.PackageName, Namespace: item.Namespace,
				CPENormalized: item.CpeNormalized, CVEID: item.CveId, CreatedAt: formatTime(item.CreatedAt),
			})
		}
		return out, len(out.Items), res.RequestID, nil
	})
}

// watchlistItemValue is an item in one string, by its type: the CVE ID, ecosystem/package, or
// the CPE. It is nil for a type the client does not know, and for a known type whose field is
// absent, which the client refuses before this is reached.
func watchlistItemValue(item gen.WatchlistItemEntry) *string {
	switch item.ItemType {
	case gen.WatchlistItemEntryItemTypePackage:
		if item.Ecosystem == nil || item.PackageName == nil {
			return nil
		}
		v := *item.Ecosystem + "/" + *item.PackageName
		return &v
	case gen.WatchlistItemEntryItemTypeCpe:
		return item.CpeNormalized
	case gen.WatchlistItemEntryItemTypeCve:
		return item.CveId
	default:
		return nil
	}
}
