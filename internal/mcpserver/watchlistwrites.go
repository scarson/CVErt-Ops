// ABOUTME: The add_watchlist_item and remove_watchlist_item tools, offered only when the deployment names them: one item
// ABOUTME: validated before one request, the result projected, and an outcome the server may have carried out named unknown.
package mcpserver

import (
	"github.com/google/jsonschema-go/jsonschema"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/scarson/cvert-ops/internal/apiclient"
	"github.com/scarson/cvert-ops/internal/apiclient/gen"
	"github.com/scarson/cvert-ops/internal/apiclient/watchlistitem"
)

// Names of the write tools. The deployment chooses which are offered, never what they are called.
const (
	ToolAddWatchlistItem    = "add_watchlist_item"
	ToolRemoveWatchlistItem = "remove_watchlist_item"
)

// Input bounds of add_watchlist_item, in characters: the server's limits on each field.
const (
	addMaxCVEID     = watchlistitem.MaxCVEIDLen
	addMaxEcosystem = 64
	addMaxPackage   = watchlistitem.MaxPackageNameLen
	addMaxCPE       = watchlistitem.MaxCPELen
)

// writeOutcomeNote is the rule both descriptions carry for an outcome that is not known.
const writeOutcomeNote = `An outcome can be unknown: a tool error with code write_outcome_unknown means the request was sent and the server may have carried it out (no complete answer, an answer the client could not trust, a server error, or the call's deadline or cancellation after sending, unless the client had already received a definitive refusal (status 404, 409 or 429, the confirmed duplicate of an add included); an answer discarded at the call's end stays unknown). The same holds when this tool's reply never reaches you. Never send the write again on that alone: first list the watchlist's items with list_watchlist_items, every page, and compare the exact item (for an add) or the item ID (for a remove). If list_watchlist_items reports continuation_unavailable, a missing item on that incomplete listing proves nothing: reconcile through GET /api/v1/orgs/{org_id}/watchlists/{id}/items, or treat the outcome as unresolved. An item that is absent shows the current state, not who removed it. ` + invalidInputNote + ` The call's deadline or cancellation with no code also means nothing was sent. Idempotent here means a repeat has no further effect; it never makes a repeat after an unknown outcome safe.`

// alertEffectNote is what an item change does to alerts, as docs/agents.md section 6 says it.
const alertEffectNote = `What a change does to alerts: rules bound to the watchlist consider an added or removed CVE item at their next ordinary evaluation, and a CVE that already has an open event for a rule at the same material hash does not fire again. Adding or removing a package or CPE item starts no scan of the CVEs already held and resolves no event at once; an existing CVE is evaluated against the changed list only when another evaluation path selects it.`

const addWatchlistItemDescription = `Add one item to one of the org's watchlists (POST /api/v1/orgs/{org_id}/watchlists/{id}/items). Rules bound to the watchlist alert on CVEs that match its items. This tool changes data: it is offered only when the deployment enables it, and only to a key whose effective role is member or above. The operations that replace a watchlist's whole item list, or all its CVE items, are deliberately not offered here: one wrong call could empty a large watchlist.

Inputs:
- watchlist_id: the watchlist's ID (a UUID), as list_watchlists gives it.
- exactly one of: cve_id (a CVE ID such as CVE-2024-3094, stored in upper case); ecosystem (an OSV ecosystem name, compared exactly, such as npm or Debian:13) with package_name (1 to 255 characters with no white space at either end, stored exactly as given); or cpe (a CPE 2.3 prefix starting cpe:2.3:, at most 512 characters with no white space at either end, stored in lower case).
- package_name is the full name as the ecosystem writes it, any scope or group included: @types/node on npm, org.apache.logging.log4j:log4j-core on Maven, github.com/gin-gonic/gin on Go. An item matches an advisory by its ecosystem and this whole name: node on npm never matches advisories for @types/node.
- An advisory names a source package on Debian, Ubuntu, Alpine and Alpaquita: give openssl there, because an item for its binary package libssl3 never matches.
- cpe is a prefix, not a pattern: it matches a CVE that names a CPE starting with it. Letters match in either case, and * is not a wildcard. cpe:2.3:a:apache:http_server: covers every version of that product. A Red Hat release needs two items, cpe:2.3:o:redhat:enterprise_linux:9: and cpe:2.3:a:redhat:enterprise_linux:9:.

Result:
- already_present: false when the item was added; true when the watchlist already held exactly this item (the server's type urn:cvert:error:watchlist_item_exists), which is a success that added nothing.
- item: when added, the stored item as list_watchlist_items shows it (id, item_type, value, the type's own fields, created_at); when already present, the item as requested: item_type and its own fields (cve_id, ecosystem and package_name, or cpe_normalized), with no id and no created_at.

A conflict of another kind is a tool error with status 409 and no type: for example the package is already on the watchlist with a namespace stored beside its name (that item matches the same advisories as the one requested, because a namespace is not used for matching), or the item was removed while the add ran. A watchlist that does not exist in the org, or has been deleted, is a tool error with status 404. A refused rate limit (status 429, type urn:cvert:error:rate_limited) is a tool error with retry_after_seconds; the write was not carried out.

` + writeOutcomeNote + `

` + alertEffectNote + `

` + memberTextNote + " " + failureNote

const removeWatchlistItemDescription = `Remove one item from one of the org's watchlists by its item ID (DELETE /api/v1/orgs/{org_id}/watchlists/{id}/items/{item_id}). Take the item ID from list_watchlist_items. This tool changes data: it is offered only when the deployment enables it, and only to a key whose effective role is member or above. The operations that replace a watchlist's whole item list, or all its CVE items, are deliberately not offered here.

Inputs:
- watchlist_id: the watchlist's ID (a UUID).
- item_id: the item's ID (a UUID), as list_watchlist_items gives it.

Result: removed_item_id, when the server confirmed the removal.

A tool error with status 404 means the server found no such item on that watchlist: it is already gone, the ID is mistyped, or it is on another watchlist; it is never a confirmed removal.

` + writeOutcomeNote + `

` + alertEffectNote + `

` + failureNote

// addItemInput is add_watchlist_item's input. A field absent from the call is nil, so a
// field of another variant is told apart from an empty one.
type addItemInput struct {
	WatchlistID string  `json:"watchlist_id"`
	CVEID       *string `json:"cve_id,omitempty"`
	Ecosystem   *string `json:"ecosystem,omitempty"`
	PackageName *string `json:"package_name,omitempty"`
	CPE         *string `json:"cpe,omitempty"`
}

// removeItemInput is remove_watchlist_item's input.
type removeItemInput struct {
	WatchlistID string `json:"watchlist_id"`
	ItemID      string `json:"item_id"`
}

// requiredOneOf is a schema that holds when the object has at least one of names.
func requiredOneOf(names ...string) *jsonschema.Schema {
	alternatives := make([]*jsonschema.Schema, len(names))
	for i, n := range names {
		alternatives[i] = &jsonschema.Schema{Required: []string{n}}
	}
	return &jsonschema.Schema{AnyOf: alternatives}
}

// addItemSchema is add_watchlist_item's input schema: one closed object, with no combinator
// at its top level (an agent host can refuse a tool whose input schema has one there).
// watchlist_id is required; minProperties requires one more member; ecosystem and
// package_name require each other; and each variant's member excludes the others.
var addItemSchema = func() *jsonschema.Schema {
	s := closedObject(map[string]*jsonschema.Schema{
		"watchlist_id": uuidString("The watchlist's ID."),
		"cve_id":       boundedString(addMaxCVEID, "A CVE ID, such as CVE-2024-3094."),
		"ecosystem":    boundedString(addMaxEcosystem, "An OSV ecosystem name, compared exactly, such as npm or Debian:13; with package_name."),
		"package_name": boundedString(addMaxPackage, "The package name, stored exactly as given; with ecosystem."),
		"cpe":          boundedString(addMaxCPE, "A CPE 2.3 prefix starting cpe:2.3:, stored in lower case."),
	}, "watchlist_id")
	s.MinProperties = intPtr(2)
	s.DependentRequired = map[string][]string{"ecosystem": {"package_name"}, "package_name": {"ecosystem"}}
	s.DependentSchemas = map[string]*jsonschema.Schema{
		"cve_id":    {Not: requiredOneOf("ecosystem", "package_name", "cpe")},
		"ecosystem": {Not: requiredOneOf("cve_id", "cpe")},
		"cpe":       {Not: requiredOneOf("cve_id", "ecosystem", "package_name")},
	}
	return s
}()

var removeItemSchema = closedObject(map[string]*jsonschema.Schema{
	"watchlist_id": uuidString("The watchlist's ID."),
	"item_id":      uuidString("The item's ID, from list_watchlist_items."),
}, "watchlist_id", "item_id")

// writeAnnotations marks a tool that changes data on this server only, and whose repeat has
// no further effect; destructive says whether it can remove data.
func writeAnnotations(destructive bool) *mcp.ToolAnnotations {
	closedWorld := false
	return &mcp.ToolAnnotations{ReadOnlyHint: false, DestructiveHint: &destructive, IdempotentHint: true, OpenWorldHint: &closedWorld}
}

func addWatchlistItemTool() toolDef {
	return toolDef{
		tool: &mcp.Tool{
			Name:        ToolAddWatchlistItem,
			Description: addWatchlistItemDescription,
			InputSchema: addItemSchema,
			Annotations: writeAnnotations(false),
		},
		routes: []apiRoute{{operation: apiclient.OpCreateWatchlistItem, minRole: "member", watch: true}},
		write:  true,
		add:    addWriteTool((*Catalog).addWatchlistItem),
	}
}

func removeWatchlistItemTool() toolDef {
	return toolDef{
		tool: &mcp.Tool{
			Name:        ToolRemoveWatchlistItem,
			Description: removeWatchlistItemDescription,
			InputSchema: removeItemSchema,
			Annotations: writeAnnotations(true),
		},
		routes: []apiRoute{{operation: apiclient.OpDeleteWatchlistItem, minRole: "member", watch: true}},
		write:  true,
		add:    addWriteTool((*Catalog).removeWatchlistItem),
	}
}

// requestedItem is an item as add_watchlist_item was asked for it, with the item route's
// names: what an add that found the item already present can say of it.
type requestedItem struct {
	ItemType      string  `json:"item_type"`
	Ecosystem     *string `json:"ecosystem,omitempty"`
	PackageName   *string `json:"package_name,omitempty"`
	CPENormalized *string `json:"cpe_normalized,omitempty"`
	CVEID         *string `json:"cve_id,omitempty"`
}

// addResult is add_watchlist_item's result: Item is a watchlistItemEntry when the item was
// added, and a requestedItem when it was already present.
type addResult struct {
	AlreadyPresent bool `json:"already_present"`
	Item           any  `json:"item"`
}

// removeResult is remove_watchlist_item's result.
type removeResult struct {
	RemovedItemID string `json:"removed_item_id"`
}

// inputRefusal is the refusal of an input before any request, with a fixed reason that
// never repeats the value.
func inputRefusal(op apiclient.Operation, field, reason string) *errorBody {
	return &errorBody{Kind: kindInvalidInput, Operation: string(op), Field: field, Reason: reason,
		Message: "The tool refused the input before sending any request; nothing was changed."}
}

// addFieldNames maps the item route's field names to add_watchlist_item's input names.
var addFieldNames = map[string]string{"cve_id": "cve_id", "ecosystem": "ecosystem", "package_name": "package_name",
	"cpe_normalized": "cpe", "item_type": "item_type"}

// addRefusalReasons are the fixed reasons of the item checks add_watchlist_item shares with
// the CLI.
var addRefusalReasons = map[watchlistitem.Reason]string{
	watchlistitem.ReasonUnknownType:      "is not package, cpe or cve",
	watchlistitem.ReasonForeignField:     "belongs to another kind of item: give exactly one of cve_id, ecosystem with package_name, or cpe",
	watchlistitem.ReasonMissingField:     "is required",
	watchlistitem.ReasonInvalidEcosystem: "is not an OSV ecosystem name, compared exactly, case included",
	watchlistitem.ReasonInvalidText:      "must be valid UTF-8, not blank, without a NUL character, and within its length limit",
	watchlistitem.ReasonSurroundingSpace: "must not start or end with white space",
	watchlistitem.ReasonCPEPrefix:        "must start with cpe:2.3:",
	watchlistitem.ReasonInvalidCVEID:     "is not a CVE ID such as CVE-2024-3094 of at most 32 characters",
}

// addRequest returns the item in to send, or why it is refused. Every check happens before
// any request: exactly one variant, no field that holds the caller's key, and the server's own
// rules on each field.
func addRequest(call Call, in addItemInput) (gen.CreateWatchlistItemBody, *errorBody) {
	op := apiclient.OpCreateWatchlistItem
	present := 0
	for _, set := range []bool{in.CVEID != nil, in.Ecosystem != nil || in.PackageName != nil, in.CPE != nil} {
		if set {
			present++
		}
	}
	if present != 1 {
		return gen.CreateWatchlistItemBody{}, inputRefusal(op, "item", "give exactly one of cve_id, ecosystem with package_name, or cpe")
	}
	for _, f := range []struct {
		name  string
		value *string
	}{{"cve_id", in.CVEID}, {"ecosystem", in.Ecosystem}, {"package_name", in.PackageName}, {"cpe", in.CPE}} {
		if f.value != nil && call.Client.ContainsKey(*f.value) {
			return gen.CreateWatchlistItemBody{}, inputRefusal(op, f.name, "holds the API key this connection uses; it is never stored or shown")
		}
	}
	var item gen.CreateWatchlistItemBody
	switch {
	case in.CVEID != nil:
		item = gen.CreateWatchlistItemBody{ItemType: gen.CreateWatchlistItemBodyItemTypeCve, CveId: in.CVEID}
	case in.CPE != nil:
		item = gen.CreateWatchlistItemBody{ItemType: gen.CreateWatchlistItemBodyItemTypeCpe, CpeNormalized: in.CPE}
	default:
		item = gen.CreateWatchlistItemBody{ItemType: gen.CreateWatchlistItemBodyItemTypePackage, Ecosystem: in.Ecosystem, PackageName: in.PackageName}
	}
	out, refusal := watchlistitem.Validate(item)
	if refusal != nil {
		return gen.CreateWatchlistItemBody{}, inputRefusal(op, addFieldNames[refusal.Field], addRefusalReasons[refusal.Reason])
	}
	return out, nil
}

func (c *Catalog) addWatchlistItem(exec *apiclient.Execution, call Call, in addItemInput) writeOutcome {
	op := apiclient.OpCreateWatchlistItem
	watchlistID, err := watchlistitem.ParseUUID(in.WatchlistID)
	if err != nil {
		return writeOutcome{op: op, refused: inputRefusal(op, "watchlist_id", "is not a UUID")}
	}
	item, refused := addRequest(call, in)
	if refused != nil {
		return writeOutcome{op: op, refused: refused}
	}
	res, err := call.Client.CreateWatchlistItem(exec, call.Caller.OrgID, watchlistID, item)
	if p, ok := err.(*apiclient.Problem); ok && apiclient.IsWatchlistItemExists(p) {
		return writeOutcome{op: op, status: p.Status, requestID: p.RequestID, duplicate: true, value: addResult{AlreadyPresent: true,
			Item: requestedItem{ItemType: string(item.ItemType), Ecosystem: item.Ecosystem, PackageName: item.PackageName,
				CPENormalized: item.CpeNormalized, CVEID: item.CveId}}}
	}
	if err != nil {
		return writeOutcome{op: op, err: err}
	}
	v := res.Value
	return writeOutcome{op: op, status: res.Status, requestID: res.RequestID, value: addResult{Item: watchlistItemEntry{
		ID: v.Id.String(), ItemType: string(v.ItemType), Value: watchlistItemValue(v), Ecosystem: v.Ecosystem, PackageName: v.PackageName,
		Namespace: v.Namespace, CPENormalized: v.CpeNormalized, CVEID: v.CveId, CreatedAt: formatTime(v.CreatedAt),
	}}}
}

func (c *Catalog) removeWatchlistItem(exec *apiclient.Execution, call Call, in removeItemInput) writeOutcome {
	op := apiclient.OpDeleteWatchlistItem
	watchlistID, err := watchlistitem.ParseUUID(in.WatchlistID)
	if err != nil {
		return writeOutcome{op: op, refused: inputRefusal(op, "watchlist_id", "is not a UUID")}
	}
	itemID, err := watchlistitem.ParseUUID(in.ItemID)
	if err != nil {
		return writeOutcome{op: op, refused: inputRefusal(op, "item_id", "is not a UUID")}
	}
	res, err := call.Client.DeleteWatchlistItem(exec, call.Caller.OrgID, watchlistID, itemID)
	if err != nil {
		return writeOutcome{op: op, err: err}
	}
	return writeOutcome{op: op, status: res.Status, requestID: res.RequestID, value: removeResult{RemovedItemID: itemID.String()}}
}
