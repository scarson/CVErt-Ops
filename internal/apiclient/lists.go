// ABOUTME: The shape rules of the alert event, watchlist and watchlist item lists, and the checks after decoding that
// ABOUTME: rules cannot express: the feed position an answer must carry, and the fields each known item type stores.
package apiclient

import (
	"errors"
	"fmt"

	"github.com/scarson/cvert-ops/internal/apiclient/gen"
)

// alertEventRules are the members an alert event page must have, as openapi.json declares
// them (TestObjectRulesMatchOpenAPI keeps them in step). A missing member would decode to a
// zero value that states a fact: no items for a missing list, a resolved event for a missing
// last_match_state. No entry is salvaged: any fault refuses the whole page, since a feed
// page shown without one of its entries would move a poller past it.
var alertEventRules = map[string]objectRule{
	"": {schema: "SpecListAlertEventsOutputBody", required: []string{"items"}, optional: []string{"$schema", "next_cursor"}},
	"items[]": {schema: "AlertEventEntry",
		required: []string{"id", "rule_id", "cve_id", "material_hash", "last_match_state", "suppress_delivery", "first_fired_at", "last_fired_at", "times_fired"},
		optional: []string{"cve", "rule"}},
	"items[].cve": {schema: "AlertEventCVEContext", required: []string{"status", "severity", "cvss_v3_score", "cvss_v4_score", "in_cisa_kev", "epss_score"},
		nullable: []string{"status", "severity", "cvss_v3_score", "cvss_v4_score", "epss_score"}},
	"items[].rule": {schema: "AlertEventRuleContext", required: []string{"name", "deleted", "matched_watchlist_items"}},
	"items[].rule.matched_watchlist_items[]": {schema: "AlertEventWatchlistMatch", required: []string{"watchlist_id", "item_id", "item_type"},
		optional: []string{"cpe", "cve_id", "ecosystem", "namespace", "package_name", "reason", "verdict", "version"}},
}

// watchlistRules are the members a watchlist page must have.
var watchlistRules = map[string]objectRule{
	"": {schema: "SpecListWatchlistsOutputBody", required: []string{"items"}, optional: []string{"$schema", "next_cursor"}},
	"items[]": {schema: "WatchlistEntry", required: []string{"id", "name", "item_count", "created_at", "updated_at"},
		optional: []string{"$schema", "description", "group_id"}},
}

// watchlistItemRules are the members a watchlist item page must have.
var watchlistItemRules = map[string]objectRule{
	"": {schema: "SpecListWatchlistItemsOutputBody", required: []string{"items"}, optional: []string{"$schema", "next_cursor"}},
	"items[]": {schema: "WatchlistItemEntry", required: []string{"id", "item_type", "created_at"},
		optional: []string{"$schema", "cpe_normalized", "cve_id", "ecosystem", "namespace", "package_name", "version"}},
}

// checkAlertEvents returns the check of an alert event page answering params. In feed order
// (order=asc) a page with entries carries the position after its last entry, and a request
// that sent a non-empty after gets a position back even with no entries: without it a poller
// would lose its place. Every matched watchlist item of a known type has its type's fields.
func checkAlertEvents(params *gen.ListAlertEventsParams) decodedCheck[gen.SpecListAlertEventsOutputBody] {
	ascending := params != nil && params.Order != nil && *params.Order == gen.ListAlertEventsParamsOrderAsc
	sentAfter := params != nil && params.After != nil && *params.After != ""
	return func(v *gen.SpecListAlertEventsOutputBody) error {
		if (ascending && len(v.Items) > 0) || sentAfter {
			if v.NextCursor == nil || *v.NextCursor == "" {
				return errors.New("next_cursor is missing, null or empty on a feed page that must say where to resume")
			}
		}
		for i, e := range v.Items {
			if e.Rule == nil {
				continue
			}
			for j, m := range e.Rule.MatchedWatchlistItems {
				if missing := itemFieldMissing(string(m.ItemType), m.Ecosystem, m.PackageName, m.Cpe, m.CveId, "cpe"); missing != "" {
					return fmt.Errorf("items[%d].rule.matched_watchlist_items[%d] is a %s item without %s", i, j, m.ItemType, missing)
				}
			}
		}
		return nil
	}
}

// checkWatchlistItems requires each item of a known type to have its type's fields.
func checkWatchlistItems(v *gen.SpecListWatchlistItemsOutputBody) error {
	for i, item := range v.Items {
		if missing := itemFieldMissing(string(item.ItemType), item.Ecosystem, item.PackageName, item.CpeNormalized, item.CveId, "cpe_normalized"); missing != "" {
			return fmt.Errorf("items[%d] is a %s item without %s", i, item.ItemType, missing)
		}
	}
	return nil
}

// itemFieldMissing returns the name of the first field a watchlist item of itemType must
// have and lacks, or "". The database requires ecosystem and package_name of a package item,
// the CPE of a cpe item (named cpeName in the response) and cve_id of a cve item; the spec
// makes them optional because which are present depends on the type. A type the client does
// not know requires nothing.
func itemFieldMissing(itemType string, ecosystem, packageName, cpe, cveID *string, cpeName string) string {
	switch itemType {
	case "package":
		if ecosystem == nil {
			return "ecosystem"
		}
		if packageName == nil {
			return "package_name"
		}
	case "cpe":
		if cpe == nil {
			return cpeName
		}
	case "cve":
		if cveID == nil {
			return "cve_id"
		}
	}
	return ""
}
