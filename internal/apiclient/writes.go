// ABOUTME: Validation of the four watchlist write responses: the documented success status, an added item that is the
// ABOUTME: one asked for, and replace counts that cover every distinct item sent. A refused answer is an uncertain write.
package apiclient

import (
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/apiclient/gen"
	"github.com/scarson/cvert-ops/internal/ecosystem"
)

// The success status each watchlist write answers with
// (internal/api/watchlists.go). Any other 2xx is not an answer the client can
// trust.
const (
	statusItemCreated  = 201
	statusItemDeleted  = 204
	statusItemsReplace = 200
)

// watchlistItemRule is the member rule of an added item, as openapi.json
// declares WatchlistItemEntry (TestObjectRulesMatchOpenAPI keeps it in step).
var watchlistItemRule = map[string]objectRule{
	"": {schema: "WatchlistItemEntry", required: []string{"id", "item_type", "created_at"},
		optional: []string{"$schema", "cpe_normalized", "cve_id", "ecosystem", "namespace", "package_name", "version"}},
}

// watchlistItemsReplacedRule is the member rule of a replace's counts. A
// missing or null count would decode to zero, which reads as a fact.
var watchlistItemsReplacedRule = map[string]objectRule{
	"": {schema: "WatchlistItemsReplaced", required: []string{"added", "removed", "unchanged"}, optional: []string{"$schema"}},
}

// WriteOutcomeUnknown reports whether err, returned by a write, leaves its
// outcome unknown: the server may have carried it out though the client cannot
// confirm it. That is a request that got no complete answer, a success answer
// the client refused, a 5xx answer (a gateway or a failed response encoding can
// give one after the write committed), or a success or 5xx answer too large to
// read: the client judges a body's size before its status, so an oversized 5xx
// arrives as a BodyTooLargeError. A request that ended with a CertificateFault
// was never sent. Otherwise only err's own type is read, never an error it
// wraps. A caller whose request may not have been sent at all decides that
// separately: an error before any send leaves nothing to be unknown.
func WriteOutcomeUnknown(err error) bool {
	switch e := err.(type) {
	case *TransportError:
		return CertificateFault(e) == ""
	case *DecodeError:
		return true
	case *BodyTooLargeError:
		return (e.Status >= http.StatusOK && e.Status < http.StatusMultipleChoices) ||
			(e.Status >= http.StatusInternalServerError && e.Status < 600)
	case *Problem:
		return e.Status >= http.StatusInternalServerError
	}
	return false
}

// asStored returns item with the package that the server reads from its purl in the fields of a
// package item, as the server stores and answers it. An item without a purl, or with one the
// server refuses, is returned as it is.
func asStored(item gen.CreateWatchlistItemBody) gen.CreateWatchlistItemBody {
	if item.Purl == nil {
		return item
	}
	c, err := ecosystem.FromRequestPurl(*item.Purl)
	if err != nil {
		return item
	}
	return gen.CreateWatchlistItemBody{ItemType: item.ItemType, Ecosystem: &c.Ecosystem, PackageName: &c.Name, Version: &c.Version}
}

// checkAddedItem requires an add's answer to carry a usable ID and creation
// time, and to be the item asked for. The server stores the request with
// four transformations, applied here too: a CVE ID in upper case, a CPE in
// lower case, an empty namespace as none and a purl as the package it names (asStored). Everything else is stored exactly. A requested type the client
// does not know must be answered with the same type.
func checkAddedItem(req gen.CreateWatchlistItemBody) decodedCheck[gen.WatchlistItemEntry] {
	req = asStored(req)
	return func(v *gen.WatchlistItemEntry) error {
		if uuid.UUID(v.Id) == uuid.Nil {
			return errors.New("id is the nil UUID")
		}
		if v.CreatedAt.IsZero() {
			return errors.New("created_at is the zero time")
		}
		if string(v.ItemType) != string(req.ItemType) {
			return fmt.Errorf("the answer is a %s item, not the %s item asked for", v.ItemType, req.ItemType)
		}
		differs := func(field string, got, want *string) error {
			if deref(got) != deref(want) {
				return fmt.Errorf("the answer's %s is not the one asked for", field)
			}
			return nil
		}
		// The server stores no field of another type than the item's own.
		foreign := func(fields map[string]*string) error {
			for name, value := range fields {
				if value != nil {
					return fmt.Errorf("the answer has %s, which a %s item does not hold", name, req.ItemType)
				}
			}
			return nil
		}
		switch req.ItemType {
		case gen.CreateWatchlistItemBodyItemTypeCve:
			want := strings.ToUpper(deref(req.CveId))
			return errors.Join(differs("cve_id", v.CveId, &want), foreign(map[string]*string{"ecosystem": v.Ecosystem,
				"package_name": v.PackageName, "namespace": v.Namespace, "version": v.Version, "cpe_normalized": v.CpeNormalized}))
		case gen.CreateWatchlistItemBodyItemTypePackage:
			return errors.Join(differs("ecosystem", v.Ecosystem, req.Ecosystem), differs("package_name", v.PackageName, req.PackageName),
				differs("namespace", v.Namespace, req.Namespace), differs("version", v.Version, req.Version),
				foreign(map[string]*string{"cpe_normalized": v.CpeNormalized, "cve_id": v.CveId}))
		case gen.CreateWatchlistItemBodyItemTypeCpe:
			want := strings.ToLower(deref(req.CpeNormalized))
			return errors.Join(differs("cpe_normalized", v.CpeNormalized, &want), foreign(map[string]*string{"ecosystem": v.Ecosystem,
				"package_name": v.PackageName, "namespace": v.Namespace, "version": v.Version, "cve_id": v.CveId}))
		}
		return nil
	}
}

// checkReplaceCounts requires non-negative counts whose added and unchanged
// together are distinct, the number of distinct items sent: the store counts
// every distinct requested item once in one of the two. removed has no upper
// bound, since a list can hold more than one request names.
func checkReplaceCounts(distinct int) decodedCheck[gen.WatchlistItemsReplaced] {
	return func(v *gen.WatchlistItemsReplaced) error {
		if v.Added < 0 || v.Removed < 0 || v.Unchanged < 0 {
			return fmt.Errorf("a count is negative: added %d, removed %d, unchanged %d", v.Added, v.Removed, v.Unchanged)
		}
		if v.Added+v.Unchanged != int64(distinct) {
			return fmt.Errorf("added %d and unchanged %d do not cover the %d distinct items sent", v.Added, v.Unchanged, distinct)
		}
		return nil
	}
}

// itemIdentity is an item as the store tells items apart: its type, its exact
// package fields with an empty namespace as none and a purl read as the package it names, its CPE in lower case, and
// its CVE ID in upper case.
type itemIdentity struct {
	itemType, ecosystem, packageName, namespace, version, cpe, cveID string
}

// distinctItems counts the distinct items of a whole-list replace.
func distinctItems(items []gen.CreateWatchlistItemBody) int {
	seen := make(map[itemIdentity]struct{}, len(items))
	for _, item := range items {
		item = asStored(item)
		seen[itemIdentity{
			itemType: string(item.ItemType), ecosystem: deref(item.Ecosystem), packageName: deref(item.PackageName),
			namespace: deref(item.Namespace), version: deref(item.Version), cpe: strings.ToLower(deref(item.CpeNormalized)), cveID: strings.ToUpper(deref(item.CveId)),
		}] = struct{}{}
	}
	return len(seen)
}

// distinctCVEs counts the distinct CVE IDs of a CVE-only replace, compared in
// upper case as the server stores them.
func distinctCVEs(ids []string) int {
	seen := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		seen[strings.ToUpper(id)] = struct{}{}
	}
	return len(seen)
}
