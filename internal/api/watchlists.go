// ABOUTME: HTTP handlers for watchlist and watchlist item management.
// ABOUTME: Supports package (ecosystem+name), CPE and CVE item types, added singly, replaced as a whole list, or CVE items replaced alone.
package api

import (
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/danielgtaylor/huma/v2"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/audit"
	"github.com/scarson/cvert-ops/internal/check"
	"github.com/scarson/cvert-ops/internal/ecosystem"
	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/tier"
)

// Page sizes of the watchlist and watchlist item lists: the default and the largest
// limit a request may ask for.
const (
	maxWatchlistPage     = 20
	maxWatchlistItemPage = 50
)

// maxReplaceWatchlistItems is the most items one replace request may name. A CVE item is
// about 50 bytes of JSON, so a list at this cap is about 500 KB and fits the 1 MiB request
// limit. A list of long package or CPE items reaches the request limit first.
const maxReplaceWatchlistItems = 10000

// problemTypeWatchlistItemExists marks a 409 for adding an item identical to one already live
// on the watchlist. The caller can treat the item as present; no other 409 carries this type.
const problemTypeWatchlistItemExists = "urn:cvert:error:watchlist_item_exists"

// Length limits on watchlist item fields, matching the column CHECK constraints.
const (
	maxWatchlistPackageNameLen = 255
	maxWatchlistNamespaceLen   = 255
	maxWatchlistCPELen         = 512
	maxWatchlistCVEIDLen       = 32
	maxWatchlistVersionLen     = 256
)

// ── Request / response types ──────────────────────────────────────────────────

type createWatchlistBody struct {
	Name        string  `json:"name" maxLength:"255"`
	Description *string `json:"description" maxLength:"1000"`
	GroupID     *string `json:"group_id"`
}

// patchWatchlistBody fields are optional: an omitted field keeps its current
// value, and group_id null removes the watchlist from its group.
type patchWatchlistBody struct {
	Name        *string                `json:"name,omitempty" maxLength:"255"`
	Description *string                `json:"description,omitempty" maxLength:"1000"`
	GroupID     clearableField[string] `json:"group_id,omitempty"`
}

type watchlistEntry struct {
	ID          string  `json:"id" format:"uuid"`
	Name        string  `json:"name"`
	Description *string `json:"description,omitzero" nullable:"false"`
	GroupID     *string `json:"group_id,omitzero" nullable:"false" format:"uuid"`
	ItemCount   int64   `json:"item_count"`
	CreatedAt   string  `json:"created_at" format:"date-time"`
	UpdatedAt   string  `json:"updated_at" format:"date-time"`
}

// createWatchlistItemBody fields beyond item_type apply to one item type each:
// ecosystem, package_name, namespace, version and purl to package, cpe_normalized to cpe, cve_id to cve.
// parseWatchlistItem refuses a field of another type.
type createWatchlistItemBody struct {
	ItemType      string  `json:"item_type" enum:"package,cpe,cve"`
	Ecosystem     *string `json:"ecosystem,omitempty" maxLength:"64"`
	PackageName   *string `json:"package_name,omitempty" maxLength:"255" doc:"The package's full name as its ecosystem writes it, any scope or group included, such as @types/node on npm or org.apache.logging.log4j:log4j-core on Maven. The item matches advisories by ecosystem and this whole name."`
	Namespace     *string `json:"namespace,omitempty" maxLength:"255" doc:"Stored with the item and not used for matching. Leave it out, and give the scope or group in package_name."`
	CpeNormalized *string `json:"cpe_normalized,omitempty" maxLength:"512"`
	CveID         *string `json:"cve_id,omitempty" maxLength:"32" doc:"CVE identifier such as CVE-2024-3094. Stored in upper case."`
	Version       *string `json:"version,omitempty" maxLength:"256" doc:"The version in use, as the ecosystem writes it, such as 4.17.21. The item then matches only the CVEs that POST /orgs/{org_id}/check would list for the package at this version: affected, or not possible to evaluate. Without it the item matches every version. Only for npm, PyPI, Go, Maven, crates.io, RubyGems, NuGet, Hex, Pub and Packagist packages; refused with 422 for any other, a Linux distribution's included."`
	Purl          *string `json:"purl,omitempty" maxLength:"1024" doc:"A package URL that holds a version, such as pkg:npm/lodash@4.17.21, in place of ecosystem, package_name, namespace and version. The item is stored and listed by the ecosystem, name and version it gives."`
}

type watchlistItemEntry struct {
	ID            string  `json:"id" format:"uuid"`
	ItemType      string  `json:"item_type" enum:"package,cpe,cve"`
	Ecosystem     *string `json:"ecosystem,omitzero" nullable:"false"`
	PackageName   *string `json:"package_name,omitzero" nullable:"false"`
	Namespace     *string `json:"namespace,omitzero" nullable:"false" doc:"The namespace stored with a package item. Not used for matching."`
	CpeNormalized *string `json:"cpe_normalized,omitzero" nullable:"false"`
	CveID         *string `json:"cve_id,omitzero" nullable:"false"`
	Version       *string `json:"version,omitzero" nullable:"false" doc:"The version of a package item. Absent when the item matches every version."`
	CreatedAt     string  `json:"created_at" format:"date-time"`
}

type replaceWatchlistItemsBody struct {
	Items []createWatchlistItemBody `json:"items" maxItems:"10000" doc:"The complete list of items the watchlist should hold. An empty array removes every item."`
}

type replaceWatchlistCVEItemsBody struct {
	CveIDs []string `json:"cve_ids" maxItems:"10000" maxLength:"32" doc:"The complete set of CVE identifiers the watchlist's CVE items should hold, such as CVE-2024-3094. Stored in upper case. An empty array removes every CVE item."`
}

type watchlistItemsReplaced struct {
	Added     int `json:"added" doc:"Items that were not on the watchlist and were added"`
	Removed   int `json:"removed" doc:"Items that were on the watchlist, not in the request, and were removed"`
	Unchanged int `json:"unchanged" doc:"Items that were already on the watchlist and were left as they are"`
}

// ── Cursor helpers ────────────────────────────────────────────────────────────

// watchlistCursor is the JSON-encoded keyset cursor for watchlist pagination.
type watchlistCursor struct {
	T  string `json:"t"`  // created_at RFC3339Nano
	ID string `json:"id"` // UUID tiebreaker
}

// watchlistItemCursor is the JSON-encoded keyset cursor for watchlist item pagination.
type watchlistItemCursor struct {
	ID string `json:"id"`
}

// ── Mapping helpers ───────────────────────────────────────────────────────────

func watchlistToEntry(r store.WatchlistRow) watchlistEntry {
	e := watchlistEntry{
		ID:        r.ID.String(),
		Name:      r.Name,
		ItemCount: r.ItemCount,
		CreatedAt: r.CreatedAt.Format(time.RFC3339),
		UpdatedAt: r.UpdatedAt.Format(time.RFC3339),
	}
	if r.Description.Valid {
		e.Description = &r.Description.String
	}
	if r.GroupID.Valid {
		s := r.GroupID.UUID.String()
		e.GroupID = &s
	}
	return e
}

func watchlistItemToEntry(item store.WatchlistItemRow) watchlistItemEntry {
	e := watchlistItemEntry{
		ID:        item.ID.String(),
		ItemType:  string(item.ItemType),
		CreatedAt: item.CreatedAt.Format(time.RFC3339),
	}
	if item.Ecosystem.Valid {
		e.Ecosystem = &item.Ecosystem.String
	}
	if item.PackageName.Valid {
		e.PackageName = &item.PackageName.String
	}
	if item.Namespace.Valid {
		e.Namespace = &item.Namespace.String
	}
	if item.CpeNormalized.Valid {
		e.CpeNormalized = &item.CpeNormalized.String
	}
	if item.CveID.Valid {
		e.CveID = &item.CveID.String
	}
	if item.Version.Valid {
		e.Version = &item.Version.String
	}
	return e
}

// validWatchlistItemText reports whether s can be stored in a watchlist item text field:
// not blank and within maxLen characters.
func validWatchlistItemText(s string, maxLen int) bool {
	return strings.TrimSpace(s) != "" && utf8.RuneCountInString(s) <= maxLen
}

// hasSurroundingSpace reports whether s starts or ends with white space. An item's text is
// compared exactly, a CPE as a prefix, and the names feeds send have none: such an item would
// match nothing with no hint why.
func hasSurroundingSpace(s string) bool {
	return strings.TrimSpace(s) != s
}

// foreignWatchlistItemField returns the name of the first field of req that applies to an
// item type other than req.ItemType, or "" when there is none or req.ItemType is not an
// item type. A field sent as null counts as absent.
func foreignWatchlistItemField(req createWatchlistItemBody) string {
	fields := []struct {
		name     string
		sent     bool
		itemType string
	}{
		{"ecosystem", req.Ecosystem != nil, "package"},
		{"package_name", req.PackageName != nil, "package"},
		{"namespace", req.Namespace != nil, "package"},
		{"version", req.Version != nil, "package"},
		{"purl", req.Purl != nil, "package"},
		{"cpe_normalized", req.CpeNormalized != nil, "cpe"},
		{"cve_id", req.CveID != nil, "cve"},
	}
	switch req.ItemType {
	case "package", "cpe", "cve":
	default:
		return ""
	}
	for _, f := range fields {
		if f.sent && f.itemType != req.ItemType {
			return f.name
		}
	}
	return ""
}

// parseWatchlistItem validates a watchlist item from a request and returns its store
// parameters, or the validation failure. loc is the item's location in the request body.
// A field that applies to another item type is refused, so that it is not dropped silently.
func parseWatchlistItem(req createWatchlistItemBody, loc string) (store.CreateWatchlistItemParams, *huma.ErrorDetail) {
	invalid := func(message, field string) (store.CreateWatchlistItemParams, *huma.ErrorDetail) {
		return store.CreateWatchlistItemParams{}, &huma.ErrorDetail{Message: message, Location: loc + field}
	}

	if field := foreignWatchlistItemField(req); field != "" {
		return invalid(fmt.Sprintf("%s does not apply to %s items", field, req.ItemType), "."+field)
	}

	surroundingSpace := func(value, field string) (store.CreateWatchlistItemParams, *huma.ErrorDetail) {
		return invalid(fmt.Sprintf("%s %q must not start or end with white space", field, value), "."+field)
	}

	switch req.ItemType {
	case "package":
		if req.Purl != nil {
			p, message, field := parseWatchlistPurl(req)
			if message != "" {
				return invalid(message, field)
			}
			return p, nil
		}
		if req.Ecosystem == nil || req.PackageName == nil {
			return invalid("ecosystem and package_name are required for package items", "")
		}
		if !ecosystem.Valid(*req.Ecosystem) {
			return invalid(ecosystem.Refusal(*req.Ecosystem), ".ecosystem")
		}
		if !validWatchlistItemText(*req.PackageName, maxWatchlistPackageNameLen) {
			return invalid(fmt.Sprintf("package_name must be 1 to %d characters", maxWatchlistPackageNameLen), ".package_name")
		}
		if hasSurroundingSpace(*req.PackageName) {
			return surroundingSpace(*req.PackageName, "package_name")
		}
		namespace := req.Namespace
		if namespace != nil && *namespace == "" {
			namespace = nil
		}
		if namespace != nil && !validWatchlistItemText(*namespace, maxWatchlistNamespaceLen) {
			return invalid(fmt.Sprintf("namespace must be at most %d characters", maxWatchlistNamespaceLen), ".namespace")
		}
		if namespace != nil && hasSurroundingSpace(*namespace) {
			return surroundingSpace(*namespace, "namespace")
		}
		if req.Version != nil {
			switch {
			case !ecosystem.TakesItemVersion(*req.Ecosystem):
				return invalid(watchlistVersionUnsupported(*req.Ecosystem), ".version")
			case !validWatchlistItemText(*req.Version, maxWatchlistVersionLen) || strings.ContainsFunc(*req.Version, unicode.IsControl):
				return invalid(fmt.Sprintf("version must be 1 to %d characters, without control characters", maxWatchlistVersionLen), ".version")
			case strings.ContainsFunc(*req.PackageName, unicode.IsControl):
				return invalid("package_name must not hold control characters when the item has a version", ".package_name")
			case hasSurroundingSpace(*req.Version):
				return surroundingSpace(*req.Version, "version")
			}
		}
		return store.CreateWatchlistItemParams{
			ItemType:    store.WatchlistItemType("package"),
			Ecosystem:   req.Ecosystem,
			PackageName: req.PackageName,
			Namespace:   namespace,
			Version:     req.Version,
		}, nil
	case "cpe":
		if req.CpeNormalized == nil {
			return invalid("cpe_normalized is required for cpe items", ".cpe_normalized")
		}
		// CPE names compare without regard to case, and feeds' CPEs are stored in lower case.
		cpe := strings.ToLower(*req.CpeNormalized)
		if !strings.HasPrefix(cpe, "cpe:2.3:") {
			return invalid("cpe_normalized must start with cpe:2.3:", ".cpe_normalized")
		}
		if !validWatchlistItemText(cpe, maxWatchlistCPELen) {
			return invalid(fmt.Sprintf("cpe_normalized must be at most %d characters", maxWatchlistCPELen), ".cpe_normalized")
		}
		if hasSurroundingSpace(cpe) {
			return surroundingSpace(cpe, "cpe_normalized")
		}
		return store.CreateWatchlistItemParams{
			ItemType:      store.WatchlistItemType("cpe"),
			CpeNormalized: &cpe,
		}, nil
	case "cve":
		if req.CveID == nil {
			return invalid("cve_id is required for cve items", ".cve_id")
		}
		cveID, ok := normalizeWatchlistCVEID(*req.CveID)
		if !ok {
			return invalid("cve_id must be a CVE identifier such as CVE-2024-3094", ".cve_id")
		}
		return store.CreateWatchlistItemParams{
			ItemType: store.WatchlistItemType("cve"),
			CveID:    &cveID,
		}, nil
	default:
		return invalid("item_type must be 'package', 'cpe' or 'cve'", ".item_type")
	}
}

// watchlistVersionUnsupported is the refusal of a version on a package of eco.
func watchlistVersionUnsupported(eco string) string {
	return fmt.Sprintf("a version is not supported for %s packages yet: leave it out to match every version", eco)
}

// parseWatchlistPurl returns the store parameters of a package item given by its package URL,
// or the message and field of the refusal. It reads the URL as the version check does.
func parseWatchlistPurl(req createWatchlistItemBody) (p store.CreateWatchlistItemParams, message, field string) {
	for _, f := range []struct {
		name string
		sent bool
	}{
		{"ecosystem", req.Ecosystem != nil}, {"package_name", req.PackageName != nil},
		{"namespace", req.Namespace != nil}, {"version", req.Version != nil},
	} {
		if f.sent {
			return p, f.name + " does not apply beside purl, which gives the package and its version", "." + f.name
		}
	}
	if *req.Purl == "" {
		return p, "purl must be a package URL with a version, such as pkg:npm/lodash@4.17.21", ".purl"
	}
	item := check.ParseItem(0, check.RawItem{Purl: *req.Purl})
	switch {
	case item.Error != nil:
		return p, item.Error.Message, ".purl"
	case !ecosystem.TakesItemVersion(item.Package.Ecosystem):
		return p, watchlistVersionUnsupported(item.Package.Ecosystem), ".purl"
	case !validWatchlistItemText(item.Package.Name, maxWatchlistPackageNameLen) || hasSurroundingSpace(item.Package.Name):
		return p, fmt.Sprintf("the package name in purl must be 1 to %d characters, without white space at either end", maxWatchlistPackageNameLen), ".purl"
	case !validWatchlistItemText(item.Version, maxWatchlistVersionLen) || hasSurroundingSpace(item.Version):
		return p, fmt.Sprintf("the version in purl must be 1 to %d characters, without white space at either end", maxWatchlistVersionLen), ".purl"
	}
	return store.CreateWatchlistItemParams{
		ItemType:    store.WatchlistItemType("package"),
		Ecosystem:   &item.Package.Ecosystem,
		PackageName: &item.Package.Name,
		Version:     &item.Version,
	}, "", ""
}

// normalizeWatchlistCVEID returns id in upper case, and whether it is a CVE identifier
// within the column's length limit. cves.cve_id is upper case and the watchlist filter
// compares it exactly.
func normalizeWatchlistCVEID(id string) (string, bool) {
	cveID := strings.ToUpper(id)
	return cveID, len(cveID) <= maxWatchlistCVEIDLen && isValidCVEID(cveID)
}

// isUniqueViolation returns true if err (or any wrapped error) is a Postgres unique constraint violation.
func isUniqueViolation(err error) bool {
	return store.IsUniqueViolation(err)
}

// ── Handlers ──────────────────────────────────────────────────────────────────

// createWatchlistHandler handles POST /api/v1/orgs/{org_id}/watchlists.
// Requires member+.
func (srv *Server) createWatchlistHandler(w http.ResponseWriter, r *http.Request) {
	orgID, ok := r.Context().Value(ctxOrgID).(uuid.UUID)
	if !ok {
		writeProblem(w, http.StatusBadRequest, "bad request")
		return
	}

	resolver, ok := r.Context().Value(ctxTierResolver).(*tier.Resolver)
	if !ok {
		slog.ErrorContext(r.Context(), "tier resolver missing from context")
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}

	var req createWatchlistBody
	if !decodeJSON(w, r, &req) {
		return
	}
	if strings.TrimSpace(req.Name) == "" {
		writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed",
			&huma.ErrorDetail{Message: "name is required", Location: "body.name"})
		return
	}
	if detail := nameTooLong(req.Name); detail != nil {
		writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed", detail)
		return
	}
	if req.Description != nil {
		if detail := textTooLong("description", *req.Description, maxDescriptionLength); detail != nil {
			writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed", detail)
			return
		}
	}

	var groupID uuid.NullUUID
	if req.GroupID != nil {
		id, ok := srv.resolveWatchlistGroup(w, r, orgID, *req.GroupID)
		if !ok {
			return
		}
		groupID = uuid.NullUUID{UUID: id, Valid: true}
	}

	var desc sql.NullString
	if req.Description != nil {
		desc = sql.NullString{String: *req.Description, Valid: true}
	}

	row, err := srv.store.CreateWatchlistWithinLimit(r.Context(), orgID, resolver.ResolveInt(tier.LimitWatchlists), groupID, req.Name, desc)
	if err != nil {
		if errors.Is(err, store.ErrTierLimit) {
			srv.auditLog(r, audit.Entry{
				OrgID:      orgID,
				Action:     "create",
				EntityType: "watchlist",
				Success:    false,
				Metadata:   map[string]any{"reason": "tier_limit"},
			})
			writeProblemTyped(w, http.StatusForbidden, problemTypeTierLimit, "watchlist limit reached for current tier")
			return
		}
		if isUniqueViolation(err) {
			writeProblem(w, http.StatusConflict, "watchlist name already exists")
			return
		}
		slog.ErrorContext(r.Context(), "create watchlist", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}

	wlEntry := watchlistToEntry(*row)
	writeLocation(w, r, row.ID.String())
	writeJSON(w, http.StatusCreated, wlEntry)
	srv.auditLog(r, audit.Entry{
		OrgID:      orgID,
		Action:     "create",
		EntityType: "watchlist",
		EntityID:   row.ID.String(),
		EntityName: row.Name,
		Success:    true,
		NewState:   wlEntry,
	})
}

// getWatchlistHandler handles GET /api/v1/orgs/{org_id}/watchlists/{id}.
// Requires viewer+.
func (srv *Server) getWatchlistHandler(w http.ResponseWriter, r *http.Request) {
	orgID, ok := r.Context().Value(ctxOrgID).(uuid.UUID)
	if !ok {
		writeProblem(w, http.StatusBadRequest, "bad request")
		return
	}

	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "invalid id")
		return
	}

	row, err := srv.store.GetWatchlist(r.Context(), orgID, id)
	if err != nil {
		slog.ErrorContext(r.Context(), "get watchlist", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}
	if row == nil {
		writeProblem(w, http.StatusNotFound, "not found")
		return
	}

	writeJSON(w, http.StatusOK, watchlistToEntry(*row))
}

// listWatchlistsHandler handles GET /api/v1/orgs/{org_id}/watchlists.
// Requires viewer+. Cursor-based pagination on (created_at DESC, id DESC).
func (srv *Server) listWatchlistsHandler(w http.ResponseWriter, r *http.Request) {
	orgID, ok := r.Context().Value(ctxOrgID).(uuid.UUID)
	if !ok {
		writeProblem(w, http.StatusBadRequest, "bad request")
		return
	}

	query := r.URL.Query()
	limit, ok := parsePageLimit(w, query, maxWatchlistPage)
	if !ok {
		return
	}
	var afterTime *time.Time
	var afterID *uuid.UUID

	if c := query.Get("cursor"); c != "" {
		var cur watchlistCursor
		if err := decodePageCursor(c, &cur); err != nil {
			writeProblemTyped(w, http.StatusBadRequest, problemTypeInvalidCursor, "invalid cursor")
			return
		}
		t, err := time.Parse(time.RFC3339Nano, cur.T)
		if err != nil {
			writeProblemTyped(w, http.StatusBadRequest, problemTypeInvalidCursor, "invalid cursor")
			return
		}
		id, err := uuid.Parse(cur.ID)
		if err != nil {
			writeProblemTyped(w, http.StatusBadRequest, problemTypeInvalidCursor, "invalid cursor")
			return
		}
		afterTime = &t
		afterID = &id
	}

	rows, err := srv.store.ListWatchlists(r.Context(), orgID, afterTime, afterID, limit+1)
	if err != nil {
		slog.ErrorContext(r.Context(), "list watchlists", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}

	var nextCursor string
	if len(rows) > limit {
		rows = rows[:limit]
		last := rows[len(rows)-1]
		nextCursor = encodePageCursor(watchlistCursor{
			T:  last.CreatedAt.UTC().Format(time.RFC3339Nano),
			ID: last.ID.String(),
		})
	}

	entries := make([]watchlistEntry, 0, len(rows))
	for _, wl := range rows {
		entries = append(entries, watchlistToEntry(wl))
	}
	writeList(w, entries, nextCursor)
}

// resolveWatchlistGroup parses a watchlist's group_id and checks that it names
// an active group in the org. The foreign key on watchlists.group_id does not
// check the org, because Postgres runs foreign-key checks without RLS. On
// failure it writes the problem response and returns false.
func (srv *Server) resolveWatchlistGroup(w http.ResponseWriter, r *http.Request, orgID uuid.UUID, raw string) (uuid.UUID, bool) {
	id, err := uuid.Parse(raw)
	if err != nil {
		writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed",
			&huma.ErrorDetail{Message: "invalid group_id", Location: "body.group_id"})
		return uuid.Nil, false
	}
	group, err := srv.store.GetGroupIfActive(r.Context(), orgID, id)
	if err != nil {
		slog.ErrorContext(r.Context(), "watchlist: get group", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return uuid.Nil, false
	}
	if group == nil {
		writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed",
			&huma.ErrorDetail{Message: "group not found", Location: "body.group_id"})
		return uuid.Nil, false
	}
	return id, true
}

// updateWatchlistHandler handles PATCH /api/v1/orgs/{org_id}/watchlists/{id}.
// Requires member+. Only updates non-nil fields.
func (srv *Server) updateWatchlistHandler(w http.ResponseWriter, r *http.Request) {
	orgID, ok := r.Context().Value(ctxOrgID).(uuid.UUID)
	if !ok {
		writeProblem(w, http.StatusBadRequest, "bad request")
		return
	}

	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "invalid id")
		return
	}

	var req patchWatchlistBody
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.Name != nil {
		if strings.TrimSpace(*req.Name) == "" {
			writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed",
				&huma.ErrorDetail{Message: "name cannot be empty", Location: "body.name"})
			return
		}
		if detail := nameTooLong(*req.Name); detail != nil {
			writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed", detail)
			return
		}
	}
	var groupID uuid.NullUUID // null takes the watchlist out of its group
	if req.GroupID.Sent && req.GroupID.Value != nil {
		gid, ok := srv.resolveWatchlistGroup(w, r, orgID, *req.GroupID.Value)
		if !ok {
			return
		}
		groupID = uuid.NullUUID{UUID: gid, Valid: true}
	}

	current, row, err := srv.store.UpdateWatchlist(r.Context(), orgID, id, func(watchlist *store.WatchlistRow) error {
		if req.Name != nil {
			watchlist.Name = *req.Name
		}
		if req.Description != nil {
			if detail := textTooLong("description", *req.Description, maxDescriptionLength); detail != nil && *req.Description != watchlist.Description.String {
				return invalidEdit(detail)
			}
			watchlist.Description = sql.NullString{String: *req.Description, Valid: true}
		}
		if req.GroupID.Sent {
			watchlist.GroupID = groupID
		}
		return nil
	})
	if err != nil {
		writeEditError(w, r, err, "update watchlist", "", "watchlist name already exists")
		return
	}
	if row == nil {
		writeProblem(w, http.StatusNotFound, "not found")
		return
	}
	newEntry := watchlistToEntry(*row)
	writeJSON(w, http.StatusOK, newEntry)
	srv.auditLog(r, audit.Entry{
		OrgID:      orgID,
		Action:     "update",
		EntityType: "watchlist",
		EntityID:   id.String(),
		EntityName: row.Name,
		Success:    true,
		OldState:   watchlistToEntry(*current),
		NewState:   newEntry,
	})
}

// deleteWatchlistHandler handles DELETE /api/v1/orgs/{org_id}/watchlists/{id}.
// Requires member+. Soft-deletes the watchlist and its items.
func (srv *Server) deleteWatchlistHandler(w http.ResponseWriter, r *http.Request) {
	orgID, ok := r.Context().Value(ctxOrgID).(uuid.UUID)
	if !ok {
		writeProblem(w, http.StatusBadRequest, "bad request")
		return
	}

	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "invalid id")
		return
	}

	// Fetch before delete for audit log.
	current, err := srv.store.GetWatchlist(r.Context(), orgID, id)
	if err != nil {
		slog.ErrorContext(r.Context(), "get watchlist for delete", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}
	if current == nil {
		writeProblem(w, http.StatusNotFound, "not found")
		return
	}

	if err := srv.store.DeleteWatchlist(r.Context(), orgID, id); err != nil {
		slog.ErrorContext(r.Context(), "delete watchlist", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}
	srv.auditLog(r, audit.Entry{
		OrgID:      orgID,
		Action:     "delete",
		EntityType: "watchlist",
		EntityID:   id.String(),
		EntityName: current.Name,
		Success:    true,
		OldState:   watchlistToEntry(*current),
	})
	w.WriteHeader(http.StatusNoContent)
}

// createWatchlistItemHandler handles POST /api/v1/orgs/{org_id}/watchlists/{id}/items.
// Requires member+.
func (srv *Server) createWatchlistItemHandler(w http.ResponseWriter, r *http.Request) {
	orgID, ok := r.Context().Value(ctxOrgID).(uuid.UUID)
	if !ok {
		writeProblem(w, http.StatusBadRequest, "bad request")
		return
	}

	watchlistID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "invalid watchlist id")
		return
	}

	var req createWatchlistItemBody
	if !decodeJSON(w, r, &req) {
		return
	}

	p, detail := parseWatchlistItem(req, "body")
	if detail != nil {
		writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed", detail)
		return
	}

	// Foreign-key checks run without RLS, so the insert alone would accept another org's
	// watchlist ID, and the row would then occupy that watchlist's unique index.
	owned, err := srv.store.ValidateWatchlistsOwnership(r.Context(), orgID, []uuid.UUID{watchlistID})
	if err != nil {
		slog.ErrorContext(r.Context(), "check watchlist ownership", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}
	if !owned {
		writeProblem(w, http.StatusNotFound, "not found")
		return
	}

	item, err := srv.store.CreateWatchlistItem(r.Context(), orgID, watchlistID, p)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrWatchlistItemExists):
			writeProblemTyped(w, http.StatusConflict, problemTypeWatchlistItemExists, "item already exists in watchlist")
			return
		case errors.Is(err, store.ErrWatchlistItemNamespaceDiffers):
			writeProblem(w, http.StatusConflict, "package is already in the watchlist with a different namespace")
			return
		case errors.Is(err, store.ErrWatchlistItemConflictGone):
			writeProblem(w, http.StatusConflict, "item conflicted with an item that has since been removed; retry the request")
			return
		}
		slog.ErrorContext(r.Context(), "create watchlist item", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}
	if item == nil {
		// The watchlist was deleted after the ownership check.
		writeProblem(w, http.StatusNotFound, "not found")
		return
	}

	writeLocation(w, r, item.ID.String())
	writeJSON(w, http.StatusCreated, watchlistItemToEntry(*item))
	srv.auditLog(r, watchlistItemAuditEntry(orgID, "create", *item))
}

// watchlistItemAuditEntry is the audit entry for a single item added to or removed from a
// watchlist. It names the watchlist, the item and its type, and leaves out the item's values,
// which describe what the org runs.
func watchlistItemAuditEntry(orgID uuid.UUID, action string, item store.WatchlistItemRow) audit.Entry {
	return audit.Entry{
		OrgID:      orgID,
		Action:     action,
		EntityType: "watchlist_item",
		EntityID:   item.ID.String(),
		Success:    true,
		Metadata:   map[string]any{"watchlist_id": item.WatchlistID.String(), "item_type": string(item.ItemType)},
	}
}

// replaceWatchlistItemsHandler handles PUT /api/v1/orgs/{org_id}/watchlists/{id}/items.
// Requires member+. Makes the watchlist hold exactly the items in the request, in one
// transaction. Items already on the watchlist keep their rows, so repeating a request
// changes nothing. An empty array clears the watchlist. A missing items key is rejected, so
// that a client bug cannot read as a request to clear it.
func (srv *Server) replaceWatchlistItemsHandler(w http.ResponseWriter, r *http.Request) {
	orgID, ok := r.Context().Value(ctxOrgID).(uuid.UUID)
	if !ok {
		writeProblem(w, http.StatusBadRequest, "bad request")
		return
	}

	watchlistID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "invalid watchlist id")
		return
	}

	var req replaceWatchlistItemsBody
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.Items == nil {
		writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed",
			&huma.ErrorDetail{Message: "items is required: send an empty array to clear the watchlist", Location: "body.items"})
		return
	}
	if len(req.Items) > maxReplaceWatchlistItems {
		writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed",
			&huma.ErrorDetail{Message: fmt.Sprintf("items must hold at most %d items", maxReplaceWatchlistItems), Location: "body.items"})
		return
	}

	items := make([]store.CreateWatchlistItemParams, 0, len(req.Items))
	for i, raw := range req.Items {
		item, detail := parseWatchlistItem(raw, fmt.Sprintf("body.items[%d]", i))
		if detail != nil {
			writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed", detail)
			return
		}
		items = append(items, item)
	}

	result, err := srv.store.ReplaceWatchlistItems(r.Context(), orgID, watchlistID, items)
	if err != nil {
		if isUniqueViolation(err) {
			writeProblem(w, http.StatusConflict, "items name the same package and version more than once with different namespaces")
			return
		}
		slog.ErrorContext(r.Context(), "replace watchlist items", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}
	srv.writeWatchlistItemsReplaced(w, r, orgID, watchlistID, result, nil)
}

// replaceWatchlistCVEItemsHandler handles PUT /api/v1/orgs/{org_id}/watchlists/{id}/cve-items.
// Requires member+. Makes the watchlist's CVE items exactly the IDs in the request, in one
// transaction, and leaves its package and CPE items alone. A route of its own, not a query
// parameter on PUT .../items, so that a server or a misspelling that ignores the parameter
// cannot read the request as a whole-list replace and remove the other items. A missing
// cve_ids key is rejected; an empty array clears the CVE items.
func (srv *Server) replaceWatchlistCVEItemsHandler(w http.ResponseWriter, r *http.Request) {
	orgID, ok := r.Context().Value(ctxOrgID).(uuid.UUID)
	if !ok {
		writeProblem(w, http.StatusBadRequest, "bad request")
		return
	}

	watchlistID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "invalid watchlist id")
		return
	}

	var req replaceWatchlistCVEItemsBody
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.CveIDs == nil {
		writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed",
			&huma.ErrorDetail{Message: "cve_ids is required: send an empty array to remove every CVE item", Location: "body.cve_ids"})
		return
	}
	if len(req.CveIDs) > maxReplaceWatchlistItems {
		writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed",
			&huma.ErrorDetail{Message: fmt.Sprintf("cve_ids must hold at most %d IDs", maxReplaceWatchlistItems), Location: "body.cve_ids"})
		return
	}

	cveIDs := make([]string, 0, len(req.CveIDs))
	for i, raw := range req.CveIDs {
		cveID, ok := normalizeWatchlistCVEID(raw)
		if !ok {
			writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed",
				&huma.ErrorDetail{Message: "must be a CVE identifier such as CVE-2024-3094", Location: fmt.Sprintf("body.cve_ids[%d]", i)})
			return
		}
		cveIDs = append(cveIDs, cveID)
	}

	result, err := srv.store.ReplaceWatchlistCVEItems(r.Context(), orgID, watchlistID, cveIDs)
	if err != nil {
		slog.ErrorContext(r.Context(), "replace watchlist cve items", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}
	srv.writeWatchlistItemsReplaced(w, r, orgID, watchlistID, result, map[string]any{"item_type": "cve"})
}

// writeWatchlistItemsReplaced answers a replace of a watchlist's items: 404 when result is
// nil, which the store returns for a missing or deleted watchlist, and otherwise the counts.
// A replace that added or removed an item is audited, with metadata added to the counts; one
// that changed nothing is not, so a scheduled push of an unchanged list does not fill the log.
func (srv *Server) writeWatchlistItemsReplaced(w http.ResponseWriter, r *http.Request, orgID, watchlistID uuid.UUID, result *store.ReplaceWatchlistItemsResult, metadata map[string]any) {
	if result == nil {
		writeProblem(w, http.StatusNotFound, "not found")
		return
	}

	writeJSON(w, http.StatusOK, watchlistItemsReplaced{
		Added:     result.Added,
		Removed:   result.Removed,
		Unchanged: result.Unchanged,
	})
	if result.Added > 0 || result.Removed > 0 {
		meta := map[string]any{"items_added": result.Added, "items_removed": result.Removed}
		maps.Copy(meta, metadata)
		srv.auditLog(r, audit.Entry{
			OrgID:      orgID,
			Action:     "update",
			EntityType: "watchlist",
			EntityID:   watchlistID.String(),
			Success:    true,
			Metadata:   meta,
		})
	}
}

// listWatchlistItemsHandler handles GET /api/v1/orgs/{org_id}/watchlists/{id}/items.
// Requires viewer+. Cursor-based pagination on id ASC.
func (srv *Server) listWatchlistItemsHandler(w http.ResponseWriter, r *http.Request) {
	orgID, ok := r.Context().Value(ctxOrgID).(uuid.UUID)
	if !ok {
		writeProblem(w, http.StatusBadRequest, "bad request")
		return
	}

	watchlistID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "invalid watchlist id")
		return
	}

	query := r.URL.Query()
	limit, ok := parsePageLimit(w, query, maxWatchlistItemPage)
	if !ok {
		return
	}
	var itemTypeFilter *store.WatchlistItemType
	var afterID *uuid.UUID

	// Absent means no filter. Present, it must be one value naming an item type: an empty
	// value would list everything, and a repeat would leave the filter to the first value.
	if values, present := query["item_type"]; present {
		var t store.WatchlistItemType
		if len(values) == 1 {
			t = store.WatchlistItemType(values[0])
		}
		switch t {
		case store.WatchlistItemType("package"), store.WatchlistItemType("cpe"), store.WatchlistItemType("cve"):
			itemTypeFilter = &t
		default:
			writeProblem(w, http.StatusBadRequest, "invalid item_type: give it once, as package, cpe or cve")
			return
		}
	}
	if a := query.Get("cursor"); a != "" {
		var cur watchlistItemCursor
		if err := decodePageCursor(a, &cur); err != nil {
			writeProblemTyped(w, http.StatusBadRequest, problemTypeInvalidCursor, "invalid cursor")
			return
		}
		id, err := uuid.Parse(cur.ID)
		if err != nil {
			writeProblemTyped(w, http.StatusBadRequest, problemTypeInvalidCursor, "invalid cursor")
			return
		}
		afterID = &id
	}

	items, err := srv.store.ListWatchlistItems(r.Context(), orgID, watchlistID, itemTypeFilter, afterID, limit+1)
	if err != nil {
		slog.ErrorContext(r.Context(), "list watchlist items", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}
	// The list reads only items of a live watchlist, so an empty page can mean the
	// watchlist is missing or deleted. That answers 404, as the detail route does.
	if len(items) == 0 {
		live, err := srv.store.ValidateWatchlistsOwnership(r.Context(), orgID, []uuid.UUID{watchlistID})
		if err != nil {
			slog.ErrorContext(r.Context(), "check watchlist for item list", "error", err)
			writeProblem(w, http.StatusInternalServerError, "internal error")
			return
		}
		if !live {
			writeProblem(w, http.StatusNotFound, "not found")
			return
		}
	}

	var nextCursor string
	if len(items) > limit {
		items = items[:limit]
		nextCursor = encodePageCursor(watchlistItemCursor{
			ID: items[len(items)-1].ID.String(),
		})
	}

	entries := make([]watchlistItemEntry, 0, len(items))
	for _, item := range items {
		entries = append(entries, watchlistItemToEntry(item))
	}
	writeList(w, entries, nextCursor)
}

// deleteWatchlistItemHandler handles DELETE /api/v1/orgs/{org_id}/watchlists/{id}/items/{item_id}.
// Requires member+.
func (srv *Server) deleteWatchlistItemHandler(w http.ResponseWriter, r *http.Request) {
	orgID, ok := r.Context().Value(ctxOrgID).(uuid.UUID)
	if !ok {
		writeProblem(w, http.StatusBadRequest, "bad request")
		return
	}

	watchlistID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "invalid watchlist id")
		return
	}

	itemID, err := uuid.Parse(chi.URLParam(r, "item_id"))
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "invalid item id")
		return
	}

	deleted, err := srv.store.DeleteWatchlistItem(r.Context(), orgID, watchlistID, itemID)
	if err != nil {
		slog.ErrorContext(r.Context(), "delete watchlist item", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}
	if deleted == nil {
		writeProblem(w, http.StatusNotFound, "not found")
		return
	}
	srv.auditLog(r, watchlistItemAuditEntry(orgID, "delete", *deleted))
	w.WriteHeader(http.StatusNoContent)
}
