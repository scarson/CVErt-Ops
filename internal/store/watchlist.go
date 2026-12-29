// ABOUTME: Store methods for watchlist and watchlist item management.
// ABOUTME: All methods are org-scoped; deletes are soft, and retention removes the deleted items later.
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	sq "github.com/Masterminds/squirrel"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/scarson/cvert-ops/internal/dbutil"
	generated "github.com/scarson/cvert-ops/internal/store/generated"
)

// WatchlistItemType re-exports the generated enum so callers only need to import this package.
type WatchlistItemType = generated.WatchlistItemType

// WatchlistItemRow is the watchlist item record returned by store methods.
type WatchlistItemRow = generated.WatchlistItem

// WatchlistRow extends a Watchlist with the count of active (non-deleted) items.
type WatchlistRow struct {
	generated.Watchlist
	ItemCount int64
}

// CreateWatchlistItemParams holds the fields for creating a watchlist item.
// Field validation (type-guard, ecosystem whitelist, CPE prefix) is the caller's responsibility.
type CreateWatchlistItemParams struct {
	ItemType      generated.WatchlistItemType
	Ecosystem     *string
	PackageName   *string
	Namespace     *string
	CpeNormalized *string
	CveID         *string
	Version       *string // a package item's version; nil matches every version
}

// ReplaceWatchlistItemsResult counts what a replace did to a watchlist's live items.
type ReplaceWatchlistItemsResult struct {
	Added     int
	Removed   int
	Unchanged int
}

// WatchlistStore defines the DB operations needed by watchlist HTTP handlers.
type WatchlistStore interface {
	CreateWatchlist(ctx context.Context, orgID uuid.UUID, groupID uuid.NullUUID, name string, description sql.NullString) (*WatchlistRow, error)
	CreateWatchlistWithinLimit(ctx context.Context, orgID uuid.UUID, limit int, groupID uuid.NullUUID, name string, description sql.NullString) (*WatchlistRow, error)
	GetWatchlist(ctx context.Context, orgID, id uuid.UUID) (*WatchlistRow, error)
	ListWatchlists(ctx context.Context, orgID uuid.UUID, afterTime *time.Time, afterID *uuid.UUID, limit int) ([]WatchlistRow, error)
	UpdateWatchlist(ctx context.Context, orgID, id uuid.UUID, edit func(watchlist *WatchlistRow) error) (before, after *WatchlistRow, err error)
	DeleteWatchlist(ctx context.Context, orgID, id uuid.UUID) error
	CountWatchlistItems(ctx context.Context, orgID, watchlistID uuid.UUID) (int64, error)
	CreateWatchlistItem(ctx context.Context, orgID, watchlistID uuid.UUID, p CreateWatchlistItemParams) (*generated.WatchlistItem, error)
	ListWatchlistItems(ctx context.Context, orgID, watchlistID uuid.UUID, itemType *WatchlistItemType, afterID *uuid.UUID, limit int) ([]generated.WatchlistItem, error)
	DeleteWatchlistItem(ctx context.Context, orgID, watchlistID, itemID uuid.UUID) (*WatchlistItemRow, error)
	ReplaceWatchlistItems(ctx context.Context, orgID, watchlistID uuid.UUID, items []CreateWatchlistItemParams) (*ReplaceWatchlistItemsResult, error)
	ReplaceWatchlistCVEItems(ctx context.Context, orgID, watchlistID uuid.UUID, cveIDs []string) (*ReplaceWatchlistItemsResult, error)
	ValidateWatchlistsOwnership(ctx context.Context, orgID uuid.UUID, ids []uuid.UUID) (bool, error)
}

// CreateWatchlist inserts a new watchlist for the given org. Returns the created watchlist
// with ItemCount = 0.
func (s *Store) CreateWatchlist(ctx context.Context, orgID uuid.UUID, groupID uuid.NullUUID, name string, description sql.NullString) (*WatchlistRow, error) {
	return s.CreateWatchlistWithinLimit(ctx, orgID, noTierLimit, groupID, name, description)
}

// CreateWatchlistWithinLimit is CreateWatchlist for an org whose tier allows limit
// watchlists; a negative limit does not apply. It returns ErrTierLimit, and creates
// nothing, if the org has that many, also when several watchlists are created at once.
func (s *Store) CreateWatchlistWithinLimit(ctx context.Context, orgID uuid.UUID, limit int, groupID uuid.NullUUID, name string, description sql.NullString) (*WatchlistRow, error) {
	var row generated.Watchlist
	err := s.withOrgTx(ctx, orgID, func(q *generated.Queries) error {
		if err := requireBelowTierLimit(ctx, q, orgID, limitedWatchlists, limit, q.CountWatchlistsByOrg); err != nil {
			return err
		}
		var err error
		row, err = q.CreateWatchlist(ctx, generated.CreateWatchlistParams{
			OrgID:       orgID,
			GroupID:     groupID,
			Name:        name,
			Description: description,
		})
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("create watchlist: %w", err)
	}
	return &WatchlistRow{Watchlist: row}, nil
}

// GetWatchlist returns the watchlist with the given id within orgID (including active item count),
// or (nil, nil) if not found or soft-deleted.
func (s *Store) GetWatchlist(ctx context.Context, orgID, id uuid.UUID) (*WatchlistRow, error) {
	var result *WatchlistRow
	err := s.withOrgTx(ctx, orgID, func(q *generated.Queries) error {
		row, err := q.GetWatchlist(ctx, generated.GetWatchlistParams{ID: id, OrgID: orgID})
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("get watchlist: %w", err)
		}
		count, err := q.CountWatchlistItems(ctx, row.ID)
		if err != nil {
			return fmt.Errorf("count watchlist items: %w", err)
		}
		result = &WatchlistRow{Watchlist: row, ItemCount: count}
		return nil
	})
	return result, err
}

// ListWatchlists returns a page of non-deleted watchlists for an org ordered by
// created_at DESC, id DESC. Caller passes Limit+1 to detect whether a next page exists.
// afterTime and afterID are the cursor from the last item on the previous page.
func (s *Store) ListWatchlists(ctx context.Context, orgID uuid.UUID, afterTime *time.Time, afterID *uuid.UUID, limit int) ([]WatchlistRow, error) {
	psql := sq.StatementBuilder.PlaceholderFormat(sq.Dollar)
	sb := psql.
		Select("w.id, w.org_id, w.group_id, w.name, w.description, w.created_at, w.updated_at, w.deleted_at",
			"COUNT(wi.id) AS item_count").
		From("watchlists w").
		LeftJoin("watchlist_items wi ON wi.watchlist_id = w.id AND wi.deleted_at IS NULL").
		Where(sq.Eq{"w.org_id": orgID}).
		Where("w.deleted_at IS NULL").
		GroupBy("w.id").
		OrderBy("w.created_at DESC, w.id DESC").
		Limit(uint64(limit)) //nolint:gosec // G115: limit validated by caller

	if afterTime != nil && afterID != nil {
		sb = sb.Where("(w.created_at, w.id) < (?, ?)", *afterTime, *afterID)
	}

	query, args, err := sb.ToSql()
	if err != nil {
		return nil, fmt.Errorf("list watchlists: build query: %w", err)
	}

	var result []WatchlistRow
	err = s.withOrgRawTx(ctx, orgID, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, query, args...)
		if err != nil {
			return fmt.Errorf("list watchlists: %w", err)
		}
		defer rows.Close() //nolint:errcheck

		for rows.Next() {
			var r WatchlistRow
			if err := rows.Scan(
				&r.ID, &r.OrgID, &r.GroupID, &r.Name, &r.Description,
				&r.CreatedAt, &r.UpdatedAt, &r.DeletedAt,
				&r.ItemCount,
			); err != nil {
				return fmt.Errorf("list watchlists: scan: %w", err)
			}
			result = append(result, r)
		}
		return rows.Err()
	})
	return result, err
}

// UpdateWatchlist applies edit to the name, description and group of a watchlist and returns
// the watchlist as it was before and after, both with the count of its live items when the
// edit ran, or (nil, nil, nil) if it is not found or soft-deleted. See editRow.
func (s *Store) UpdateWatchlist(ctx context.Context, orgID, id uuid.UUID, edit func(watchlist *WatchlistRow) error) (before, after *WatchlistRow, err error) {
	return editRow(ctx, s, orgID, "watchlist",
		func(q *generated.Queries) (WatchlistRow, error) {
			row, err := q.GetWatchlistForUpdate(ctx, generated.GetWatchlistForUpdateParams{ID: id, OrgID: orgID})
			if err != nil {
				return WatchlistRow{}, err
			}
			count, err := q.CountWatchlistItems(ctx, id)
			return WatchlistRow{Watchlist: row, ItemCount: count}, err
		},
		edit,
		func(q *generated.Queries, watchlist *WatchlistRow) (WatchlistRow, error) {
			row, err := q.UpdateWatchlist(ctx, generated.UpdateWatchlistParams{
				ID:          id,
				OrgID:       orgID,
				Name:        watchlist.Name,
				Description: watchlist.Description,
				GroupID:     watchlist.GroupID,
			})
			return WatchlistRow{Watchlist: row, ItemCount: watchlist.ItemCount}, err
		})
}

// DeleteWatchlist soft-deletes a watchlist and its live items, so that rules and reports
// still bound to it match nothing. The list row goes first: its update waits for an item
// writer that holds LockWatchlist, and the item update then sees what that writer committed.
func (s *Store) DeleteWatchlist(ctx context.Context, orgID, id uuid.UUID) error {
	return s.withOrgTx(ctx, orgID, func(q *generated.Queries) error {
		if err := q.SoftDeleteWatchlist(ctx, generated.SoftDeleteWatchlistParams{
			ID:    id,
			OrgID: orgID,
		}); err != nil {
			return fmt.Errorf("delete watchlist: %w", err)
		}
		if err := q.SoftDeleteWatchlistItemsOfList(ctx, generated.SoftDeleteWatchlistItemsOfListParams{
			WatchlistID: id,
			OrgID:       orgID,
		}); err != nil {
			return fmt.Errorf("delete watchlist items: %w", err)
		}
		return nil
	})
}

// CountWatchlistItems returns the number of active (non-deleted) items in a watchlist.
func (s *Store) CountWatchlistItems(ctx context.Context, orgID, watchlistID uuid.UUID) (int64, error) {
	var count int64
	err := s.withOrgTx(ctx, orgID, func(q *generated.Queries) error {
		var err error
		count, err = q.CountWatchlistItems(ctx, watchlistID)
		return err
	})
	return count, err
}

// Errors CreateWatchlistItem returns for an add refused by a watchlist item unique index,
// naming what the add conflicted with.
var (
	// ErrWatchlistItemExists: an identical item, by every field that identifies it, is live.
	ErrWatchlistItemExists = errors.New("an identical item is already on the watchlist")
	// ErrWatchlistItemNamespaceDiffers: a package with the same ecosystem, name and version
	// and a different namespace is live. The package index leaves out namespace.
	ErrWatchlistItemNamespaceDiffers = errors.New("the package is already on the watchlist with a different namespace")
	// ErrWatchlistItemConflictGone: the conflicting item was removed before it could be read.
	ErrWatchlistItemConflictGone = errors.New("no live item conflicts with the add any more")
)

// CreateWatchlistItem inserts a new item into a watchlist. Returns the created item, or
// (nil, nil) if the watchlist is not found in orgID or has been soft-deleted.
// It takes the watchlist row lock a replace takes before inserting. An add that inserted
// first could deadlock with a replace adding the same item: each would wait on the other,
// the add on the watchlist row for its foreign-key check and the replace on the add's
// uncommitted index entry. The org-scoped lock query also keeps the insert off another
// org's watchlist, which the foreign-key check, run without RLS, would accept.
// The database partial unique indexes enforce item-level deduplication per watchlist. When
// the insert breaks one of them, the error is ErrWatchlistItemExists,
// ErrWatchlistItemNamespaceDiffers or ErrWatchlistItemConflictGone, by what the live items
// of the type hold when read after the insert. If that read fails, the error wraps the read
// failure and not the unique violation.
func (s *Store) CreateWatchlistItem(ctx context.Context, orgID, watchlistID uuid.UUID, p CreateWatchlistItemParams) (*generated.WatchlistItem, error) {
	var created *generated.WatchlistItem
	err := s.withOrgTx(ctx, orgID, func(q *generated.Queries) error {
		_, err := q.LockWatchlist(ctx, generated.LockWatchlistParams{ID: watchlistID, OrgID: orgID})
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("lock watchlist: %w", err)
		}
		row, err := q.CreateWatchlistItem(ctx, generated.CreateWatchlistItemParams{
			WatchlistID:   watchlistID,
			OrgID:         orgID,
			ItemType:      p.ItemType,
			Ecosystem:     dbutil.NullStringPtr(p.Ecosystem),
			PackageName:   dbutil.NullStringPtr(p.PackageName),
			Namespace:     dbutil.NullStringPtr(p.Namespace),
			CpeNormalized: dbutil.NullStringPtr(p.CpeNormalized),
			CveID:         dbutil.NullStringPtr(p.CveID),
			Version:       dbutil.NullStringPtr(p.Version),
		})
		if err != nil {
			return err
		}
		created = &row
		return nil
	})
	if err != nil {
		if IsUniqueViolation(err) {
			// The failed insert aborted its transaction, so the read runs in a new one.
			var live []generated.WatchlistItem
			readErr := s.withOrgTx(ctx, orgID, func(q *generated.Queries) error {
				var err error
				live, err = q.ListLiveWatchlistItems(ctx, generated.ListLiveWatchlistItemsParams{
					WatchlistID: watchlistID,
					OrgID:       orgID,
					ItemType:    generated.NullWatchlistItemType{WatchlistItemType: p.ItemType, Valid: true},
				})
				return err
			})
			if readErr != nil {
				return nil, fmt.Errorf("create watchlist item: read the item the add conflicted with: %w", readErr)
			}
			return nil, watchlistItemConflict(p, live)
		}
		return nil, fmt.Errorf("create watchlist item: %w", err)
	}
	return created, nil
}

// watchlistItemConflict names the live item that an add of p conflicted with on a unique
// index, given the watchlist's live items of p's type: ErrWatchlistItemExists for an
// identical item, ErrWatchlistItemNamespaceDiffers for a package with the same ecosystem,
// name and version, and ErrWatchlistItemConflictGone when neither is live.
func watchlistItemConflict(p CreateWatchlistItemParams, live []generated.WatchlistItem) error {
	want := paramsIdentity(p)
	conflict := ErrWatchlistItemConflictGone
	for _, item := range live {
		got := rowIdentity(item)
		switch {
		case got == want:
			return ErrWatchlistItemExists
		case want.itemType == string(generated.WatchlistItemTypePackage) &&
			got.ecosystem == want.ecosystem && got.packageName == want.packageName && got.version == want.version:
			conflict = ErrWatchlistItemNamespaceDiffers
		}
	}
	return conflict
}

// IsUniqueViolation reports whether err, or any error it wraps, is a Postgres unique
// constraint violation.
func IsUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

// watchlistItemIdentity is the full content of a watchlist item. A replace keeps a live
// item whose identity is in the requested list and treats any other difference, such as
// a changed namespace, as one item removed and another added.
type watchlistItemIdentity struct {
	itemType      string
	ecosystem     string
	packageName   string
	namespace     string
	cpeNormalized string
	cveID         string
	version       string
}

func paramsIdentity(p CreateWatchlistItemParams) watchlistItemIdentity {
	return watchlistItemIdentity{
		itemType:      string(p.ItemType),
		ecosystem:     valueOrEmpty(p.Ecosystem),
		packageName:   valueOrEmpty(p.PackageName),
		namespace:     valueOrEmpty(p.Namespace),
		cpeNormalized: valueOrEmpty(p.CpeNormalized),
		cveID:         valueOrEmpty(p.CveID),
		version:       valueOrEmpty(p.Version),
	}
}

func rowIdentity(item generated.WatchlistItem) watchlistItemIdentity {
	return watchlistItemIdentity{
		itemType:      string(item.ItemType),
		ecosystem:     item.Ecosystem.String,
		packageName:   item.PackageName.String,
		namespace:     item.Namespace.String,
		cpeNormalized: item.CpeNormalized.String,
		cveID:         item.CveID.String,
		version:       item.Version.String,
	}
}

func valueOrEmpty(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// ReplaceWatchlistItems makes the watchlist's live items equal to items in one transaction.
// Items already live keep their rows, items no longer wanted are soft-deleted, and the rest
// are inserted. Repeated entries in items count once. Returns (nil, nil) if the watchlist is
// not found or has been soft-deleted. Field validation is the caller's responsibility, and
// an item must not use an empty string for a column that applies to its type.
func (s *Store) ReplaceWatchlistItems(ctx context.Context, orgID, watchlistID uuid.UUID, items []CreateWatchlistItemParams) (*ReplaceWatchlistItemsResult, error) {
	result, err := s.replaceWatchlistItems(ctx, orgID, watchlistID, nil, items)
	if err != nil {
		return nil, fmt.Errorf("replace watchlist items: %w", err)
	}
	return result, nil
}

// ReplaceWatchlistCVEItems makes the watchlist's live CVE items equal to cveIDs, as
// ReplaceWatchlistItems does for all items. Package and CPE items are neither read nor
// changed, and the result counts CVE items only. Repeated IDs count once. Returns (nil, nil)
// if the watchlist is not found or has been soft-deleted. Each ID must already be validated
// and in the upper case cves.cve_id uses.
func (s *Store) ReplaceWatchlistCVEItems(ctx context.Context, orgID, watchlistID uuid.UUID, cveIDs []string) (*ReplaceWatchlistItemsResult, error) {
	cve := generated.WatchlistItemTypeCve
	items := make([]CreateWatchlistItemParams, len(cveIDs))
	for i := range cveIDs {
		items[i] = CreateWatchlistItemParams{ItemType: cve, CveID: &cveIDs[i]}
	}
	result, err := s.replaceWatchlistItems(ctx, orgID, watchlistID, &cve, items)
	if err != nil {
		return nil, fmt.Errorf("replace watchlist cve items: %w", err)
	}
	return result, nil
}

// replaceWatchlistItems reconciles the watchlist's live items of itemType, or all its live
// items when itemType is nil, with items. Every item must be of itemType when it is set. The
// watchlist row is locked FOR UPDATE first and held until commit, so the removals and the
// counts describe the rows this call read: two replaces of one watchlist, and a replace and a
// single-item add or delete (CreateWatchlistItem and DeleteWatchlistItem take the same lock
// before writing), run one after the other.
func (s *Store) replaceWatchlistItems(ctx context.Context, orgID, watchlistID uuid.UUID, itemType *WatchlistItemType, items []CreateWatchlistItemParams) (*ReplaceWatchlistItemsResult, error) {
	wanted := make(map[watchlistItemIdentity]struct{}, len(items))
	for _, item := range items {
		if itemType != nil && item.ItemType != *itemType {
			return nil, fmt.Errorf("item of type %q in a replace of %q items", item.ItemType, *itemType)
		}
		wanted[paramsIdentity(item)] = struct{}{}
	}
	var scope generated.NullWatchlistItemType
	if itemType != nil {
		scope = generated.NullWatchlistItemType{WatchlistItemType: *itemType, Valid: true}
	}

	var result *ReplaceWatchlistItemsResult
	err := s.withOrgTx(ctx, orgID, func(q *generated.Queries) error {
		_, err := q.LockWatchlist(ctx, generated.LockWatchlistParams{ID: watchlistID, OrgID: orgID})
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("lock watchlist: %w", err)
		}

		live, err := q.ListLiveWatchlistItems(ctx, generated.ListLiveWatchlistItemsParams{WatchlistID: watchlistID, OrgID: orgID, ItemType: scope})
		if err != nil {
			return fmt.Errorf("list live items: %w", err)
		}

		var removedIDs []uuid.UUID
		unchanged := 0
		for _, item := range live {
			identity := rowIdentity(item)
			if _, keep := wanted[identity]; keep {
				delete(wanted, identity)
				unchanged++
			} else {
				removedIDs = append(removedIDs, item.ID)
			}
		}

		// Removals run first: a package whose namespace changed has the same unique index
		// key as its replacement.
		if len(removedIDs) > 0 {
			if err := q.SoftDeleteWatchlistItemsByID(ctx, generated.SoftDeleteWatchlistItemsByIDParams{Ids: removedIDs, OrgID: orgID}); err != nil {
				return fmt.Errorf("remove items: %w", err)
			}
		}
		if len(wanted) > 0 {
			if err := q.InsertWatchlistItems(ctx, insertWatchlistItemsParams(orgID, watchlistID, wanted)); err != nil {
				return fmt.Errorf("add items: %w", err)
			}
		}

		result = &ReplaceWatchlistItemsResult{Added: len(wanted), Removed: len(removedIDs), Unchanged: unchanged}
		return nil
	})
	return result, err
}

func insertWatchlistItemsParams(orgID, watchlistID uuid.UUID, items map[watchlistItemIdentity]struct{}) generated.InsertWatchlistItemsParams {
	p := generated.InsertWatchlistItemsParams{WatchlistID: watchlistID, OrgID: orgID}
	for item := range items {
		p.ItemTypes = append(p.ItemTypes, item.itemType)
		p.Ecosystems = append(p.Ecosystems, item.ecosystem)
		p.PackageNames = append(p.PackageNames, item.packageName)
		p.Namespaces = append(p.Namespaces, item.namespace)
		p.Cpes = append(p.Cpes, item.cpeNormalized)
		p.CveIds = append(p.CveIds, item.cveID)
		p.Versions = append(p.Versions, item.version)
	}
	return p
}

// ListWatchlistItems returns items for a watchlist, with an optional item_type filter.
// Paginated by id ASC; caller passes afterID from the last item to get the next page.
// Caller passes Limit+1 to detect whether a next page exists.
func (s *Store) ListWatchlistItems(ctx context.Context, orgID, watchlistID uuid.UUID, itemType *WatchlistItemType, afterID *uuid.UUID, limit int) ([]generated.WatchlistItem, error) {
	psql := sq.StatementBuilder.PlaceholderFormat(sq.Dollar)
	sb := psql.Select("wi.id, wi.watchlist_id, wi.org_id, wi.item_type, wi.ecosystem, wi.package_name, wi.namespace, wi.cpe_normalized, wi.created_at, wi.deleted_at, wi.cve_id, wi.version").
		From("watchlist_items wi").
		Join("watchlists w ON w.id = wi.watchlist_id AND w.deleted_at IS NULL").
		Where(sq.Eq{"wi.watchlist_id": watchlistID, "wi.org_id": orgID}).
		Where("wi.deleted_at IS NULL").
		OrderBy("wi.id ASC").
		Limit(uint64(limit)) //nolint:gosec // G115: limit validated by caller

	if itemType != nil {
		sb = sb.Where(sq.Eq{"wi.item_type": string(*itemType)})
	}
	if afterID != nil {
		sb = sb.Where(sq.Gt{"wi.id": *afterID})
	}

	query, args, err := sb.ToSql()
	if err != nil {
		return nil, fmt.Errorf("list watchlist items: build query: %w", err)
	}

	var result []generated.WatchlistItem
	err = s.withOrgRawTx(ctx, orgID, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, query, args...)
		if err != nil {
			return fmt.Errorf("list watchlist items: %w", err)
		}
		defer rows.Close() //nolint:errcheck

		for rows.Next() {
			var item generated.WatchlistItem
			if err := rows.Scan(
				&item.ID, &item.WatchlistID, &item.OrgID, &item.ItemType,
				&item.Ecosystem, &item.PackageName, &item.Namespace, &item.CpeNormalized,
				&item.CreatedAt, &item.DeletedAt, &item.CveID, &item.Version,
			); err != nil {
				return fmt.Errorf("list watchlist items: scan: %w", err)
			}
			result = append(result, item)
		}
		return rows.Err()
	})
	return result, err
}

// DeleteWatchlistItem soft-deletes an item from a watchlist. Returns the deleted item, or
// (nil, nil) if the watchlist is not found or soft-deleted, or no live item with that ID is
// on it. It takes the watchlist row lock a replace takes, so it cannot remove an item that a
// concurrent replace has read and is counting as its own removal.
func (s *Store) DeleteWatchlistItem(ctx context.Context, orgID, watchlistID, itemID uuid.UUID) (*WatchlistItemRow, error) {
	var deleted *WatchlistItemRow
	err := s.withOrgTx(ctx, orgID, func(q *generated.Queries) error {
		_, err := q.LockWatchlist(ctx, generated.LockWatchlistParams{ID: watchlistID, OrgID: orgID})
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("lock watchlist: %w", err)
		}
		row, err := q.SoftDeleteWatchlistItem(ctx, generated.SoftDeleteWatchlistItemParams{
			ID:          itemID,
			WatchlistID: watchlistID,
			OrgID:       orgID,
		})
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("delete watchlist item: %w", err)
		}
		deleted = &row
		return nil
	})
	return deleted, err
}

// ValidateWatchlistsOwnership returns true if all given watchlist IDs belong to orgID
// and are not deleted. An empty slice returns true (vacuous truth).
func (s *Store) ValidateWatchlistsOwnership(ctx context.Context, orgID uuid.UUID, ids []uuid.UUID) (bool, error) {
	if len(ids) == 0 {
		return true, nil
	}
	var count int64
	err := s.withOrgTx(ctx, orgID, func(q *generated.Queries) error {
		var err error
		count, err = q.CountOwnedWatchlistsByIDs(ctx, generated.CountOwnedWatchlistsByIDsParams{
			Column1: ids,
			OrgID:   orgID,
		})
		return err
	})
	if err != nil {
		return false, fmt.Errorf("validate watchlists ownership: %w", err)
	}
	return count == int64(len(ids)), nil
}
