// ABOUTME: cvert watchlists list and watchlists items list: the org's watchlists and one watchlist's items,
// ABOUTME: one page or --all, with every flag checked before any request; the server's envelope is printed unchanged.
package main

import (
	"encoding/json"
	"fmt"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/spf13/cobra"

	"github.com/scarson/cvert-ops/internal/apiclient"
	"github.com/scarson/cvert-ops/internal/apiclient/gen"
)

// The largest pages of the two watchlist list routes.
const (
	maxWatchlistPage     = 20
	maxWatchlistItemPage = 50
)

func (inv *invocation) watchlistsCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "watchlists",
		Short: "Read the org's watchlists, and read and change their items",
	}
	items := &cobra.Command{
		Use:   "items",
		Short: "Read and change one watchlist's items",
	}
	items.AddCommand(inv.watchlistItemsListCommand(), inv.watchlistItemsAddCommand(), inv.watchlistItemsRemoveCommand(),
		inv.watchlistItemsReplaceCommand())
	cmd.AddCommand(inv.watchlistsListCommand(), items)
	return cmd
}

// pageFlags are the paging flags of a list route other than the feed.
type pageFlags struct {
	cursor string
	limit  int64
	all    bool
}

func (f *pageFlags) register(cmd *cobra.Command, maxPage int64) {
	fl := cmd.Flags()
	fl.StringVar(&f.cursor, "cursor", "", "continue from a next_cursor printed earlier")
	limitFlag(cmd, &f.limit, maxPage, fmt.Sprintf("page size, 1 to %d; not with --all, which chooses it", maxPage))
	fl.BoolVar(&f.all, "all", false, "follow next_cursor and print every item in one envelope, within the walk's bounds")
}

// pageParams checks the paging flags and returns the cursor and limit to
// send: --limit with --all is refused (limitFlag has refused a --limit out of
// range). Every error is a *usageError.
func (f *pageFlags) pageParams(cmd *cobra.Command) (*string, *int64, error) {
	if !cmd.Flags().Changed("limit") {
		return strOrNil(f.cursor), nil, nil
	}
	if f.all {
		return nil, nil, &usageError{msg: "--limit cannot be used with --all, which chooses the page size itself"}
	}
	return strOrNil(f.cursor), &f.limit, nil
}

// limitFlag defines --limit on cmd, read into limit. Every occurrence is
// parsed in base 10, as the server reads it (so 010 is 10), and a value that
// is not a whole number from 1 to maxPage is refused at once, even when a
// later occurrence is valid.
func limitFlag(cmd *cobra.Command, limit *int64, maxPage int64, usage string) {
	cmd.Flags().Func("limit", usage, func(value string) error {
		v, err := parseLimit(value, maxPage)
		if err != nil {
			return err
		}
		*limit = v
		return nil
	})
}

// parseLimit reads a --limit in base 10, as the server does, and refuses a
// value outside 1 to maxPage.
func parseLimit(value string, maxPage int64) (int64, error) {
	limit, err := strconv.ParseInt(value, 10, 64)
	if err != nil || limit < 1 || limit > maxPage {
		return 0, &usageError{msg: fmt.Sprintf("--limit must be a whole number from 1 to %d, not %q", maxPage, value)}
	}
	return limit, nil
}

// parseUUID reads a UUID in one of the forms uuid.Validate accepts, the
// whole value checked: uuid.Parse alone reads the middle 36 bytes of a
// 38-byte value whatever encloses them.
func parseUUID(value string) (uuid.UUID, error) {
	if err := uuid.Validate(value); err != nil {
		return uuid.UUID{}, err
	}
	return uuid.Parse(value)
}

func strOrNil(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func (inv *invocation) watchlistsListCommand() *cobra.Command {
	var f pageFlags
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List the org's watchlists",
		Args:  cobra.NoArgs,
	}
	f.register(cmd, maxWatchlistPage)
	cmd.RunE = func(cmd *cobra.Command, _ []string) error {
		cursor, limit, err := f.pageParams(cmd)
		if err != nil {
			return inv.fail(err, false)
		}
		client, exec, err := inv.api()
		if err != nil {
			return inv.fail(err, false)
		}
		org, err := inv.keyOrg(client, exec)
		if err != nil {
			return err
		}
		return inv.runList(listSpec{
			cursorFlag: "--cursor", start: cursor, pageMax: maxWatchlistPage, limit: limit, all: f.all,
			fetch: func(cursor *string, limit *int64) ([]byte, []apiclient.UnsupportedValue, error) {
				res, err := client.ListWatchlists(exec, org.Id, &gen.ListWatchlistsParams{Cursor: cursor, Limit: limit})
				if err != nil {
					return nil, nil, err
				}
				return res.Raw, res.Unsupported, nil
			},
			render: inv.watchlistRows,
			advice: cursorListAdvice,
		})
	}
	return cmd
}

func (inv *invocation) watchlistItemsListCommand() *cobra.Command {
	var f pageFlags
	var itemType string
	cmd := &cobra.Command{
		Use:   "list <watchlist-id>",
		Short: "List one watchlist's items",
		Args:  cobra.ExactArgs(1),
	}
	f.register(cmd, maxWatchlistItemPage)
	cmd.Flags().StringVar(&itemType, "type", "", "only items of this type: package, cpe or cve")
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		watchlistID, err := parseUUID(args[0])
		if err != nil {
			return inv.fail(&usageError{msg: fmt.Sprintf("the watchlist ID must be a UUID, not %q", args[0])}, false)
		}
		cursor, limit, err := f.pageParams(cmd)
		if err != nil {
			return inv.fail(err, false)
		}
		var typ *gen.ListWatchlistItemsParamsItemType
		if cmd.Flags().Changed("type") {
			t := gen.ListWatchlistItemsParamsItemType(itemType)
			if !t.Valid() {
				return inv.fail(&usageError{msg: fmt.Sprintf("--type must be package, cpe or cve, not %q", itemType)}, false)
			}
			typ = &t
		}
		client, exec, err := inv.api()
		if err != nil {
			return inv.fail(err, false)
		}
		org, err := inv.keyOrg(client, exec)
		if err != nil {
			return err
		}
		return inv.runList(listSpec{
			cursorFlag: "--cursor", start: cursor, pageMax: maxWatchlistItemPage, limit: limit, all: f.all,
			fetch: func(cursor *string, limit *int64) ([]byte, []apiclient.UnsupportedValue, error) {
				res, err := client.ListWatchlistItems(exec, org.Id, watchlistID,
					&gen.ListWatchlistItemsParams{ItemType: typ, Cursor: cursor, Limit: limit})
				if err != nil {
					return nil, nil, err
				}
				return res.Raw, res.Unsupported, nil
			},
			render: inv.watchlistItemRows,
			advice: cursorListAdvice,
		})
	}
	return cmd
}

// watchlistRows writes watchlists as a table: ID, name, item count, updated.
func (inv *invocation) watchlistRows(raw []json.RawMessage) error {
	rows := make([][]string, len(raw))
	for i, r := range raw {
		var w gen.WatchlistEntry
		if err := json.Unmarshal(r, &w); err != nil {
			return err
		}
		rows[i] = []string{w.Id.String(), w.Name, strconv.FormatInt(w.ItemCount, 10), w.UpdatedAt.UTC().Format(time.RFC3339)}
	}
	inv.writeTable([]string{"ID", "NAME", "ITEMS", "UPDATED"}, rows)
	return nil
}

// watchlistItemRows writes watchlist items as a table: item ID, type and the
// value its type holds.
func (inv *invocation) watchlistItemRows(raw []json.RawMessage) error {
	rows := make([][]string, len(raw))
	for i, r := range raw {
		var item gen.WatchlistItemEntry
		if err := json.Unmarshal(r, &item); err != nil {
			return err
		}
		value := ""
		switch item.ItemType {
		case gen.WatchlistItemEntryItemTypePackage:
			value = deref(item.Ecosystem) + "/" + deref(item.PackageName)
		case gen.WatchlistItemEntryItemTypeCpe:
			value = deref(item.CpeNormalized)
		case gen.WatchlistItemEntryItemTypeCve:
			value = deref(item.CveId)
		}
		rows[i] = []string{item.Id.String(), string(item.ItemType), value}
	}
	inv.writeTable([]string{"ITEM", "TYPE", "VALUE"}, rows)
	return nil
}
