// ABOUTME: cvert watchlists items add, remove and replace: every item and input checked before any request, one request
// ABOUTME: per item in order, one replacement per command, and an outcome that may have been carried out named as unknown.
package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/google/uuid"
	"github.com/spf13/cobra"

	"github.com/scarson/cvert-ops/internal/apiclient"
	"github.com/scarson/cvert-ops/internal/apiclient/gen"
)

// snapshotAdvice is what makes sending a replacement again safe.
const snapshotAdvice = "sending the same complete snapshot again is safe while the snapshot is still authoritative and no change made " +
	"since within its scope needs keeping: an item added since, by hand or by another writer, would be removed"

// uncertainOutcome reports whether err leaves a write's outcome unknown: the
// server may have carried it out though the client cannot confirm it. That
// is a request that got no complete answer, a success answer the client
// refused, a 5xx answer (a gateway or a failed response encoding can give one
// after the write committed), or a success or 5xx answer too large to read:
// the client judges a body's size before its status, so an oversized 5xx
// arrives as a BodyTooLargeError.
func uncertainOutcome(err error) bool {
	switch e := err.(type) {
	case *apiclient.TransportError, *apiclient.DecodeError:
		return true
	case *apiclient.BodyTooLargeError:
		return (e.Status >= http.StatusOK && e.Status < http.StatusMultipleChoices) ||
			(e.Status >= http.StatusInternalServerError && e.Status < 600)
	case *apiclient.Problem:
		return e.Status >= http.StatusInternalServerError
	}
	return false
}

// addResult is what watchlists items add prints: the server's item for each
// add that succeeded, and the requested item for each already present.
type addResult struct {
	Added          []json.RawMessage             `json:"added"`
	AlreadyPresent []gen.CreateWatchlistItemBody `json:"already_present"`
}

func (inv *invocation) watchlistItemsAddCommand() *cobra.Command {
	var requested []gen.CreateWatchlistItemBody
	cmd := &cobra.Command{
		Use:   "add <watchlist-id>",
		Short: "Add items to a watchlist, one request each, in the order given",
		Long: "add sends one request per item, in the order the flags are given, and stops at the first failure.\n" +
			"It prints {\"added\": [...], \"already_present\": [...]} for the items handled before any failure.",
		Args: cobra.ExactArgs(1),
	}
	fl := cmd.Flags()
	fl.Func("cve", "a CVE ID to add; repeatable", func(v string) error {
		requested = append(requested, gen.CreateWatchlistItemBody{ItemType: gen.CreateWatchlistItemBodyItemTypeCve, CveId: &v})
		return nil
	})
	fl.Func("package", "ECOSYSTEM/NAME to add, split at the first /; repeatable", func(v string) error {
		eco, name, ok := splitPackage(v)
		if !ok {
			return fmt.Errorf("give ECOSYSTEM/NAME, such as npm/@scope/name")
		}
		requested = append(requested, gen.CreateWatchlistItemBody{ItemType: gen.CreateWatchlistItemBodyItemTypePackage, Ecosystem: &eco, PackageName: &name})
		return nil
	})
	fl.Func("cpe", "a CPE 2.3 prefix to add; repeatable", func(v string) error {
		requested = append(requested, gen.CreateWatchlistItemBody{ItemType: gen.CreateWatchlistItemBodyItemTypeCpe, CpeNormalized: &v})
		return nil
	})
	cmd.RunE = func(_ *cobra.Command, args []string) error {
		watchlistID, err := parseWatchlistID(args[0])
		if err != nil {
			return inv.fail(err, false)
		}
		if len(requested) == 0 {
			return inv.fail(&usageError{msg: errNoItems.Error()}, false)
		}
		items := make([]gen.CreateWatchlistItemBody, len(requested))
		for i, r := range requested {
			if items[i], err = validateItem(r, fmt.Sprintf("item %d", i+1)); err != nil {
				return inv.fail(err, false)
			}
		}
		client, exec, err := inv.api()
		if err != nil {
			return inv.fail(err, false)
		}
		org, err := inv.keyOrg(client, exec)
		if err != nil {
			return err
		}
		inv.noteJSONOnly("watchlists items add")
		out := addResult{Added: []json.RawMessage{}, AlreadyPresent: []gen.CreateWatchlistItemBody{}}
		for _, item := range items {
			res, err := client.CreateWatchlistItem(exec, org.Id, watchlistID, item)
			if p, ok := err.(*apiclient.Problem); ok && apiclient.IsWatchlistItemExists(p) {
				out.AlreadyPresent = append(out.AlreadyPresent, item)
				continue
			}
			if err != nil {
				if perr := inv.printJSON(out); perr != nil {
					return inv.fail(perr, false)
				}
				failure := inv.fail(err, false)
				if uncertainOutcome(err) {
					fmt.Fprintf(&inv.stderr, "cvert: the outcome of adding %s is unknown: the server may have added it; "+
						"list the watchlist's items to see\n", cleanText(itemLabel(item)))
				}
				return failure
			}
			out.Added = append(out.Added, res.Raw)
		}
		return inv.printJSONOrFail(out)
	}
	return cmd
}

// splitPackage splits ECOSYSTEM/NAME at the first slash.
func splitPackage(v string) (eco, name string, ok bool) {
	return strings.Cut(v, "/")
}

// parseWatchlistID reads a watchlist ID, which must be a UUID.
func parseWatchlistID(arg string) (uuid.UUID, error) {
	id, err := parseUUID(arg)
	if err != nil {
		return uuid.UUID{}, &usageError{msg: fmt.Sprintf("the watchlist ID must be a UUID, not %q", arg)}
	}
	return id, nil
}

// printJSONOrFail prints v and returns the command's success, or the failure
// to print it.
func (inv *invocation) printJSONOrFail(v any) error {
	if err := inv.printJSON(v); err != nil {
		return inv.fail(err, false)
	}
	return nil
}

func (inv *invocation) watchlistItemsRemoveCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "remove <watchlist-id> <item-id>...",
		Short: "Remove items from a watchlist by item ID, one request each, stopping at the first failure",
		Long: "remove prints {\"removed\": [...]} with the item IDs removed before any failure. A 404 is a failure (exit 8):\n" +
			"the server answers it alike for an item already gone, a mistyped ID and an item on another watchlist.",
		Args: cobra.MinimumNArgs(2),
		RunE: func(_ *cobra.Command, args []string) error {
			watchlistID, err := parseWatchlistID(args[0])
			if err != nil {
				return inv.fail(err, false)
			}
			itemIDs := make([]uuid.UUID, len(args)-1)
			for i, arg := range args[1:] {
				if itemIDs[i], err = parseUUID(arg); err != nil {
					return inv.fail(&usageError{msg: fmt.Sprintf("item ID %d must be a UUID, not %q", i+1, arg)}, false)
				}
			}
			client, exec, err := inv.api()
			if err != nil {
				return inv.fail(err, false)
			}
			org, err := inv.keyOrg(client, exec)
			if err != nil {
				return err
			}
			inv.noteJSONOnly("watchlists items remove")
			out := struct {
				Removed []string `json:"removed"`
			}{Removed: []string{}}
			for _, itemID := range itemIDs {
				if _, err := client.DeleteWatchlistItem(exec, org.Id, watchlistID, itemID); err != nil {
					if perr := inv.printJSON(out); perr != nil {
						return inv.fail(perr, false)
					}
					failure := inv.fail(err, false)
					if uncertainOutcome(err) {
						fmt.Fprintf(&inv.stderr, "cvert: the outcome of removing %s is unknown: the server may have removed it; "+
							"list the watchlist's items to see\n", itemID)
					}
					return failure
				}
				out.Removed = append(out.Removed, itemID.String())
			}
			return inv.printJSONOrFail(out)
		},
	}
}

// replaceFlags are the flags of watchlists items replace.
type replaceFlags struct {
	file, cves       string
	fileSet, cvesSet bool
	allowEmpty       bool
}

// once returns a flag setter that refuses a second occurrence and an empty
// value, so that an unset shell variable or a repeated flag cannot choose
// the input.
func once(value *string, set *bool, name string) func(string) error {
	return func(v string) error {
		switch {
		case *set:
			return fmt.Errorf("--%s is given more than once", name)
		case v == "":
			return fmt.Errorf("--%s needs a filename, or - for stdin", name)
		}
		*value, *set = v, true
		return nil
	}
}

func (inv *invocation) watchlistItemsReplaceCommand() *cobra.Command {
	var f replaceFlags
	cmd := &cobra.Command{
		Use:   "replace <watchlist-id> (--file FILE | --cves FILE)",
		Short: "Replace a watchlist's items (--file) or only its CVE items (--cves) with one request",
		Long: "--file takes the endpoint's own body, {\"items\": [...]}, and replaces every item of the watchlist.\n" +
			"--cves takes one CVE ID per line and replaces only the CVE items, leaving package and CPE items alone.\n" +
			"FILE is - for stdin. An input with no item is refused unless --allow-empty says the list really is empty.",
		Args: cobra.ExactArgs(1),
	}
	fl := cmd.Flags()
	fl.Func("file", "the whole list, as the body {\"items\": [...]}; - for stdin", once(&f.file, &f.fileSet, "file"))
	fl.Func("cves", "the CVE items, one CVE ID per line; - for stdin", once(&f.cves, &f.cvesSet, "cves"))
	fl.BoolVar(&f.allowEmpty, "allow-empty", false, "allow an input that was read completely and holds no item, which clears the list")
	cmd.RunE = func(_ *cobra.Command, args []string) error {
		if f.fileSet == f.cvesSet {
			return inv.fail(&usageError{msg: "give exactly one of --file and --cves"}, false)
		}
		watchlistID, err := parseWatchlistID(args[0])
		if err != nil {
			return inv.fail(err, false)
		}
		name := f.cves
		if f.fileSet {
			name = f.file
		}
		data, err := readInput(inv.stdin, []string{name})
		if err != nil {
			return inv.fail(err, false)
		}
		var items []gen.CreateWatchlistItemBody
		var cveIDs []string
		if f.fileSet {
			items, err = parseItemsFile(data)
		} else {
			cveIDs, err = parseCVELines(data)
		}
		if err != nil {
			return inv.fail(err, false)
		}
		if len(items) == 0 && len(cveIDs) == 0 && !f.allowEmpty {
			return inv.fail(&usageError{msg: "the input holds no item, which would clear the list: give --allow-empty if it really is empty"}, false)
		}
		client, exec, err := inv.api()
		if err != nil {
			return inv.fail(err, false)
		}
		org, err := inv.keyOrg(client, exec)
		if err != nil {
			return err
		}
		inv.noteJSONOnly("watchlists items replace")
		before := inv.pacer.sendCount()
		var res *apiclient.Result[gen.WatchlistItemsReplaced]
		if f.fileSet {
			res, err = client.ReplaceWatchlistItems(exec, org.Id, watchlistID, items)
		} else {
			res, err = client.ReplaceWatchlistCVEItems(exec, org.Id, watchlistID, cveIDs)
		}
		if err != nil {
			failure := inv.fail(err, false)
			switch {
			case uncertainOutcome(err):
				fmt.Fprintf(&inv.stderr, "cvert: the outcome of this replacement is unknown: the server may have carried it out; %s\n", snapshotAdvice)
			case inv.pacer.sendCount()-before > 1:
				// The pacer counts every dispatch, failed ones included: more than
				// one means an earlier attempt was sent, whose own outcome the
				// final answer does not report.
				fmt.Fprintf(&inv.stderr, "cvert: an earlier attempt of this replacement was sent and may have committed; "+
					"list the watchlist's items to see; %s\n", snapshotAdvice)
			}
			return failure
		}
		inv.printRaw(res.Raw)
		if res.Retried {
			fmt.Fprintln(&inv.stderr, "cvert: note: the replacement was sent again after a failed attempt; the counts are those of the "+
				"last answer, which can show as unchanged what an earlier attempt changed")
		}
		return nil
	}
	return cmd
}
