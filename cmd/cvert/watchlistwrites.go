// ABOUTME: cvert watchlists items add, remove and replace: every item and input checked before any request, one request
// ABOUTME: per item in order, one replacement per command, and an outcome that may have been carried out named as unknown.
package main

import (
	"cmp"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/google/uuid"
	"github.com/spf13/cobra"

	"github.com/scarson/cvert-ops/internal/apiclient"
	"github.com/scarson/cvert-ops/internal/apiclient/gen"
)

// snapshotAdvice is what makes sending a replacement again safe.
const snapshotAdvice = "sending the same complete snapshot again is safe while the snapshot is still authoritative and no change made " +
	"since within its scope needs keeping: an item added since, by hand or by another writer, would be removed"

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
	fl.Func("package", "ECOSYSTEM/NAME to add for every version, split at the first /; repeatable", func(v string) error {
		eco, name, ok := splitPackage(v)
		if !ok {
			return fmt.Errorf("give ECOSYSTEM/NAME, such as npm/@scope/name")
		}
		requested = append(requested, gen.CreateWatchlistItemBody{ItemType: gen.CreateWatchlistItemBodyItemTypePackage, Ecosystem: &eco, PackageName: &name})
		return nil
	})
	fl.Func("purl", "a package URL with a version to add, such as pkg:npm/lodash@4.17.21, to match that version alone; repeatable", func(v string) error {
		requested = append(requested, gen.CreateWatchlistItemBody{ItemType: gen.CreateWatchlistItemBodyItemTypePackage, Purl: &v})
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
				if apiclient.WriteOutcomeUnknown(err) {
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
					if apiclient.WriteOutcomeUnknown(err) {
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
	file, cves, trivy, cyclonedx             string
	fileSet, cvesSet, trivySet, cyclonedxSet bool
	allowEmpty                               bool
}

// readItems reads the whole list from the --file, --trivy or --cyclonedx input data,
// and writes to stderr which packages of a scan are left out.
func (inv *invocation) readItems(f replaceFlags, data []byte) ([]gen.CreateWatchlistItemBody, error) {
	var list softwareList
	var err error
	flag := "--trivy"
	switch {
	case f.fileSet:
		return parseItemsFile(data)
	case f.cyclonedxSet:
		flag = "--cyclonedx"
		list, err = parseCycloneDX(data)
	default:
		list, err = parseTrivyReport(data, flag)
	}
	if err != nil {
		return nil, err
	}
	if list.declaredIncomplete {
		fmt.Fprintf(&inv.stderr, "cvert: note: the %s input declares that its own list is incomplete, so the watchlist can lack packages\n", flag)
	}
	items, left := packageItems(list.packages)
	inv.noteLeftOut(left)
	return items, checkReplaceSize(flag, items)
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
		Use:   "replace <watchlist-id> (--file FILE | --trivy FILE | --cyclonedx FILE | --cves FILE)",
		Short: "Replace a watchlist's items (--file, --trivy, --cyclonedx) or only its CVE items (--cves) with one request",
		Long: "--file takes the endpoint's own body, {\"items\": [...]}, and replaces every item of the watchlist.\n" +
			"--trivy takes a Trivy JSON report written with --list-all-pkgs, and --cyclonedx a CycloneDX JSON document.\n" +
			"Each replaces every item of the watchlist, CVE and CPE items included, with the packages it lists at their\n" +
			"versions. Packages whose version a watchlist cannot match, such as a Linux distribution's, are left out and\n" +
			"counted on stderr.\n" +
			"--cves takes one CVE ID per line and replaces only the CVE items, leaving package and CPE items alone.\n" +
			"FILE is - for stdin. An input with no item is refused unless --allow-empty says the list really is empty.",
		Args: cobra.ExactArgs(1),
	}
	fl := cmd.Flags()
	fl.Func("file", "the whole list, as the body {\"items\": [...]}; - for stdin", once(&f.file, &f.fileSet, "file"))
	fl.Func("trivy", "the packages of a Trivy JSON report; - for stdin", once(&f.trivy, &f.trivySet, "trivy"))
	fl.Func("cyclonedx", "the packages of a CycloneDX JSON document; - for stdin", once(&f.cyclonedx, &f.cyclonedxSet, "cyclonedx"))
	fl.Func("cves", "the CVE items, one CVE ID per line; - for stdin", once(&f.cves, &f.cvesSet, "cves"))
	fl.BoolVar(&f.allowEmpty, "allow-empty", false, "allow an input that was read completely and holds no item, which clears the list")
	cmd.RunE = func(_ *cobra.Command, args []string) error {
		given := 0
		for _, set := range []bool{f.fileSet, f.cvesSet, f.trivySet, f.cyclonedxSet} {
			if set {
				given++
			}
		}
		if given != 1 {
			return inv.fail(&usageError{msg: "give exactly one of --file, --trivy, --cyclonedx and --cves"}, false)
		}
		watchlistID, err := parseWatchlistID(args[0])
		if err != nil {
			return inv.fail(err, false)
		}
		// once refuses an empty value, so the one input given is the one with a name.
		data, err := readInput(inv.stdin, []string{cmp.Or(f.file, f.trivy, f.cyclonedx, f.cves)})
		if err != nil {
			return inv.fail(err, false)
		}
		var items []gen.CreateWatchlistItemBody
		var cveIDs []string
		if f.cvesSet {
			cveIDs, err = parseCVELines(data)
		} else {
			items, err = inv.readItems(f, data)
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
		if f.cvesSet {
			res, err = client.ReplaceWatchlistCVEItems(exec, org.Id, watchlistID, cveIDs)
		} else {
			res, err = client.ReplaceWatchlistItems(exec, org.Id, watchlistID, items)
		}
		if err != nil {
			failure := inv.fail(err, false)
			switch {
			case apiclient.WriteOutcomeUnknown(err):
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
