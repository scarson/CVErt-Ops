// ABOUTME: Cobra subcommand that validates generic feed configs: YAML files and selected vendor presets.
// ABOUTME: Checks syntax, required fields, reserved and duplicate names; --list-presets prints the preset catalog.
package main

import (
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/scarson/cvert-ops/internal/feed/generic"
)

func validateFeedsCmd() *cobra.Command {
	var dryRun, list bool

	cmd := &cobra.Command{
		Use:   "validate-feeds",
		Short: "Validate generic feed YAML configs in CVERTOPS_FEEDS_DIR and the presets in CVERTOPS_FEED_PRESETS",
		RunE: func(_ *cobra.Command, _ []string) error {
			if list {
				return listPresets(os.Stdout)
			}
			var presets []string
			if v := os.Getenv("CVERTOPS_FEED_PRESETS"); v != "" {
				presets = strings.Split(v, ",")
			}
			return runValidateFeeds(os.Getenv("CVERTOPS_FEEDS_DIR"), presets, dryRun)
		},
	}
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "fetch first page from each feed URL to verify connectivity")
	cmd.Flags().BoolVar(&list, "list-presets", false, "print the vendor feed presets CVERTOPS_FEED_PRESETS can name")
	return cmd
}

// runValidateFeeds validates the feed configs in dir and the named presets.
// Returns an error if any is invalid, or if there are none.
func runValidateFeeds(dir string, presets []string, dryRun bool) error {
	if dir == "" && len(presets) == 0 {
		return fmt.Errorf("neither CVERTOPS_FEEDS_DIR nor CVERTOPS_FEED_PRESETS is set")
	}
	configs, errs := generic.ResolveFeeds(dir, presets)

	for _, e := range errs {
		slog.Error("invalid feed config", "error", e)
	}

	if len(errs) > 0 {
		return fmt.Errorf("validation failed: %d error(s)", len(errs))
	}
	if len(configs) == 0 {
		return fmt.Errorf("no valid feed configs found in %s", dir)
	}

	if dryRun {
		return fmt.Errorf("--dry-run is not yet implemented; omit the flag to validate config syntax only")
	}

	_, _ = fmt.Fprintf(os.Stdout, "OK: %d feed config(s) valid\n", len(configs))
	return nil
}

// listPresets writes the preset catalog: name, title, index kind and URL.
func listPresets(w io.Writer) error {
	presets, err := generic.Presets()
	if err != nil {
		return err
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "NAME\tTITLE\tINDEX\tURL")
	for _, p := range presets {
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", p.Name, p.Title, p.CSAF.Index, p.URL)
	}
	return tw.Flush()
}
