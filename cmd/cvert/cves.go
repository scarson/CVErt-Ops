// ABOUTME: cvert cves: search (GET /cves, with --cursor and --all), get, sources and fix-status of one record.
// ABOUTME: JSON output is the server's bytes; search and get also have a table. The /cves routes need no org.
package main

import (
	"encoding/json"
	"fmt"
	"strconv"
	"time"

	"github.com/spf13/cobra"

	"github.com/scarson/cvert-ops/internal/apiclient"
	"github.com/scarson/cvert-ops/internal/apiclient/gen"
)

// maxCVEPage is the largest page GET /cves serves.
const maxCVEPage = 100

func (inv *invocation) cvesCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "cves",
		Short: "Search CVEs, and read one record, its per-source data or its fix status",
	}
	cmd.AddCommand(inv.cvesSearchCommand(), inv.cvesGetCommand(), inv.cvesSourcesCommand(), inv.cvesFixStatusCommand())
	return cmd
}

// searchFlags are the flags of cves search; each filter mirrors a query
// parameter of GET /cves.
type searchFlags struct {
	q, dateFrom, dateTo, cwe, ecosystem, pkg, kevAddedSince string
	cvssMin, cvssMax, epssMin, epssMax, cursor              string
	severity                                                []string
	kev, kevRansomware, exploit, all                        bool
	limit                                                   int64
}

func (inv *invocation) cvesSearchCommand() *cobra.Command {
	var f searchFlags
	cmd := &cobra.Command{
		Use:   "search",
		Short: "Search CVEs (GET /cves), newest modification first",
		Args:  cobra.NoArgs,
	}
	fl := cmd.Flags()
	fl.StringVar(&f.q, "q", "", "full-text query; quoted phrases and negation are supported")
	fl.StringSliceVar(&f.severity, "severity", nil, "severity to match; repeat the flag or separate values with commas")
	fl.StringVar(&f.dateFrom, "date-from", "", "modified at or after this date (YYYY-MM-DD) or RFC 3339 time")
	fl.StringVar(&f.dateTo, "date-to", "", "modified at or before this date (the whole day) or RFC 3339 time")
	fl.StringVar(&f.cwe, "cwe", "", "CWE ID, such as CWE-79")
	fl.StringVar(&f.ecosystem, "ecosystem", "", "affected package ecosystem, in OSV's names")
	fl.StringVar(&f.pkg, "package", "", "affected package name; needs --ecosystem")
	fl.BoolVar(&f.kev, "kev", false, "in CISA KEV (--kev=false: not in it)")
	fl.BoolVar(&f.kevRansomware, "kev-ransomware", false, "known ransomware campaign use in CISA KEV")
	fl.StringVar(&f.kevAddedSince, "kev-added-since", "", "added to CISA KEV on or after this date (YYYY-MM-DD)")
	fl.BoolVar(&f.exploit, "exploit", false, "an exploit is available")
	fl.StringVar(&f.cvssMin, "cvss-min", "", "CVSS base score at least this, 0 to 10")
	fl.StringVar(&f.cvssMax, "cvss-max", "", "CVSS base score at most this, 0 to 10")
	fl.StringVar(&f.epssMin, "epss-min", "", "EPSS score at least this, 0 to 1")
	fl.StringVar(&f.epssMax, "epss-max", "", "EPSS score at most this, 0 to 1")
	fl.Int64Var(&f.limit, "limit", 0, "page size, at most 100; not with --all, which chooses it")
	fl.StringVar(&f.cursor, "cursor", "", "continue from a next_cursor printed earlier")
	fl.BoolVar(&f.all, "all", false, "follow next_cursor and print every item in one envelope, stopping after 10000")
	cmd.RunE = func(cmd *cobra.Command, _ []string) error {
		params, err := f.params(cmd)
		if err != nil {
			return inv.fail(err, false)
		}
		client, exec, err := inv.api()
		if err != nil {
			return inv.fail(err, false)
		}
		if !f.all {
			res, err := client.ListCVEs(exec, &params)
			if err != nil {
				return inv.fail(err, false)
			}
			if inv.output == outputTable {
				inv.cveTable(res.Value.Items)
				inv.noteContinuation(res.Value.NextCursor, false)
			} else {
				inv.printRaw(res.Raw)
			}
			inv.noteUnsupported(res.Unsupported)
			return nil
		}
		walk, err := walkAll(params.Cursor, maxCVEPage, maxWalkItems, func(cursor *string, limit int) (listPage, error) {
			p := params
			p.Cursor = cursor
			l := int64(limit)
			p.Limit = &l
			res, err := client.ListCVEs(exec, &p)
			if err != nil {
				return listPage{}, err
			}
			inv.noteUnsupported(res.Unsupported)
			return pageOf(res.Raw)
		})
		if err != nil && walk.pages == 0 {
			return inv.fail(err, false)
		}
		if perr := inv.printWalk(walk); perr != nil {
			return inv.fail(perr, false)
		}
		if err != nil {
			return inv.fail(err, false)
		}
		return nil
	}
	return cmd
}

// params builds the query of GET /cves from the flags that were given.
func (f *searchFlags) params(cmd *cobra.Command) (gen.ListCvesParams, error) {
	if f.pkg != "" && f.ecosystem == "" {
		return gen.ListCvesParams{}, &usageError{msg: "--package needs --ecosystem: the server matches a package name only within an ecosystem"}
	}
	if f.all && cmd.Flags().Changed("limit") {
		return gen.ListCvesParams{}, &usageError{msg: "--limit cannot be used with --all, which chooses the page size itself"}
	}
	var p gen.ListCvesParams
	str := func(v string) *string {
		if v == "" {
			return nil
		}
		return &v
	}
	boolFlag := func(name string, v bool) *string {
		if !cmd.Flags().Changed(name) {
			return nil
		}
		s := strconv.FormatBool(v)
		return &s
	}
	p.Q, p.DateFrom, p.DateTo, p.CweId = str(f.q), str(f.dateFrom), str(f.dateTo), str(f.cwe)
	p.Ecosystem, p.PackageName, p.KevAddedSince = str(f.ecosystem), str(f.pkg), str(f.kevAddedSince)
	p.CvssMin, p.CvssMax, p.EpssMin, p.EpssMax, p.Cursor = str(f.cvssMin), str(f.cvssMax), str(f.epssMin), str(f.epssMax), str(f.cursor)
	p.InCisaKev, p.KevRansomwareUse, p.ExploitAvailable = boolFlag("kev", f.kev), boolFlag("kev-ransomware", f.kevRansomware), boolFlag("exploit", f.exploit)
	if len(f.severity) > 0 {
		sev := f.severity
		p.Severity = &sev
	}
	if cmd.Flags().Changed("limit") {
		p.Limit = &f.limit
	}
	return p, nil
}

// printWalk prints what --all gathered: one envelope, or a table of its items.
func (inv *invocation) printWalk(walk walkResult) error {
	if inv.output != outputTable {
		return inv.printJSON(walk)
	}
	items := make([]gen.CVEItem, len(walk.Items))
	for i, raw := range walk.Items {
		if err := json.Unmarshal(raw, &items[i]); err != nil {
			return err
		}
	}
	inv.cveTable(items)
	inv.noteContinuation(walk.NextCursor, walk.Truncated)
	return nil
}

// noteContinuation says on stderr, for table output, which a script cannot
// read a cursor from, where the listing can be continued, and whether --all
// stopped at its limit with more to read.
func (inv *invocation) noteContinuation(cursor *string, truncated bool) {
	if cursor == nil {
		return
	}
	stopped := ""
	if truncated {
		stopped = fmt.Sprintf("--all stopped at %d items with more to read; ", maxWalkItems)
	}
	fmt.Fprintf(&inv.stderr, "cvert: note: %snext_cursor: %s (continue with --cursor)\n", stopped, cleanText(*cursor))
}

// cveTable writes search results as a table: CVE, severity, CVSS v3, EPSS,
// KEV and modification time.
func (inv *invocation) cveTable(items []gen.CVEItem) {
	rows := make([][]string, len(items))
	for i, c := range items {
		rows[i] = []string{c.CveId, deref(c.Severity), number(c.CvssV3Score), number(c.EpssScore), yesNo(c.InCisaKev),
			c.DateModified.UTC().Format(time.RFC3339)}
	}
	writeTable(&inv.stdout, []string{"CVE", "SEVERITY", "CVSS V3", "EPSS", "KEV", "MODIFIED"}, rows)
}

func (inv *invocation) cvesGetCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "get <id>",
		Short: "Show one stored record (GET /cves/{id}); takes a CVE ID or an advisory ID the check returns",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			client, exec, err := inv.api()
			if err != nil {
				return inv.fail(err, true)
			}
			res, err := client.GetCVE(exec, args[0])
			if err != nil {
				return inv.fail(err, true)
			}
			if inv.output == outputTable {
				inv.rangeTable(res.Value)
			} else {
				inv.printRaw(res.Raw)
			}
			inv.noteUnsupported(res.Unsupported)
			return nil
		},
	}
}

// rangeTable writes one row per affected range of a record: package ranges,
// then NVD's CPE matches. FIXED is the exclusive upper bound; LAST AFFECTED is
// the inclusive one, a version that is still affected.
func (inv *invocation) rangeTable(d gen.CVEDetail) {
	var rows [][]string
	for _, p := range d.AffectedPackages {
		rows = append(rows, []string{p.Ecosystem, p.PackageName, deref(p.Introduced), deref(p.Fixed), deref(p.LastAffected)})
	}
	for _, m := range d.AffectedCpeMatches {
		introduced := deref(m.VersionStartIncluding)
		if introduced == "" && m.VersionStartExcluding != nil {
			introduced = ">" + *m.VersionStartExcluding
		}
		rows = append(rows, []string{m.Cpe, cpeProduct(m.Cpe), introduced, deref(m.VersionEndExcluding), deref(m.VersionEndIncluding)})
	}
	writeTable(&inv.stdout, []string{"ECOSYSTEM/CPE", "PACKAGE/PRODUCT", "INTRODUCED", "FIXED", "LAST AFFECTED"}, rows)
}

// cpeFields is the number of colon-separated fields of a CPE 2.3 string.
const cpeFields = 13

// cpeProduct returns the vendor:product of a CPE 2.3 string, splitting only on
// colons that a backslash does not escape, or "" when the string does not have
// the 13 fields of a CPE 2.3 name.
func cpeProduct(cpe string) string {
	var parts []string
	start := 0
	for i := 0; i < len(cpe); i++ {
		switch cpe[i] {
		case '\\':
			i++ // the escaped character is part of the field
		case ':':
			parts = append(parts, cpe[start:i])
			start = i + 1
		}
	}
	parts = append(parts, cpe[start:])
	if len(parts) != cpeFields {
		return ""
	}
	return parts[3] + ":" + parts[4]
}

func (inv *invocation) cvesSourcesCommand() *cobra.Command {
	return inv.rawLookupCommand("sources <id>", "Show a CVE's per-source data (GET /cves/{id}/sources)", "cves sources",
		func(c *apiclient.Client, exec *apiclient.Execution, id string) ([]byte, []apiclient.UnsupportedValue, error) {
			res, err := c.GetCVESources(exec, id)
			if err != nil {
				return nil, nil, err
			}
			return res.Raw, res.Unsupported, nil
		})
}

func (inv *invocation) cvesFixStatusCommand() *cobra.Command {
	return inv.rawLookupCommand("fix-status <id>", "Show a CVE's fix status per distribution release (GET /cves/{id}/fix-status)", "cves fix-status",
		func(c *apiclient.Client, exec *apiclient.Execution, id string) ([]byte, []apiclient.UnsupportedValue, error) {
			res, err := c.GetCVEFixStatus(exec, id)
			if err != nil {
				return nil, nil, err
			}
			return res.Raw, res.Unsupported, nil
		})
}

// rawLookupCommand is a single-resource lookup that prints the server's bytes
// whatever --output says.
func (inv *invocation) rawLookupCommand(use, short, name string,
	get func(*apiclient.Client, *apiclient.Execution, string) ([]byte, []apiclient.UnsupportedValue, error)) *cobra.Command {
	return &cobra.Command{
		Use:   use,
		Short: short,
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			client, exec, err := inv.api()
			if err != nil {
				return inv.fail(err, true)
			}
			inv.noteJSONOnly(name)
			raw, unsupported, err := get(client, exec, args[0])
			if err != nil {
				return inv.fail(err, true)
			}
			inv.printRaw(raw)
			inv.noteUnsupported(unsupported)
			return nil
		},
	}
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func number(f *float64) string {
	if f == nil {
		return ""
	}
	return strconv.FormatFloat(*f, 'f', -1, 64)
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}
