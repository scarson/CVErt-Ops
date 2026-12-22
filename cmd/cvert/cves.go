// ABOUTME: cvert cves: search (GET /cves, with --cursor and --all), get, sources and fix-status of one record.
// ABOUTME: JSON output is the server's bytes; search and get also have a table. The /cves routes need no org.
package main

import (
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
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
	fl.StringArrayVar(&f.severity, "severity", nil, "severity to match; repeat the flag or separate values with commas")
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
	limitFlag(cmd, &f.limit, maxCVEPage, "page size, 1 to 100; not with --all, which chooses it")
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
		return inv.runList(listSpec{
			cursorFlag: "--cursor",
			start:      params.Cursor,
			pageMax:    maxCVEPage,
			limit:      params.Limit,
			all:        f.all,
			fetch: func(cursor *string, limit *int64) ([]byte, []apiclient.UnsupportedValue, error) {
				p := params
				p.Cursor, p.Limit = cursor, limit
				res, err := client.ListCVEs(exec, &p)
				if err != nil {
					return nil, nil, err
				}
				return res.Raw, res.Unsupported, nil
			},
			render: inv.cveRows,
		})
	}
	return cmd
}

// severities splits each --severity value at its commas.
func (f *searchFlags) severities() []string {
	var out []string
	for _, v := range f.severity {
		out = append(out, strings.Split(v, ",")...)
	}
	return out
}

// refuseEmptyFilters refuses a filter flag given with an empty value, as an
// unset shell variable expands: without the filter the search would match more
// CVEs than asked for.
func (f *searchFlags) refuseEmptyFilters(cmd *cobra.Command) error {
	for _, filter := range []struct {
		flag   string
		values []string
	}{
		{"q", []string{f.q}}, {"severity", f.severities()}, {"date-from", []string{f.dateFrom}}, {"date-to", []string{f.dateTo}},
		{"cwe", []string{f.cwe}}, {"ecosystem", []string{f.ecosystem}}, {"package", []string{f.pkg}},
		{"kev-added-since", []string{f.kevAddedSince}}, {"cvss-min", []string{f.cvssMin}}, {"cvss-max", []string{f.cvssMax}},
		{"epss-min", []string{f.epssMin}}, {"epss-max", []string{f.epssMax}},
	} {
		if cmd.Flags().Changed(filter.flag) && slices.Contains(filter.values, "") {
			return &usageError{msg: "--" + filter.flag + " is empty: give a value, or leave the flag out"}
		}
	}
	return nil
}

// params checks the flags and builds the query of GET /cves from those that
// were given. Every error is a *usageError: nothing has been sent.
func (f *searchFlags) params(cmd *cobra.Command) (gen.ListCvesParams, error) {
	if err := f.refuseEmptyFilters(cmd); err != nil {
		return gen.ListCvesParams{}, err
	}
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
	if sev := f.severities(); len(sev) > 0 {
		p.Severity = &sev
	}
	if cmd.Flags().Changed("limit") {
		p.Limit = &f.limit
	}
	return p, nil
}

// cveRows writes search results, as the server sent them, as a table.
func (inv *invocation) cveRows(raw []json.RawMessage) error {
	items := make([]gen.CVEItem, len(raw))
	for i, r := range raw {
		if err := json.Unmarshal(r, &items[i]); err != nil {
			return err
		}
	}
	inv.cveTable(items)
	return nil
}

// cveTable writes search results as a table: CVE, severity, CVSS v3, EPSS,
// KEV and modification time.
func (inv *invocation) cveTable(items []gen.CVEItem) {
	rows := make([][]string, len(items))
	for i, c := range items {
		rows[i] = []string{c.CveId, deref(c.Severity), number(c.CvssV3Score), number(c.EpssScore), yesNo(c.InCisaKev),
			c.DateModified.UTC().Format(time.RFC3339)}
	}
	inv.writeTable([]string{"CVE", "SEVERITY", "CVSS V3", "EPSS", "KEV", "MODIFIED"}, rows)
}

// refuseUnusableID refuses a lookup of a blank ID, as an unset shell variable
// expands: the server's 404 for it would read as a record that is not stored.
// It also refuses the IDs . and .., which a URL resolves to another path.
func refuseUnusableID(id string) error {
	switch strings.TrimSpace(id) {
	case "":
		return &usageError{msg: "the ID is empty: give a CVE ID or an advisory ID"}
	case ".", "..":
		return &usageError{msg: fmt.Sprintf("%q is not a CVE ID or an advisory ID", id)}
	}
	return nil
}

func (inv *invocation) cvesGetCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "get <id>",
		Short: "Show one stored record (GET /cves/{id}); takes a CVE ID or an advisory ID the check returns",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			if err := refuseUnusableID(args[0]); err != nil {
				return inv.fail(err, true)
			}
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
// the inclusive one, a version that is still affected. A record with entries
// from its CVE Numbering Authority gets a second table for them.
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
	inv.writeTable([]string{"ECOSYSTEM/CPE", "PACKAGE/PRODUCT", "INTRODUCED", "FIXED", "LAST AFFECTED"}, rows)
	if len(d.CnaAffected) > 0 {
		inv.stdout.WriteByte('\n')
		inv.cnaTable(d.CnaAffected)
	}
}

// cnaTable writes one row per version entry the CNA (or Microsoft, for its
// products in another CNA's CVE) published, and one for an entry without
// versions. The columns are the CNA's own fields, because an entry's status can
// be affected, unaffected or unknown: a bound is the end of an affected range
// only where STATUS says affected. CHANGES lists the versions
// inside a range where its status changes. OTHER VERSIONS is the status of
// every version the entry's list does not mention.
func (inv *invocation) cnaTable(entries []gen.CNAAffectedResponse) {
	var rows [][]string
	for _, a := range entries {
		product := deref(a.Product)
		if a.Vendor != nil {
			product = *a.Vendor + ":" + product
		}
		versions := a.Versions
		if len(versions) == 0 {
			versions = []gen.CNAVersionResponse{{}}
		}
		for _, v := range versions {
			rows = append(rows, []string{product, deref(a.PackageName), deref(v.Version), deref(v.LessThan),
				deref(v.LessThanOrEqual), deref(v.Status), cnaChanges(v.Changes), deref(a.DefaultStatus)})
		}
	}
	inv.writeTable([]string{"CNA PRODUCT", "PACKAGE", "VERSION", "LESS THAN", "LESS THAN OR EQUAL", "STATUS", "CHANGES", "OTHER VERSIONS"}, rows)
}

// cnaChanges writes a range's status changes as "<version> <status>" pairs.
func cnaChanges(changes *[]gen.CNAVersionChangeResponse) string {
	if changes == nil {
		return ""
	}
	parts := make([]string, len(*changes))
	for i, c := range *changes {
		parts[i] = deref(c.At) + " " + deref(c.Status)
	}
	return strings.Join(parts, ", ")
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
			if err := refuseUnusableID(args[0]); err != nil {
				return inv.fail(err, true)
			}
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
