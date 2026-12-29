// ABOUTME: cvert check: version checks of components from purl lines, JSON or a Trivy report, batched and merged by the client,
// ABOUTME: printed with input_coverage and a structured cause per unanswered item; --fail-on decides on priorities.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/scarson/cvert-ops/internal/apiclient"
	"github.com/scarson/cvert-ops/internal/apiclient/gen"
)

// The values of --input.
const (
	inputPurls = "purls"
	inputJSON  = "json"
	inputTrivy = "trivy"
)

// inputFormats are the values --input accepts.
var inputFormats = []string{inputPurls, inputJSON, inputTrivy}

// priorityRank orders the priority tiers, highest first, as the check
// endpoint ranks them; --fail-on takes the first three.
var priorityRank = map[string]int{
	string(gen.CheckItemResultPriorityKevRansomware): 3,
	string(gen.CheckItemResultPriorityKev):           2,
	string(gen.CheckItemResultPriorityEpssHigh):      1,
	string(gen.CheckItemResultPriorityOther):         0,
}

// failOnTiers are the tiers --fail-on accepts.
var failOnTiers = []string{
	string(gen.CheckItemResultPriorityKevRansomware),
	string(gen.CheckItemResultPriorityKev),
	string(gen.CheckItemResultPriorityEpssHigh),
}

// checkFlags are the flags of check.
type checkFlags struct {
	input         string
	epssThreshold string
	failOn        string
	// thresholdSet and failOnSet say whether the flag was given at all, so an
	// explicitly empty value (an unset shell variable) is refused, not ignored.
	thresholdSet, failOnSet bool
}

func (inv *invocation) checkCommand() *cobra.Command {
	var f checkFlags
	cmd := &cobra.Command{
		Use:   "check [FILE|-]",
		Short: "Check components' versions against the advisories (POST /orgs/{org}/check, batched)",
		Long: "check reads components from FILE, or from stdin when FILE is - or absent, and checks them in\n" +
			"batches of at most 500, one request after another, printing one merged result.\n\n" +
			"--input purls (the default) reads one package URL per line, skipping blank lines and lines\n" +
			"starting with #. --input json reads {\"items\": [...]} or a bare array of the endpoint's items.\n" +
			"--input trivy reads a Trivy JSON report written with --list-all-pkgs, and checks a package of\n" +
			"Debian, Ubuntu or Alpine as the source package it was built from, as their advisories do.\n\n" +
			"--fail-on decides on priorities, which only affected items have. An answered item that is\n" +
			"invalid, cannot_evaluate or unresolved does not change the exit code: with --fail-on, a note\n" +
			"on stderr counts such items.",
		Args: cobra.MaximumNArgs(1),
	}
	fl := cmd.Flags()
	fl.StringVar(&f.input, "input", inputPurls, "input format: purls, json or trivy")
	fl.StringVar(&f.epssThreshold, "epss-threshold", "", "EPSS score at or above which an affected advisory not in KEV is epss_high; above 0, at most 1")
	fl.StringVar(&f.failOn, "fail-on", "", "exit 11 when an answered item's priority is this tier or higher: kev_ransomware, kev or epss_high")
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		f.thresholdSet, f.failOnSet = cmd.Flags().Changed("epss-threshold"), cmd.Flags().Changed("fail-on")
		return inv.runCheck(f, args)
	}
	return cmd
}

func (inv *invocation) runCheck(f checkFlags, args []string) error {
	req, input, err := f.request(inv.stdin, args)
	inv.noteLeftOut(input.left)
	if input.emptySystem {
		fmt.Fprintln(&inv.stderr, "cvert: note: the Trivy report lists no package of the operating system it found: if the image has a package database, its packages are not checked")
	}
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
	run, err := client.CheckComponents(exec, org.Id, req)
	if run == nil {
		return inv.fail(err, false)
	}
	if perr := inv.printCheck(run, req.Items, input); perr != nil {
		return inv.fail(perr, false)
	}
	inv.noteUnsupported(run.Unsupported)
	if err != nil {
		inv.reportError(err)
	}
	if f.failOnSet {
		inv.noteUndecided(run.Results)
	}
	code, reason := checkExitCode(run, err, f.failOn)
	if reason != "" {
		fmt.Fprintf(&inv.stderr, "cvert: %s\n", reason)
	}
	if code != exitOK {
		return exitCodeError(code)
	}
	return nil
}

// checkInput is what reading the input found besides the items: how many entries it
// has, the packages left out, and whether it lists every package that was scanned,
// which is nil when the client cannot know.
type checkInput struct {
	entries       int
	emptySystem   bool // see softwareList
	left          leftOutPackages
	fullInventory *bool
}

// request checks the flags and reads the input into the check request.
// Every error is a *usageError: nothing has been sent.
func (f checkFlags) request(stdin io.Reader, args []string) (req gen.CheckRequest, input checkInput, err error) {
	if !slices.Contains(inputFormats, f.input) {
		return req, input, &usageError{msg: fmt.Sprintf("--input must be one of %v, not %q", inputFormats, f.input)}
	}
	if f.failOnSet {
		if _, ok := priorityRank[f.failOn]; !ok || f.failOn == string(gen.CheckItemResultPriorityOther) {
			return req, input, &usageError{msg: fmt.Sprintf("--fail-on must be one of %v, not %q", failOnTiers, f.failOn)}
		}
	}
	if f.thresholdSet {
		v, err := strconv.ParseFloat(f.epssThreshold, 64)
		if err != nil || math.IsNaN(v) || math.IsInf(v, 0) || v <= 0 || v > 1 {
			return req, input, &usageError{msg: fmt.Sprintf("--epss-threshold must be a number above 0 and at most 1, not %q", f.epssThreshold)}
		}
		req.EpssThreshold = &v
	}
	data, err := readInput(stdin, args)
	if err != nil {
		return req, input, err
	}
	if err := checkUTF8(data); err != nil {
		return req, input, err
	}
	switch f.input {
	case inputTrivy:
		list, err := parseTrivyReport(data, "--input trivy")
		if err != nil {
			return req, input, err
		}
		input.entries, input.emptySystem = len(list.packages), list.emptySystem
		if !list.emptySystem {
			complete := true // parseTrivyReport refuses a report whose lists are missing
			input.fullInventory = &complete
		}
		req.Items, input.left = checkItems(list.packages)
		if len(req.Items) == 0 {
			return req, input, &usageError{msg: "the Trivy report has no package to check"}
		}
		return req, input, nil
	case inputJSON:
		req.Items, err = parseJSONItems(data)
	default:
		req.Items, err = parsePurls(data)
	}
	input.entries = len(req.Items)
	return req, input, err
}

// readInput reads the file named by args, or stdin when there is none or it
// is -.
func readInput(stdin io.Reader, args []string) ([]byte, error) {
	if len(args) == 0 || args[0] == "-" {
		data, err := io.ReadAll(stdin)
		if err != nil {
			return nil, &usageError{msg: "read the input from stdin: " + err.Error()}
		}
		return data, nil
	}
	data, err := os.ReadFile(args[0])
	if err != nil {
		return nil, &usageError{msg: "read the input file: " + err.Error()}
	}
	return data, nil
}

// checkExitCode decides a check run's exit code and the line that explains it,
// if any. An error that stopped the run decides first: a refused answer is 1,
// anything else its own code (the error itself is reported). Then unanswered
// items give 9. Only then does --fail-on speak, on each answered item's own
// priority: a tier reached gives 11, even when another item's priority is
// unknown; otherwise an unknown priority, an affected item with none, or an
// unknown status with none cannot be decided and gives 1.
func checkExitCode(run *apiclient.CheckRun, stop error, failOn string) (int, string) {
	if stop != nil {
		if _, refused := stop.(*apiclient.DecodeError); refused {
			return exitFailure, ""
		}
		return exitCodeFor(stop, false), ""
	}
	if len(run.Unanswered) > 0 {
		return exitPartial, unansweredSummary(run)
	}
	if failOn == "" {
		return exitOK, ""
	}
	tier, reached := priorityRank[failOn], 0
	for _, r := range run.Results {
		if r.Priority == nil {
			continue
		}
		if rank, known := priorityRank[string(*r.Priority)]; known && rank >= tier {
			reached++
		}
	}
	if reached > 0 {
		return exitPriorityTier, fmt.Sprintf("--fail-on %s reached by %d of %d answered items", failOn, reached, len(run.Results))
	}
	for _, r := range run.Results {
		switch {
		case r.Priority != nil:
			if _, known := priorityRank[string(*r.Priority)]; !known {
				return exitFailure, fmt.Sprintf("--fail-on %s cannot decide item %d: its priority %q is a value this client does not know", failOn, r.Index, string(*r.Priority))
			}
		case r.Status == gen.CheckItemResultStatusAffected:
			return exitFailure, fmt.Sprintf("--fail-on %s cannot decide item %d: it is affected and has no priority", failOn, r.Index)
		case !r.Status.Valid():
			return exitFailure, fmt.Sprintf("--fail-on %s cannot decide item %d: its status %q is a value this client does not know and it has no priority", failOn, r.Index, string(r.Status))
		}
	}
	return exitOK, ""
}

// undecidedStatuses are the statuses of an answered item the check could not
// read or could not decide. Such an item has no priority, so --fail-on passes
// over it. no_advisory_found is not among them: nothing was left to decide,
// although it does not clear the version either.
var undecidedStatuses = []gen.CheckItemResultStatus{
	gen.CheckItemResultStatusInvalid,
	gen.CheckItemResultStatusCannotEvaluate,
	gen.CheckItemResultStatusUnresolved,
}

// noteUndecided counts, on stderr, the answered items --fail-on passes over
// because the check did not decide them, by status.
func (inv *invocation) noteUndecided(results []gen.CheckItemResult) {
	counts := map[gen.CheckItemResultStatus]int{}
	for _, r := range results {
		counts[r.Status]++
	}
	total := 0
	var parts []string
	for _, s := range undecidedStatuses {
		if n := counts[s]; n > 0 {
			total += n
			parts = append(parts, fmt.Sprintf("%d %s", n, s))
		}
	}
	if total == 0 {
		return
	}
	verb := "are"
	if total == 1 {
		verb = "is"
	}
	fmt.Fprintf(&inv.stderr, "cvert: note: %d of %d answered items %s undecided (%s); --fail-on does not count them, and none is cleared\n",
		total, len(results), verb, strings.Join(parts, ", "))
}

// unansweredSummary says how many items are unanswered, then counts them by
// cause: a problem by its status, type and request ID, any other cause by its
// kind. It never names a component.
func unansweredSummary(run *apiclient.CheckRun) string {
	var order []string
	counts := map[string]int{}
	for _, u := range run.Unanswered {
		key := causeSummary(u.Cause)
		if counts[key] == 0 {
			order = append(order, key)
		}
		counts[key]++
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%d of %d items unanswered", len(run.Unanswered), len(run.Results)+len(run.Unanswered))
	for _, key := range order {
		fmt.Fprintf(&b, "\n  %s: %s", plural(counts[key], "item"), key)
	}
	return b.String()
}

func causeSummary(err error) string {
	c := causeOf(err)
	if c.Kind != "problem" {
		return c.Kind
	}
	s := fmt.Sprintf("HTTP %d", c.Status)
	if c.Type != "" {
		s += " " + cleanText(c.Type)
	}
	if c.RequestID == "" {
		return s + " (request without an ID)"
	}
	return s + " (request " + cleanText(c.RequestID) + ")"
}

func plural(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

// checkOutput is the merged result in the endpoint's response shape, with the
// client's input_coverage and a structured cause for each unanswered item.
type checkOutput struct {
	Results               []gen.CheckItemResult `json:"results"`
	DataComplete          bool                  `json:"data_complete"`
	Feeds                 []gen.CheckFeedStatus `json:"feeds"`
	ExploitData           *gen.CheckExploitData `json:"exploit_data,omitempty"`
	PriorityEpssThreshold *float64              `json:"priority_epss_threshold,omitempty"`
	Unanswered            []unansweredOutput    `json:"unanswered"`
	InputCoverage         inputCoverage         `json:"input_coverage"`
}

// unansweredOutput is an item no batch answered, by its position in the input.
type unansweredOutput struct {
	Index int     `json:"index"`
	ID    *string `json:"id"`
	Sent  bool    `json:"sent"`
	Cause cause   `json:"cause"`
}

// cause is why an item is unanswered, built from the wrapper error's typed
// fields only: for a problem its status, type, title and detail; otherwise the
// error's kind and its own message, which the client has redacted.
type cause struct {
	Kind      string `json:"kind"`
	Status    int    `json:"status,omitempty"`
	Type      string `json:"type,omitempty"`
	Title     string `json:"title,omitempty"`
	Detail    string `json:"detail,omitempty"`
	RequestID string `json:"request_id,omitempty"`
	Message   string `json:"message,omitempty"`
}

// inputCoverage counts what happened to the input: skipped are the entries left
// out, and submitted is below usable when several entries are checked as one item.
// full_inventory is true for a Trivy report, unless it lists no package of an
// operating system it found; then it is null, and also for purl and JSON input: the
// client cannot know whether they list everything a host runs.
type inputCoverage struct {
	EntriesSeen   int   `json:"entries_seen"`
	Usable        int   `json:"usable"`
	Skipped       int   `json:"skipped"`
	Submitted     int   `json:"submitted"`
	Answered      int   `json:"answered"`
	Unanswered    int   `json:"unanswered"`
	FullInventory *bool `json:"full_inventory"`
}

func causeOf(err error) cause {
	switch e := err.(type) {
	case *apiclient.Problem:
		return cause{Kind: "problem", Status: e.Status, Type: e.Type, Title: e.Title, Detail: e.Detail, RequestID: e.RequestID}
	case *apiclient.InputError:
		return cause{Kind: "input", Message: e.Error()}
	case *apiclient.DecodeError:
		return cause{Kind: "undecodable", Status: e.Status, Message: e.Error()}
	case *apiclient.TransportError:
		return cause{Kind: "transport", Message: e.Error()}
	case *apiclient.BodyTooLargeError:
		return cause{Kind: "body_too_large", Status: e.Status, Message: e.Error()}
	case *apiclient.RedirectError:
		return cause{Kind: "redirect", Status: e.Status, Message: e.Error()}
	case *apiclient.AttemptRefusedError:
		return cause{Kind: "attempt_refused", Message: e.Error()}
	}
	switch {
	case errors.Is(err, context.Canceled):
		return cause{Kind: "canceled", Message: err.Error()}
	case errors.Is(err, context.DeadlineExceeded):
		return cause{Kind: "deadline_exceeded", Message: err.Error()}
	case err == nil:
		return cause{Kind: "unknown"}
	default:
		return cause{Kind: "error", Message: err.Error()}
	}
}

func newCheckOutput(run *apiclient.CheckRun, input checkInput) checkOutput {
	out := checkOutput{
		Results: run.Results, DataComplete: run.DataComplete, Feeds: run.Feeds,
		ExploitData: run.ExploitData, PriorityEpssThreshold: run.PriorityEpssThreshold,
		Unanswered: make([]unansweredOutput, len(run.Unanswered)),
	}
	submitted := len(run.Results)
	for i, u := range run.Unanswered {
		out.Unanswered[i] = unansweredOutput{Index: u.Index, ID: u.ID, Sent: u.Sent, Cause: causeOf(u.Cause)}
		if u.Sent {
			submitted++
		}
	}
	skipped := len(input.left.noPurl) + len(input.left.notDistribution)
	out.InputCoverage = inputCoverage{
		EntriesSeen: input.entries, Usable: input.entries - skipped, Skipped: skipped, Submitted: submitted,
		Answered: len(run.Results), Unanswered: len(run.Unanswered), FullInventory: input.fullInventory,
	}
	return out
}

// printCheck prints the merged result as JSON, or as a table with a row per
// listed advisory, a row for each answered item that lists none, and a row
// for each unanswered item.
func (inv *invocation) printCheck(run *apiclient.CheckRun, items []gen.CheckItem, input checkInput) error {
	if inv.output != outputTable {
		return inv.printJSON(newCheckOutput(run, input))
	}
	rows := make([][]string, 0, len(run.Results)+len(run.Unanswered))
	answered, unanswered := run.Results, run.Unanswered
	for len(answered) > 0 || len(unanswered) > 0 {
		if len(unanswered) == 0 || (len(answered) > 0 && int(answered[0].Index) < unanswered[0].Index) {
			rows = append(rows, resultRows(answered[0])...)
			answered = answered[1:]
			continue
		}
		u := unanswered[0]
		unanswered = unanswered[1:]
		rows = append(rows, []string{strconv.Itoa(u.Index), describeItem(items[u.Index]), "unanswered", "", "", "", ""})
	}
	inv.writeTable([]string{"INDEX", "COMPONENT", "STATUS", "ADVISORY", "VERDICT", "PRIORITY", "FIXED"}, rows)
	return nil
}

// resultRows are an answered item's table rows: one per listed advisory, or
// one with the item's own status when it lists none.
func resultRows(r gen.CheckItemResult) [][]string {
	index, component := strconv.FormatInt(r.Index, 10), describeComponent(r.Component)
	if len(r.Advisories) == 0 {
		return [][]string{{index, component, string(r.Status), "", "", priorityText(r.Priority), ""}}
	}
	rows := make([][]string, len(r.Advisories))
	for i, a := range r.Advisories {
		priority := ""
		if a.Priority != nil {
			priority = string(*a.Priority)
		}
		rows[i] = []string{index, component, string(r.Status), a.AdvisoryId, string(a.Verdict), priority, deref(a.FixedVersion)}
	}
	return rows
}

func priorityText(p *gen.CheckItemResultPriority) string {
	if p == nil {
		return ""
	}
	return string(*p)
}

// describeComponent names what the server checked an item as.
func describeComponent(c *gen.CheckComponent) string {
	if c == nil {
		return ""
	}
	if c.Kind == gen.CheckComponentKindProduct {
		return deref(c.Vendor) + ":" + deref(c.Product) + "@" + c.Version
	}
	return deref(c.Ecosystem) + "/" + deref(c.Name) + "@" + c.Version
}

// describeItem names an input item that got no answer.
func describeItem(it gen.CheckItem) string {
	switch {
	case it.Purl != nil:
		return withoutAddress(*it.Purl)
	case it.Cpe != nil:
		if it.Version != nil {
			return *it.Cpe + "@" + *it.Version
		}
		return *it.Cpe
	default:
		return deref(it.Ecosystem) + "/" + deref(it.Name) + "@" + deref(it.Version)
	}
}
