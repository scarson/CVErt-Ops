// ABOUTME: cvert rules list, rules validate and rules dry-run: the org's alert rules, and a rule checked or evaluated
// ABOUTME: without saving it; rule input is read bounded and strict and sent as the caller's bytes, answers printed unchanged.
package main

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/google/uuid"
	"github.com/spf13/cobra"

	"github.com/scarson/cvert-ops/internal/apiclient"
	"github.com/scarson/cvert-ops/internal/apiclient/gen"
)

const (
	// maxRulePage is the largest page of the rule list route.
	maxRulePage = 20
	// maxRuleBodyBytes is the largest request body the server reads.
	maxRuleBodyBytes = 1 << 20
	// minLookbackDays and maxLookbackDays bound the look-back the server accepts.
	minLookbackDays = 1
	maxLookbackDays = 365
)

func (inv *invocation) rulesCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "rules",
		Short: "List the org's alert rules, and validate or dry-run a rule without saving it",
	}
	cmd.AddCommand(inv.rulesListCommand(), inv.rulesValidateCommand(), inv.rulesDryRunCommand())
	return cmd
}

func (inv *invocation) rulesListCommand() *cobra.Command {
	var f pageFlags
	var status *gen.ListAlertRulesParamsStatus
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List the org's alert rules",
		Args:  cobra.NoArgs,
	}
	f.register(cmd, maxRulePage)
	cmd.Flags().Func("status", "only rules with this status: draft, activating, active, error or disabled; given once", func(v string) error {
		if status != nil {
			return errors.New("--status is given more than once")
		}
		s := gen.ListAlertRulesParamsStatus(v)
		if !s.Valid() {
			return fmt.Errorf("--status must be draft, activating, active, error or disabled, not %q", v)
		}
		status = &s
		return nil
	})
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
			cursorFlag: "--cursor", start: cursor, pageMax: maxRulePage, limit: limit, all: f.all,
			fetch: func(cursor *string, limit *int64) ([]byte, []apiclient.UnsupportedValue, error) {
				res, err := client.ListAlertRules(exec, org.Id, &gen.ListAlertRulesParams{Status: status, Cursor: cursor, Limit: limit})
				if err != nil {
					return nil, nil, err
				}
				return res.Raw, res.Unsupported, nil
			},
			render: inv.ruleRows,
			advice: cursorListAdvice,
		})
	}
	return cmd
}

// ruleRows writes rules as a table: ID, name, status, logic and the number of
// conditions, counted as the elements of the conditions array without
// decoding them.
func (inv *invocation) ruleRows(raw []json.RawMessage) error {
	rows := make([][]string, len(raw))
	for i, r := range raw {
		var rule struct {
			ID         string            `json:"id"`
			Name       string            `json:"name"`
			Status     string            `json:"status"`
			Logic      string            `json:"logic"`
			Conditions []json.RawMessage `json:"conditions"`
		}
		if err := json.Unmarshal(r, &rule); err != nil {
			return err
		}
		rows[i] = []string{rule.ID, rule.Name, rule.Status, rule.Logic, strconv.Itoa(len(rule.Conditions))}
	}
	inv.writeTable([]string{"ID", "NAME", "STATUS", "LOGIC", "CONDITIONS"}, rows)
	return nil
}

func (inv *invocation) rulesValidateCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "validate [FILE|-]",
		Short: "Validate a rule's structure and DSL without saving it; valid: false exits 10",
		Long: "validate reads a rule, {\"logic\", \"conditions\", \"watchlist_ids\"}, from FILE, or from stdin when FILE is -\n" +
			"or absent, and sends it unchanged. The validation is printed as the server sent it. A validation\n" +
			"response with valid: false exits 10. A request body the server rejects exits 8. Validation does not\n" +
			"check that watchlist IDs are UUIDs or name the org's watchlists: rules dry-run --file does.",
		Args: cobra.MaximumNArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			name := "-"
			if len(args) == 1 {
				name = args[0]
			}
			body, err := readRule(inv.stdin, name)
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
			inv.noteJSONOnly("rules validate")
			res, err := client.ValidateAlertRuleBody(exec, org.Id, body)
			if err != nil {
				return inv.fail(err, false)
			}
			inv.printRaw(res.Raw)
			inv.noteUnsupported(res.Unsupported)
			if !res.Value.Valid {
				// The line points at the output, so it is written only with it.
				inv.noteIfDelivered("cvert: the rule is not valid; the output lists its errors\n", "")
				return exitCodeError(exitRuleInvalid)
			}
			return nil
		},
	}
}

func (inv *invocation) rulesDryRunCommand() *cobra.Command {
	var file string
	var fileSet, lookbackSet bool
	var lookback int64
	cmd := &cobra.Command{
		Use:   "dry-run (<rule-id> | --file FILE) [--lookback-days N]",
		Short: "Evaluate a saved rule, or an unsaved one from a file, against the stored CVEs; nothing is written",
		Long: "dry-run counts the CVEs a rule matches now. --file takes an unsaved rule, {\"logic\", \"conditions\",\n" +
			"\"watchlist_ids\"}, sent unchanged apart from the look-back member; FILE is - for stdin.\n" +
			"--lookback-days N (1 to 365) adds an estimate of the matches published in the last N days, from current\n" +
			"data: it does not replay past evaluations or predict notifications. A file may set lookback_days\n" +
			"itself instead. The answer is printed as the server sent it; a partial answer exits 0 with a note on\n" +
			"stderr saying what is not known.",
		Args: cobra.MaximumNArgs(1),
	}
	fl := cmd.Flags()
	fl.Func("file", "the unsaved rule, as the body {\"logic\", \"conditions\", \"watchlist_ids\"}; - for stdin", once(&file, &fileSet, "file"))
	fl.Func("lookback-days", "add a look-back of this many days, 1 to 365; given once", func(v string) error {
		if lookbackSet {
			return errors.New("--lookback-days is given more than once")
		}
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < minLookbackDays || n > maxLookbackDays {
			return fmt.Errorf("--lookback-days must be a whole number from %d to %d, not %q", minLookbackDays, maxLookbackDays, v)
		}
		lookback, lookbackSet = n, true
		return nil
	})
	cmd.RunE = func(_ *cobra.Command, args []string) error {
		if (len(args) == 1) == fileSet {
			return inv.fail(&usageError{msg: "give exactly one of a rule ID and --file"}, false)
		}
		var days *int64
		if lookbackSet {
			days = &lookback
		}
		var ruleID uuid.UUID
		var body []byte
		var err error
		if fileSet {
			body, err = unsavedDryRunBody(inv.stdin, file, days)
		} else if ruleID, err = parseUUID(args[0]); err != nil {
			err = &usageError{msg: fmt.Sprintf("the rule ID must be a UUID, not %q", args[0])}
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
		inv.noteJSONOnly("rules dry-run")
		var res *apiclient.Result[gen.DryRunResponse]
		if fileSet {
			res, err = client.DryRunUnsavedAlertRuleBody(exec, org.Id, body)
		} else {
			res, err = client.DryRunAlertRule(exec, org.Id, ruleID, days)
		}
		if err != nil {
			return inv.fail(err, false)
		}
		inv.printRaw(res.Raw)
		inv.noteUnsupported(res.Unsupported)
		inv.notePartial(res.Value)
		return nil
	}
	return cmd
}

// notePartial says on stderr what a partial dry-run leaves unknown, with the
// answer it belongs to. The two partial flags are independent, and each is
// read on its own.
func (inv *invocation) notePartial(v gen.DryRunResponse) {
	if v.Partial {
		inv.noteIfDelivered("cvert: note: the whole-corpus answer is partial: the rule's candidates passed the server's "+
			"limit, so how many CVEs it matches, and which, is not known (its match_count is not a count); narrow the rule's "+
			"candidate set, for example with a selective and condition or a watchlist restriction (a non-regex condition "+
			"added to an or rule with a regex condition makes the rule invalid)\n", "")
	}
	if v.Lookback != nil && v.Lookback.Partial {
		inv.noteIfDelivered("cvert: note: the look-back is partial: its candidates passed the server's limit, so its "+
			"counts are absent; narrow the rule or shorten the look-back\n", "")
	}
}

// unsavedDryRunBody reads an unsaved rule for a dry-run and adds the
// look-back days, when given, as one member before the object's closing
// brace, every other byte kept. A file that has its own lookback_days member,
// null included, is refused beside days: one setting would have two sources.
// The body with the member added must still fit the server's bound.
func unsavedDryRunBody(stdin io.Reader, name string, days *int64) ([]byte, error) {
	data, err := readRule(stdin, name)
	if err != nil || days == nil {
		return data, err
	}
	members, hasLookback, closeAt, err := topLevelMembers(data)
	if err != nil {
		return nil, &usageError{msg: "the rule input is not a JSON object: " + err.Error()}
	}
	if hasLookback {
		return nil, &usageError{msg: "the file has its own lookback_days member: give the look-back in the file or with --lookback-days, not both"}
	}
	body := make([]byte, 0, len(data)+len(`,"lookback_days":365`))
	body = append(body, data[:closeAt]...)
	if members > 0 {
		body = append(body, ',')
	}
	body = append(body, `"lookback_days":`...)
	body = strconv.AppendInt(body, *days, 10)
	body = append(body, data[closeAt:]...)
	if len(body) > maxRuleBodyBytes {
		return nil, &usageError{msg: fmt.Sprintf("the rule with its lookback_days member is larger than %d bytes, the most the server accepts", maxRuleBodyBytes)}
	}
	return body, nil
}

// topLevelMembers reads a JSON object's top-level member names as decoded,
// so an escaped spelling of a name is that name, and returns how many there
// are, whether one is lookback_days, and the offset of the closing brace.
func topLevelMembers(data []byte) (members int, hasLookback bool, closeAt int64, err error) {
	dec := jsontext.NewDecoder(bytes.NewReader(data))
	if _, err := dec.ReadToken(); err != nil {
		return 0, false, 0, err
	}
	for dec.PeekKind() != '}' {
		name, err := dec.ReadToken()
		if err != nil {
			return 0, false, 0, err
		}
		members++
		if name.String() == "lookback_days" {
			hasLookback = true
		}
		if err := dec.SkipValue(); err != nil {
			return 0, false, 0, err
		}
	}
	if _, err := dec.ReadToken(); err != nil {
		return 0, false, 0, err
	}
	return members, hasLookback, dec.InputOffset() - 1, nil
}

// readRule reads a rule from the file name, or stdin when name is -, and
// refuses it unless it is one strict JSON object of at most maxRuleBodyBytes.
// The input is never cut: one byte past the bound refuses it whole. Strict
// means one complete value, no repeated member name at any depth, valid UTF-8
// and no unpaired surrogate escape; numbers are not converted, and member
// names are not compared with the server's, whose diagnostics are its own.
func readRule(stdin io.Reader, name string) ([]byte, error) {
	src, from := stdin, "stdin"
	if name != "-" {
		f, err := os.Open(name)
		if err != nil {
			return nil, &usageError{msg: "read the input file: " + err.Error()}
		}
		defer f.Close() //nolint:errcheck // a file opened for reading
		src, from = f, "the input file"
	}
	data, err := io.ReadAll(io.LimitReader(src, maxRuleBodyBytes+1))
	if err != nil {
		return nil, &usageError{msg: fmt.Sprintf("read the input from %s: %v", from, err)}
	}
	if len(data) > maxRuleBodyBytes {
		return nil, &usageError{msg: fmt.Sprintf("the rule input is larger than %d bytes, the most the server accepts", maxRuleBodyBytes)}
	}
	if !jsontext.Value(data).IsValid() {
		return nil, &usageError{msg: "the rule input is not one strict JSON value: " + jsonFault(data)}
	}
	if bytes.TrimLeft(data, " \t\r\n")[0] != '{' {
		return nil, &usageError{msg: "the rule input must be a JSON object"}
	}
	return data, nil
}

// jsonFault describes why data is not one strict JSON value, for a message.
func jsonFault(data []byte) string {
	dec := jsontext.NewDecoder(bytes.NewReader(data))
	if _, err := dec.ReadValue(); err != nil {
		return strings.TrimPrefix(err.Error(), "jsontext: ")
	}
	if _, err := dec.ReadToken(); !errors.Is(err, io.EOF) {
		return fmt.Sprintf("more data follows the value at byte %d", dec.InputOffset())
	}
	return "it is not valid under the strict rules"
}
