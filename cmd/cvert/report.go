// ABOUTME: What cvert writes: the server's bytes for JSON output, tables with control characters replaced, notes,
// ABOUTME: and errors as one cvert: line plus the problem's typed fields, never an unwrapped cause, a raw body or a header.
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"text/tabwriter"
	"time"
	"unicode"

	"github.com/scarson/cvert-ops/internal/apiclient"
)

// The values of --output.
const (
	outputJSON  = "json"
	outputTable = "table"
)

// printRaw writes a response body as the server sent it, and a newline.
func (inv *invocation) printRaw(raw []byte) {
	inv.stdout.Write(raw)
	inv.stdout.WriteByte('\n')
}

// printJSON writes v as one JSON document and a newline, without escaping
// HTML characters, so text keeps the form the server sent.
func (inv *invocation) printJSON(v any) error {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return err
	}
	inv.stdout.Write(b.Bytes())
	return nil
}

// noteJSONOnly says on stderr that a command prints JSON whatever --output says.
func (inv *invocation) noteJSONOnly(command string) {
	if inv.output == outputTable {
		fmt.Fprintf(&inv.stderr, "cvert: note: %s prints JSON; --output table applies to cves search, cves get and check\n", command)
	}
}

// noteUnsupported reports, on stderr, each enum value in an answer that this
// client does not know. The value is kept in the output as received.
func (inv *invocation) noteUnsupported(values []apiclient.UnsupportedValue) {
	for _, v := range values {
		fmt.Fprintf(&inv.stderr, "cvert: note: %s holds %q, a value this client does not know\n", cleanText(v.Path), v.Value)
	}
}

// reportError writes err to stderr: one line "cvert: <message>", then, for an
// API error response, its problem's fields. Only the wrapper error's own
// message and a problem's typed fields are shown, all with control characters
// replaced.
func (inv *invocation) reportError(err error) {
	w := &inv.stderr
	p, isProblem := err.(*apiclient.Problem)
	if !isProblem {
		fmt.Fprintf(w, "cvert: %s\n", cleanText(strings.TrimPrefix(err.Error(), "apiclient: ")))
		return
	}
	fmt.Fprintf(w, "cvert: %s\n", cleanText(problemMessage(p)))
	field := func(name, value string) {
		if value != "" {
			fmt.Fprintf(w, "  %s: %s\n", name, cleanText(value))
		}
	}
	field("type", p.Type)
	field("title", p.Title)
	field("detail", p.Detail)
	for _, e := range p.Errors {
		field("error", e.Location+": "+e.Message)
	}
	if p.HasRetryAfter {
		field("retry-after", fmt.Sprintf("%ds", int64(p.RetryAfter/time.Second)))
	}
	field("request-id", p.RequestID)
}

// problemMessage is the first line of an API error response's report.
func problemMessage(p *apiclient.Problem) string {
	if apiclient.IsOrgSuspended(p) {
		return fmt.Sprintf("%s: the key's organization is suspended (HTTP %d)", p.Operation, p.Status)
	}
	return fmt.Sprintf("%s: the server answered HTTP %d %s", p.Operation, p.Status, http.StatusText(p.Status))
}

// cleanText replaces every control character with ?, so text written by
// others cannot act on the terminal.
func cleanText(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return '?'
		}
		return r
	}, s)
}

// writeTable writes rows under header in aligned columns. Every cell has its
// control characters replaced, and an empty cell shows as -.
func writeTable(w io.Writer, header []string, rows [][]string) {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	line := func(cells []string) {
		out := make([]string, len(cells))
		for i, c := range cells {
			if c = cleanText(c); c == "" {
				c = "-"
			}
			out[i] = c
		}
		_, _ = fmt.Fprintln(tw, strings.Join(out, "\t"))
	}
	line(header)
	for _, r := range rows {
		line(r)
	}
	_ = tw.Flush()
}
