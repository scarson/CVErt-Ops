// ABOUTME: What cvert writes: the server's bytes for JSON output, tables with control characters replaced, notes,
// ABOUTME: and errors as one cvert: line plus the problem's typed fields, never an unwrapped cause, a raw body or a header.
package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"text/tabwriter"
	"time"
	"unicode"
	"unicode/utf8"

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
		fmt.Fprintf(&inv.stderr, "cvert: note: %s prints JSON; --output table applies to cves search, cves get, check, events list, watchlists list, watchlists items list and rules list\n", command)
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
// API error response, its problem's fields, and for a TLS certificate that could
// not be verified, the cause in plain words. Only the wrapper error's own
// message, a problem's typed fields and fixed text are shown, all with control
// characters replaced.
func (inv *invocation) reportError(err error) { writeError(&inv.stderr, err) }

// writeError writes err to w as reportError describes.
func writeError(w *bytes.Buffer, err error) {
	p, isProblem := err.(*apiclient.Problem)
	if !isProblem {
		fmt.Fprintf(w, "cvert: %s\n", cleanText(strings.TrimPrefix(err.Error(), "apiclient: ")))
		if fault := certificateFault(err); fault != "" {
			fmt.Fprintf(w, "  cause: %s\n", fault)
		}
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

// certificateFault says in plain words why the server's TLS certificate could not
// be verified, or returns "" when err is not such a failure. The text is fixed: it
// repeats nothing of the certificate, the server's address or the error.
func certificateFault(err error) string {
	const certificate = "the server's TLS certificate "
	var unknown x509.UnknownAuthorityError
	var host x509.HostnameError
	var invalid x509.CertificateInvalidError
	var refused *tls.CertificateVerificationError
	switch {
	case errors.As(err, &unknown):
		return certificate + "is not trusted: no certificate authority this computer trusts signed it " +
			"(CVERT_CA_FILE can name a file with a private authority's certificate)"
	case errors.As(err, &host):
		return certificate + "is for another host name than the one in the server URL"
	case errors.As(err, &invalid) && invalid.Reason == x509.Expired:
		if invalid.Cert != nil && time.Now().Before(invalid.Cert.NotBefore) {
			return certificate + "is not valid yet, by this computer's clock"
		}
		return certificate + "has expired, by this computer's clock"
	case errors.As(err, &refused):
		return certificate + "could not be verified"
	default:
		return ""
	}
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

// maxCellRunes bounds a table cell, in Unicode code points after control
// characters are replaced, the truncation marker included. The table aligns
// its columns, so one wide cell would pad every other row to its width.
const maxCellRunes = 128

// writeTable writes rows under header in aligned columns to stdout. Every cell
// has its control characters replaced, is cut to maxCellRunes, and shows as -
// when empty. Each whole cell is compared with the supplied secrets before it
// is cut, so a key that a cut would split still withholds the output.
func (inv *invocation) writeTable(header []string, rows [][]string) {
	tw := tabwriter.NewWriter(&inv.stdout, 0, 0, 2, ' ', 0)
	line := func(cells []string) {
		out := make([]string, len(cells))
		for i, c := range cells {
			clean := cleanText(c)
			if inv.holdsSecret([]byte(c)) || inv.holdsSecret([]byte(clean)) {
				inv.stdoutWithheld = true
			}
			if clean == "" {
				clean = "-"
			}
			out[i] = cutCell(clean)
		}
		_, _ = fmt.Fprintln(tw, strings.Join(out, "\t"))
	}
	line(header)
	for _, r := range rows {
		line(r)
	}
	_ = tw.Flush()
}

// cutCell cuts a cell to maxCellRunes code points, the last of them the
// marker, an ellipsis.
func cutCell(cell string) string {
	if utf8.RuneCountInString(cell) <= maxCellRunes {
		return cell
	}
	runes := []rune(cell)
	return string(runes[:maxCellRunes-1]) + "\u2026"
}
