// ABOUTME: cvert, the command-line client of the CVErt Ops REST API: its entry point, run, and the command tree.
// ABOUTME: run buffers both streams and withholds any text that holds the configured key; only main touches the process.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/scarson/cvert-ops/internal/apiclient"
)

// defaultMaxWait is the default --max-wait: the longest total time one command
// waits on rate limits and busy checks.
const defaultMaxWait = 2 * time.Minute

// withheldMessage replaces any output that holds the configured key. It never
// repeats the key.
const withheldMessage = "cvert: output withheld: it contained the configured API key or a key setting's value"

func main() {
	// cvert writes nothing to the standard logger. Go's HTTP transport does: its records can quote bytes a
	// server sent, the key included, and would reach stderr past the check for the key.
	log.SetOutput(io.Discard)
	os.Exit(run(os.Args[1:], os.Environ(), os.Stdin, os.Stdout, os.Stderr))
}

// run runs one cvert command and returns its exit code. args are the arguments
// after the program name, env holds NAME=value entries. Nothing is written to
// stdout or stderr until the command has finished, and text that holds the
// configured key is not written at all.
//
// cvert mcp is the exception once its configuration is accepted: it serves its
// session on the real streams, which keep their own checks for the key, until
// the input ends or an interrupt or termination signal arrives.
func run(args, env []string, stdin io.Reader, stdout, stderr io.Writer) int {
	inv := newInvocation(env, stdin)
	code := inv.execute(args)
	if inv.forHost {
		// Go ends a process whose write to standard output or error fails with a broken pipe, unless
		// the program ignores SIGPIPE. Ignored, the write only fails: serve ends the session on a
		// failed stdout, and goes on without a failed stderr, and a refused configuration keeps its
		// exit code. It stays ignored until the process exits, because a diagnostic can still be
		// waiting for a write then.
		signal.Ignore(syscall.SIGPIPE)
	}
	if inv.session != nil {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		return inv.session.serve(ctx, stdin, stdout, stderr)
	}
	return inv.flush(stdout, stderr, code)
}

// invocation is one run of the command: its configuration sources, its
// buffered streams, the values of the common flags, and the client and
// execution, built on first use and shared by every request of the command.
type invocation struct {
	env    map[string]string
	stdin  io.Reader
	stdout bytes.Buffer
	stderr bytes.Buffer

	// key is the configured key, or keyErr why it could not be loaded.
	key    suppliedKey
	keyErr error
	// secrets are the credential-like values the configuration supplied; the
	// final check of both streams compares against each of them.
	secrets []string

	url     string
	output  string
	maxWait time.Duration

	client *apiclient.Client
	exec   *apiclient.Execution
	// pacer spaces the command's org-rate-limited requests; keyOrg gives it
	// the org's rate.
	pacer *orgPacer
	// clock is the execution's time source; nil means the real clock.
	clock apiclient.Clock
	// walkMaxBytes overrides the byte bound of an --all walk when positive.
	walkMaxBytes int

	// forHost is true when the command was cvert mcp, which an agent host starts,
	// also when its flags or configuration were refused.
	forHost bool
	// session is the MCP session to serve once the command tree has run, set
	// by cvert mcp when its configuration is accepted.
	session *mcpSession

	// stdoutWithheld is set when a table cell held a supplied secret before it
	// was cut, so the final check would not see the whole value.
	stdoutWithheld bool
	// deliveryNotes are the parts of stderr that are written only when stdout
	// is delivered, each with the text written in its place otherwise.
	deliveryNotes []deliveryNote
}

// deliveryNote is a part of the stderr buffer, from start to end, that holds a
// cursor or advice belonging to the output on stdout.
type deliveryNote struct {
	start, end int
	fallback   string
}

// noteIfDelivered writes text to stderr, to be replaced by fallback when
// stdout is withheld or cannot be written: a cursor printed without the
// entries it follows would lead past entries the caller never received.
func (inv *invocation) noteIfDelivered(text, fallback string) {
	start := inv.stderr.Len()
	inv.stderr.WriteString(text)
	inv.deliveryNotes = append(inv.deliveryNotes, deliveryNote{start: start, end: inv.stderr.Len(), fallback: fallback})
}

// stderrWithFallbacks is stderr with every delivery note replaced by its
// fallback.
func (inv *invocation) stderrWithFallbacks() []byte {
	text := inv.stderr.Bytes()
	var out bytes.Buffer
	pos := 0
	for _, n := range inv.deliveryNotes {
		out.Write(text[pos:n.start])
		out.WriteString(n.fallback)
		pos = n.end
	}
	out.Write(text[pos:])
	return out.Bytes()
}

func newInvocation(env []string, stdin io.Reader) *invocation {
	inv := &invocation{env: map[string]string{}, stdin: stdin, pacer: &orgPacer{}}
	for _, kv := range env {
		if name, value, ok := strings.Cut(kv, "="); ok && name != "" {
			inv.env[name] = value
		}
	}
	inv.key, inv.keyErr = loadKey(inv.env)
	inv.secrets = suppliedSecrets(inv.env, inv.key.fileContent)
	return inv
}

// exitCodeError ends a command whose failure has already been reported on
// stderr; its value is the exit code.
type exitCodeError int

func (e exitCodeError) Error() string { return fmt.Sprintf("exit status %d", int(e)) }

// execute runs the command tree on args and returns the exit code.
func (inv *invocation) execute(args []string) int {
	root := inv.rootCommand()
	// A nil slice would make cobra read os.Args.
	root.SetArgs(append([]string{}, args...))
	root.SetIn(inv.stdin)
	root.SetOut(&inv.stdout)
	root.SetErr(&inv.stderr)
	cmd, err := root.ExecuteC()
	inv.forHost = cmd.Name() == mcpCommandName
	var code exitCodeError
	switch {
	case err == nil:
		return exitOK
	case errors.As(err, &code):
		return int(code)
	default:
		// cobra's own errors: an unknown command or flag, a wrong argument count.
		inv.reportError(err)
		fmt.Fprintln(&inv.stderr, "Run 'cvert --help' for usage.")
		return exitUsage
	}
}

// flush writes the buffered streams, each only when it holds none of the
// supplied secrets, and returns the exit code: 1 when anything was withheld.
// When stdout is withheld or cannot be written, every delivery note on stderr
// is replaced by its fallback.
// Stdout is also read as JSON, so a secret written in a string with JSON
// escapes is withheld too; the bytes written are the ones buffered.
func (inv *invocation) flush(stdout, stderr io.Writer, code int) int {
	outWithheld := inv.stdoutWithheld || inv.holdsSecret(inv.stdout.Bytes()) || inv.jsonHoldsSecret(inv.stdout.Bytes())
	if outWithheld {
		inv.stdout.Reset()
	}
	_, outErr := stdout.Write(inv.stdout.Bytes())
	errText := inv.stderr.Bytes()
	if outWithheld || outErr != nil {
		errText = inv.stderrWithFallbacks()
	}
	errWithheld := inv.holdsSecret(errText)
	if errWithheld {
		errText = nil
	}
	withheld := outWithheld || errWithheld
	_, _ = stderr.Write(errText)
	if withheld {
		_, _ = fmt.Fprintln(stderr, withheldMessage)
		return exitFailure
	}
	if outErr != nil {
		_, _ = fmt.Fprintf(stderr, "cvert: writing the output failed: %v\n", outErr)
		if code == exitOK {
			return exitFailure
		}
	}
	return code
}

// holdsSecret reports whether text holds any supplied secret.
func (inv *invocation) holdsSecret(text []byte) bool {
	for _, secret := range inv.secrets {
		if bytes.Contains(text, []byte(secret)) {
			return true
		}
	}
	return false
}

// jsonHoldsSecret reads text as JSON and reports whether a decoded string, an
// object member name included, holds any supplied secret. Text that is not
// JSON, such as a table, is read up to its first fault.
func (inv *invocation) jsonHoldsSecret(text []byte) bool {
	if len(inv.secrets) == 0 {
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(text))
	dec.UseNumber()
	for {
		tok, err := dec.Token()
		if err != nil {
			return false
		}
		if s, ok := tok.(string); ok && inv.holdsSecret([]byte(s)) {
			return true
		}
	}
}

func (inv *invocation) rootCommand() *cobra.Command {
	root := &cobra.Command{
		Use:   "cvert",
		Short: "Command-line client of the CVErt Ops REST API",
		Long: "cvert calls the CVErt Ops REST API with an API key.\n\n" +
			"Configuration:\n" +
			"  CVERT_URL           server base URL, such as https://cvert.example.internal (or --url)\n" +
			"  CVERT_API_KEY       the API key; or CVERT_API_KEY_FILE, naming a file that holds it (exactly one)\n" +
			"  CVERT_CA_FILE       optional PEM file of extra trusted CA certificates\n" +
			"  CVERT_WEB_URL       optional web UI base URL for the links in cvert mcp's results (default: the server URL)\n\n" +
			"Exit codes:\n" + exitCodeHelp(),
		Version:           buildVersion(),
		SilenceErrors:     true,
		SilenceUsage:      true,
		PersistentPreRunE: inv.checkCommonFlags,
	}
	root.SetVersionTemplate("cvert {{.Version}}\n")
	root.CompletionOptions.DisableDefaultCmd = true
	root.SetFlagErrorFunc(func(_ *cobra.Command, err error) error { return &usageError{msg: err.Error()} })
	pf := root.PersistentFlags()
	pf.StringVar(&inv.url, "url", "", "server base URL, such as https://cvert.example.internal (default $CVERT_URL)")
	pf.StringVarP(&inv.output, "output", "o", outputJSON, "output format: json or table")
	pf.DurationVar(&inv.maxWait, "max-wait", defaultMaxWait, "longest total wait on refusals (rate limits, busy checks, busy dry-runs); 0 allows only zero-second waits; pacing waits are separate")
	root.AddCommand(inv.whoamiCommand(), inv.cvesCommand(), inv.checkCommand(), inv.eventsCommand(), inv.watchlistsCommand(),
		inv.rulesCommand(), inv.mcpCommand())
	return root
}

// checkCommonFlags refuses values of the root's flags that no command accepts.
func (inv *invocation) checkCommonFlags(cmd *cobra.Command, _ []string) error {
	if cmd.Flags().Changed("url") && inv.url == "" {
		return inv.fail(&usageError{msg: "--url is empty: give the server's base URL, or leave the flag out to use CVERT_URL"}, false)
	}
	if inv.output != outputJSON && inv.output != outputTable {
		return inv.fail(&usageError{msg: fmt.Sprintf("--output must be %s or %s, not %q", outputJSON, outputTable, inv.output)}, false)
	}
	if inv.maxWait < 0 {
		return inv.fail(&usageError{msg: "--max-wait must not be negative"}, false)
	}
	return nil
}

// api returns the client and the execution of this command, building them on
// first use. Its error is a *configError: nothing has been sent.
func (inv *invocation) api() (*apiclient.Client, *apiclient.Execution, error) {
	if inv.client != nil {
		return inv.client, inv.exec, nil
	}
	cfg, err := inv.clientConfig()
	if err != nil {
		return nil, nil, err
	}
	client, err := apiclient.New(cfg)
	if err != nil {
		return nil, nil, &configError{err: err}
	}
	inv.client = client
	policy := apiclient.CLIPolicy(inv.maxWait)
	policy.OrgPacer = inv.pacer
	policy.Clock = inv.clock
	inv.exec = apiclient.NewExecution(context.Background(), policy)
	return inv.client, inv.exec, nil
}

// fail reports err on stderr and returns the exit code it maps to. lookup is
// true for a single-resource lookup, whose 404 means not found.
func (inv *invocation) fail(err error, lookup bool) error {
	inv.reportError(err)
	return exitCodeError(exitCodeFor(err, lookup))
}
