// ABOUTME: cvert mcp: serves the MCP tools over standard input and output to one agent host, with the key from the
// ABOUTME: environment. Startup is classified by the whoami answer; once serving, stdout carries only MCP messages.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/scarson/cvert-ops/internal/apiclient"
	"github.com/scarson/cvert-ops/internal/mcpserver"
)

// mcpCommandName is the name of the command that an agent host starts.
const mcpCommandName = "mcp"

// stderrCloseWait bounds how long a session that has ended waits for its last records to be
// written to a standard error that nobody reads.
const stderrCloseWait = time.Second

// mcpSession is a cvert mcp whose configuration is accepted, ready to serve.
type mcpSession struct {
	client  *apiclient.Client
	catalog *mcpserver.Catalog
	// stderr receives the catalog's log records and the session's diagnostics.
	stderr *sessionStderr
}

func (inv *invocation) mcpCommand() *cobra.Command {
	var writeTools []string
	cmd := &cobra.Command{
		Use:   mcpCommandName,
		Short: "Serve the MCP tools to an agent host over standard input and output",
		Long: "mcp is an MCP server for one agent host, which starts it as a child process and speaks MCP over its\n" +
			"standard input and output. Its tools call the API with the configured key, one request at a time. The\n" +
			"tools offered are those the key may use, read once from whoami; a write tool is offered only when\n" +
			"--enable-write-tool names it. Log records and diagnostics go to standard error.\n\n" +
			"It exits 0 when its input ends with every call answered, and 1 when the session ends in another way. A key\n" +
			"refused at startup exits 4 or 5, and another 4xx answer 8. When the server cannot be reached at startup,\n" +
			"or answers 429 or 5xx, it keeps serving, with no tools, and asks again on each request for the tool list\n" +
			"and each tool call. --output and --max-wait do not apply and are refused.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			for _, name := range []string{"output", "max-wait"} {
				if cmd.Flags().Changed(name) {
					return inv.fail(&usageError{msg: "--" + name + " does not apply to mcp"}, false)
				}
			}
			session, err := inv.newMCPSession(writeTools)
			if err != nil {
				return inv.fail(err, false)
			}
			inv.session = session
			return nil
		},
	}
	cmd.Flags().StringArrayVar(&writeTools, "enable-write-tool", nil,
		"offer this write tool, "+mcpserver.ToolAddWatchlistItem+" or "+mcpserver.ToolRemoveWatchlistItem+", to a key that may use it; repeat for each")
	return cmd
}

// newMCPSession builds the client and the tool catalog. Its error is a usage or configuration
// error: nothing has been sent.
func (inv *invocation) newMCPSession(writeTools []string) (*mcpSession, error) {
	cfg, err := inv.clientConfig()
	if err != nil {
		return nil, err
	}
	client, err := apiclient.New(cfg)
	if err != nil {
		return nil, &configError{err: err}
	}
	webBase, err := webBaseURL(inv.env["CVERT_WEB_URL"], cfg.URL, client)
	if err != nil {
		return nil, err
	}
	stderr := newSessionStderr(func(record []byte) bool { return inv.holdsSecret(record) || inv.jsonHoldsSecret(record) })
	catalog, err := mcpserver.NewCatalog(mcpserver.Deployment{
		WriteTools: writeTools,
		WebBaseURL: webBase,
		Version:    buildVersion(),
		Logger:     slog.New(slog.NewJSONHandler(stderr, nil)),
	})
	if err != nil {
		// The catalog's error quotes the refused name, which can be a key pasted by mistake.
		return nil, &usageError{msg: "--enable-write-tool names something that is not a write tool: the write tools are " +
			mcpserver.ToolAddWatchlistItem + " and " + mcpserver.ToolRemoveWatchlistItem}
	}
	return &mcpSession{client: client, catalog: catalog, stderr: stderr}, nil
}

// webBaseURL returns the base of the web UI's links, without a trailing slash: webURL, the
// CVERT_WEB_URL setting, or, when that is empty, serverURL without a trailing /api/v1. It must be
// an absolute HTTP or HTTPS URL with no userinfo, query or fragment, and must not hold client's
// key, also when percent-encoded. Its error is a *configError that never repeats the URL.
func webBaseURL(webURL, serverURL string, client *apiclient.Client) (string, error) {
	base := webURL
	if base == "" {
		base = strings.TrimSuffix(strings.TrimRight(serverURL, "/"), "/api/v1")
	}
	base = strings.TrimRight(base, "/")
	u, err := url.Parse(base)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil || strings.ContainsAny(base, "?#") {
		return "", &configError{err: errors.New("CVERT_WEB_URL must be an absolute http or https URL without userinfo, query string or fragment")}
	}
	if client.ContainsKey(base) || client.ContainsKey(u.Path) || client.ContainsKey(u.Host) {
		return "", &configError{err: errors.New("the web UI base URL (CVERT_WEB_URL, or the server URL when that is not set) holds the API key")}
	}
	return base, nil
}

// serve runs the session on the process's streams until it ends, and returns the exit code. ctx
// ends when the process is told to stop. Only the MCP server writes stdout.
func (s *mcpSession) serve(ctx context.Context, stdin io.Reader, stdout, stderr io.Writer) int {
	s.stderr.start(stderr)
	code, message := s.serveStreams(ctx, stdin, stdout)
	s.stderr.close(diagnostic(message), stderrCloseWait)
	return code
}

// serveStreams looks up the key's identity and serves stdin and stdout until the session ends. It
// returns the exit code and the session's last diagnostic, empty when there is none.
func (s *mcpSession) serveStreams(ctx context.Context, stdin io.Reader, stdout io.Writer) (code int, message string) {
	server := mcpserver.NewStdioServer(mcpserver.StdioConfig{Catalog: s.catalog, Client: s.client, Stdin: stdin, Stdout: stdout})
	id, err := server.LookupIdentity(ctx)
	startup := classifyStartup(ctx, err)
	if !startup.serve {
		return startup.code, startup.message
	}
	identity := &id
	if err != nil {
		identity = nil
		_, _ = io.WriteString(s.stderr, diagnostic(startup.message))
	}
	return sessionEnd(ctx, server.Serve(ctx, identity))
}

// diagnostic is the line that says message on standard error, or "" when message is empty.
func diagnostic(message string) string {
	if message == "" {
		return ""
	}
	return "cvert: mcp: " + message + "\n"
}

// stoppedBySignal is the diagnostic of a process told to stop before its input ended.
const stoppedBySignal = "stopped by a signal before the input ended"

// unansweredWrite follows every diagnostic of a session that did not end cleanly.
const unansweredWrite = ". A write call that got no answer may have taken effect: list the watchlist's items before repeating it"

// startupOutcome is what the process does after its startup identity lookup: serve, or exit with
// code. message is its diagnostic, empty when the identity was established.
type startupOutcome struct {
	serve   bool
	code    int
	message string
}

// classifyStartup decides what follows the startup identity lookup that ended with err. A process
// told to stop ends, whatever was received. An outage (no answer, a 429, a 5xx, or a 200 whose
// body could not be read) keeps the process serving with no tools. Any other answer ends it: the
// HTTP status decides, also when the client could not read the body or refused it for its size.
// Every message is fixed text and the status; none repeats the server's or the network's text.
func classifyStartup(ctx context.Context, err error) startupOutcome {
	if ctx.Err() != nil {
		return startupOutcome{code: exitFailure, message: stoppedBySignal}
	}
	if err == nil {
		return startupOutcome{serve: true}
	}
	outage := func(cause string) startupOutcome {
		return startupOutcome{serve: true, message: "whoami failed: " + cause +
			"; serving no tools until a later whoami succeeds (each request for the tool list and each tool call asks again)"}
	}
	incompatible := func(cause string) startupOutcome {
		return startupOutcome{code: exitFailure, message: cause + "; check the server URL and the key, and compare the versions of cvert and the server"}
	}
	status := 0
	switch e := err.(type) {
	case *apiclient.Problem:
		status = e.Status
	case *apiclient.BodyTooLargeError:
		status = e.Status
	case *apiclient.TransportError:
		if !e.ResponseReceived {
			if fault := apiclient.CertificateFault(e); fault != "" {
				return outage("no answer from the server: " + fault + "; run cvert whoami to see the details")
			}
			return outage("no answer from the server (network error)")
		}
		if e.Status == http.StatusOK {
			return outage("the answer could not be read to its end")
		}
		status = e.Status
	case *apiclient.RedirectError:
		status = e.Status
	case *mcpserver.IdentityError:
		return incompatible(strings.TrimPrefix(e.Error(), "mcpserver: "))
	case *apiclient.AttemptRefusedError:
		if isContextEnd(e.Err) {
			return outage(noAnswerInTime)
		}
	default:
		if isContextEnd(err) {
			return outage(noAnswerInTime)
		}
	}
	switch {
	case status == http.StatusUnauthorized:
		return startupOutcome{code: exitAuthentication,
			message: "authentication failed (HTTP 401): the key is unknown, revoked or expired, or its creator is disabled"}
	case status == http.StatusForbidden && apiclient.IsOrgSuspended(err):
		return startupOutcome{code: exitPermission, message: "the key's organization is suspended (HTTP 403)"}
	case status == http.StatusForbidden:
		return startupOutcome{code: exitPermission, message: "permission denied (HTTP 403): run cvert whoami to see the server's reason"}
	case status == http.StatusTooManyRequests, status >= 500 && status <= 599:
		return outage(fmt.Sprintf("the server answered HTTP %d", status))
	case status >= 400 && status <= 499:
		return startupOutcome{code: exitRejected, message: fmt.Sprintf("the server rejected whoami (HTTP %d); check the server URL", status)}
	case status >= 300 && status <= 399:
		return incompatible(fmt.Sprintf("the server answered whoami with a redirect (HTTP %d), which cvert does not follow", status))
	default:
		return incompatible("the answer to whoami is not one this version of cvert can use")
	}
}

// noAnswerInTime is the cause of a startup lookup that its own deadline ended.
var noAnswerInTime = fmt.Sprintf("no answer within %v", mcpserver.StartupLookupTimeout)

func isContextEnd(err error) bool {
	return errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled)
}

// sessionEnd returns the exit code and the diagnostic of a session that Serve ended with err. The
// failure of a stream, or of the tools' registration, is named first; then ctx's end, which Serve
// can report as an undelivered message or as ctx's error alike.
func sessionEnd(ctx context.Context, err error) (code int, message string) {
	if err == nil {
		return exitOK, ""
	}
	for _, known := range []error{mcpserver.ErrOutputHeldKey, mcpserver.ErrOutputFailed, mcpserver.ErrMalformedInput,
		mcpserver.ErrInputFailed, mcpserver.ErrRegistrationFailed} {
		if errors.Is(err, known) {
			return exitFailure, known.Error() + unansweredWrite
		}
	}
	switch {
	case ctx.Err() != nil:
		return exitFailure, stoppedBySignal + unansweredWrite
	case errors.Is(err, mcpserver.ErrOutputUndelivered):
		return exitFailure, mcpserver.ErrOutputUndelivered.Error() + unansweredWrite
	default:
		return exitFailure, mcpserver.ErrSessionFailed.Error() + unansweredWrite
	}
}
