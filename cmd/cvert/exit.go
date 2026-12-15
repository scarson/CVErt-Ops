// ABOUTME: cvert's exit codes, in one table, and the mapping from an error to its code.
// ABOUTME: Errors are classified by their own top-level type and a problem's status and type, never by message text.
package main

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/scarson/cvert-ops/internal/apiclient"
)

// The exit codes. Scripts decide on these; the JSON output and these codes
// carry no compatibility promise until a release says otherwise.
const (
	exitOK             = 0
	exitFailure        = 1
	exitUsage          = 2
	exitNotFound       = 3
	exitAuthentication = 4
	exitPermission     = 5
	exitRateLimited    = 6
	exitServerError    = 7
	exitRejected       = 8
	exitPartial        = 9
	exitRuleInvalid    = 10
	exitPriorityTier   = 11
)

// exitCodes lists every exit code with its meaning, as --help shows them.
var exitCodes = []struct {
	code    int
	meaning string
}{
	{exitOK, "success, including a search that found nothing"},
	{exitFailure, "unexpected failure: network error, an answer the client cannot decode or that is too large, a redirect"},
	{exitUsage, "usage, configuration or input error; nothing was sent"},
	{exitNotFound, "not found: a single-resource lookup got 404"},
	{exitAuthentication, "authentication failed (401): the key is unknown, revoked or expired, or its creator is disabled"},
	{exitPermission, "permission denied (403), including a suspended organization"},
	{exitRateLimited, "rate limited, check busy or dry-run busy, and the client stopped retrying: --max-wait, the attempt count, or a rate limit with no usable Retry-After"},
	{exitServerError, "server error (another 5xx)"},
	{exitRejected, "request rejected (another 4xx)"},
	{exitPartial, "check: some items were left unanswered; the merged output is printed"},
	{exitRuleInvalid, "rules validate: the rule is invalid; the validation listing its errors is printed"},
	{exitPriorityTier, "check --fail-on: an answered item's priority is that tier or higher"},
}

// exitCodeHelp renders exitCodes for --help.
func exitCodeHelp() string {
	var b strings.Builder
	for _, c := range exitCodes {
		fmt.Fprintf(&b, "%3d  %s\n", c.code, c.meaning)
	}
	return b.String()
}

// usageError is a flag, argument or input the command refuses before sending
// anything.
type usageError struct{ msg string }

func (e *usageError) Error() string { return e.msg }

// exitCodeFor maps the error a command stopped on to its exit code. lookup is
// true for a single-resource lookup (cves get, sources, fix-status), whose 404
// means not found. The top-level error is classified by its own type: a
// problem found inside a transport error or a refused attempt is not read as
// that problem.
func exitCodeFor(err error, lookup bool) int {
	switch e := err.(type) {
	case nil:
		return exitOK
	case *usageError, *configError, *apiclient.InputError:
		return exitUsage
	case *apiclient.Problem:
		return problemExitCode(e, lookup)
	default:
		// The wrapper's client errors (*TransportError, *BodyTooLargeError,
		// *RedirectError, *DecodeError, *AttemptRefusedError), a bare
		// context.Canceled or context.DeadlineExceeded, and anything else.
		return exitFailure
	}
}

// problemExitCode maps an API error response by its status and problem type.
func problemExitCode(p *apiclient.Problem, lookup bool) int {
	switch {
	case p.Status == http.StatusNotFound && lookup:
		return exitNotFound
	case p.Status == http.StatusUnauthorized:
		return exitAuthentication
	case p.Status == http.StatusForbidden:
		return exitPermission
	case p.Status == http.StatusTooManyRequests && p.Type == apiclient.ProblemTypeRateLimited:
		return exitRateLimited
	case p.Status == http.StatusServiceUnavailable && p.Type == apiclient.ProblemTypeCheckBusy &&
		p.Operation == apiclient.OpCheckComponents:
		return exitRateLimited
	case p.Status == http.StatusServiceUnavailable && p.Type == apiclient.ProblemTypeDryRunBusy &&
		(p.Operation == apiclient.OpDryRunAlertRule || p.Operation == apiclient.OpDryRunUnsavedAlertRule):
		return exitRateLimited
	case p.Status >= 500 && p.Status <= 599:
		return exitServerError
	case p.Status >= 400 && p.Status <= 499:
		return exitRejected
	default:
		// A status outside the two classes is unclassified.
		return exitFailure
	}
}
