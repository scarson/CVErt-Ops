// ABOUTME: Table-driven test of the exit-code mapping: one row per outcome the commands can reach,
// ABOUTME: classified by the top-level error's own type, the problem's status and type, never by message text.
package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/scarson/cvert-ops/internal/apiclient"
	"github.com/scarson/cvert-ops/internal/apiclient/gen"
)

func problem(op apiclient.Operation, status int, typ string) *apiclient.Problem {
	return &apiclient.Problem{Operation: op, Status: status, Type: typ, Title: "title"}
}

func TestExitCodeForError(t *testing.T) {
	rateLimited := problem(apiclient.OpCheckComponents, 429, apiclient.ProblemTypeRateLimited)
	cases := []struct {
		name   string
		err    error
		lookup bool
		want   int
	}{
		{"no error", nil, false, exitOK},
		{"transport failure", &apiclient.TransportError{Operation: apiclient.OpWhoami, Err: errors.New("connection refused")}, false, exitFailure},
		{"body too large", &apiclient.BodyTooLargeError{Operation: apiclient.OpGetCVE, Status: 200, Limit: 1}, true, exitFailure},
		{"redirect", &apiclient.RedirectError{Operation: apiclient.OpGetCVE, Status: 302}, true, exitFailure},
		{"undecodable answer", &apiclient.DecodeError{Operation: apiclient.OpWhoami, Status: 200, Err: errors.New("bad")}, false, exitFailure},
		{"bare cancellation", context.Canceled, false, exitFailure},
		{"bare deadline", context.DeadlineExceeded, false, exitFailure},
		{"refused attempt", &apiclient.AttemptRefusedError{Operation: apiclient.OpWhoami, Err: rateLimited}, false, exitFailure},
		{"transport failure wrapping a problem", &apiclient.TransportError{Operation: apiclient.OpWhoami, Err: rateLimited}, false, exitFailure},
		{"constructor failure", &configError{err: errors.New("apiclient: the API key is malformed")}, false, exitUsage},
		{"input refused by the client", &apiclient.InputError{Operation: apiclient.OpCheckComponents, Field: "items", Reason: "is empty"}, false, exitUsage},
		{"usage error", &usageError{msg: "bad flag"}, false, exitUsage},
		{"404 on a lookup", problem(apiclient.OpGetCVE, 404, ""), true, exitNotFound},
		{"404 elsewhere", problem(apiclient.OpListCVEs, 404, ""), false, exitRejected},
		{"401", problem(apiclient.OpWhoami, 401, ""), false, exitAuthentication},
		{"403", problem(apiclient.OpCheckComponents, 403, apiclient.ProblemTypeKeyScope), false, exitPermission},
		{"403 org suspended", problem(apiclient.OpWhoami, 403, apiclient.ProblemTypeOrgSuspended), false, exitPermission},
		{"429 rate_limited", rateLimited, false, exitRateLimited},
		{"429 rate_limited on a lookup", problem(apiclient.OpGetCVE, 429, apiclient.ProblemTypeRateLimited), true, exitRateLimited},
		{"503 check_busy on the check", problem(apiclient.OpCheckComponents, 503, apiclient.ProblemTypeCheckBusy), false, exitRateLimited},
		{"503 check_busy elsewhere", problem(apiclient.OpWhoami, 503, apiclient.ProblemTypeCheckBusy), false, exitServerError},
		{"503 check_time_limit", problem(apiclient.OpCheckComponents, 503, apiclient.ProblemTypeCheckTimeLimit), false, exitServerError},
		{"503 dry_run_busy on a saved rule's dry-run", problem(apiclient.OpDryRunAlertRule, 503, apiclient.ProblemTypeDryRunBusy), false, exitRateLimited},
		{"503 dry_run_busy on an unsaved rule's dry-run", problem(apiclient.OpDryRunUnsavedAlertRule, 503, apiclient.ProblemTypeDryRunBusy), false, exitRateLimited},
		{"503 dry_run_busy on the check", problem(apiclient.OpCheckComponents, 503, apiclient.ProblemTypeDryRunBusy), false, exitServerError},
		{"503 dry_run_busy on a validation", problem(apiclient.OpValidateAlertRule, 503, apiclient.ProblemTypeDryRunBusy), false, exitServerError},
		{"503 check_busy on a dry-run", problem(apiclient.OpDryRunAlertRule, 503, apiclient.ProblemTypeCheckBusy), false, exitServerError},
		{"503 dry_run_time_limit", problem(apiclient.OpDryRunUnsavedAlertRule, 503, apiclient.ProblemTypeDryRunTimeLimit), false, exitServerError},
		{"503 of an unfamiliar type on a dry-run", problem(apiclient.OpDryRunAlertRule, 503, "urn:cvert:error:something_else"), false, exitServerError},
		{"503 with no type on a dry-run", problem(apiclient.OpDryRunAlertRule, 503, ""), false, exitServerError},
		{"404 on a saved rule's dry-run", problem(apiclient.OpDryRunAlertRule, 404, ""), false, exitRejected},
		{"422 on an unsaved rule's dry-run", problem(apiclient.OpDryRunUnsavedAlertRule, 422, ""), false, exitRejected},
		{"500", problem(apiclient.OpListCVEs, 500, ""), false, exitServerError},
		{"503 with no type", problem(apiclient.OpCheckComponents, 503, ""), false, exitServerError},
		{"400", problem(apiclient.OpListCVEs, 400, apiclient.ProblemTypeInvalidCursor), false, exitRejected},
		{"422", problem(apiclient.OpListCVEs, 422, ""), false, exitRejected},
		{"429 without the rate_limited type", problem(apiclient.OpListCVEs, 429, ""), false, exitRejected},
		{"a problem status above 599", problem(apiclient.OpListCVEs, 600, ""), false, exitFailure},
		{"a problem status below 400", problem(apiclient.OpListCVEs, 399, ""), false, exitFailure},
		{"an error of another kind", fmt.Errorf("something else"), false, exitFailure},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := exitCodeFor(tc.err, tc.lookup); got != tc.want {
				t.Errorf("exitCodeFor(%v, lookup %v) = %d, want %d", tc.err, tc.lookup, got, tc.want)
			}
		})
	}
}

// TestCheckExitCode covers the rows of the mapping that only a check run
// reaches: a refused answer, unanswered items, and --fail-on.
func TestCheckExitCode(t *testing.T) {
	priority := func(p string) *gen.CheckItemResultPriority { v := gen.CheckItemResultPriority(p); return &v }
	result := func(index int64, status gen.CheckItemResultStatus, p *gen.CheckItemResultPriority) gen.CheckItemResult {
		return gen.CheckItemResult{Index: index, Status: status, Priority: p}
	}
	affected, clean := gen.CheckItemResultStatusAffected, gen.CheckItemResultStatusNoAdvisoryFound
	kevRun := &apiclient.CheckRun{Results: []gen.CheckItemResult{result(0, affected, priority("kev"))}}
	unanswered := &apiclient.CheckRun{
		Results:    []gen.CheckItemResult{result(1, affected, priority("kev"))},
		Unanswered: []apiclient.UnansweredItem{{Index: 0, Cause: &apiclient.InputError{Operation: apiclient.OpCheckComponents, Field: "items[0]", Reason: "is too large"}}},
	}
	cases := []struct {
		name   string
		run    *apiclient.CheckRun
		stop   error
		failOn string
		want   int
	}{
		{"a refused answer", kevRun, &apiclient.DecodeError{Operation: apiclient.OpCheckComponents, Status: 200, Err: fmt.Errorf("bad")}, "kev", exitFailure},
		{"a stopping 401", unanswered, problem(apiclient.OpCheckComponents, 401, ""), "kev", exitAuthentication},
		{"a stopping rate limit", unanswered, problem(apiclient.OpCheckComponents, 429, apiclient.ProblemTypeRateLimited), "kev", exitRateLimited},
		{"a stopping busy check", unanswered, problem(apiclient.OpCheckComponents, 503, apiclient.ProblemTypeCheckBusy), "", exitRateLimited},
		{"a stopping time limit", unanswered, problem(apiclient.OpCheckComponents, 503, apiclient.ProblemTypeCheckTimeLimit), "", exitServerError},
		{"unanswered items before --fail-on", unanswered, nil, "kev", exitPartial},
		{"unanswered items alone", unanswered, nil, "", exitPartial},
		{"a tier reached", kevRun, nil, "kev", exitPriorityTier},
		{"a tier reached on incomplete data", &apiclient.CheckRun{DataComplete: false,
			Results: []gen.CheckItemResult{{Index: 0, Status: affected, Priority: priority("kev_ransomware"), DataComplete: false}}}, nil, "epss_high", exitPriorityTier},
		{"a tier not reached", kevRun, nil, "kev_ransomware", exitOK},
		{"an unknown priority", &apiclient.CheckRun{Results: []gen.CheckItemResult{result(0, clean, nil), result(1, affected, priority("zzz"))}}, nil, "kev", exitFailure},
		{"affected with no priority", &apiclient.CheckRun{Results: []gen.CheckItemResult{result(0, affected, nil)}}, nil, "kev", exitFailure},
		{"an unknown status with no priority", &apiclient.CheckRun{Results: []gen.CheckItemResult{result(0, clean, nil), result(1, "zzz_status", nil)}}, nil, "kev", exitFailure},
		{"an unknown status with no priority, a tier reached", &apiclient.CheckRun{Results: []gen.CheckItemResult{result(0, "zzz_status", nil), result(1, affected, priority("kev"))}}, nil, "kev", exitPriorityTier},
		{"an unknown status without --fail-on", &apiclient.CheckRun{Results: []gen.CheckItemResult{result(0, "zzz_status", nil)}}, nil, "", exitOK},
		{"no --fail-on", &apiclient.CheckRun{Results: []gen.CheckItemResult{result(0, affected, priority("zzz"))}}, nil, "", exitOK},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got, _ := checkExitCode(tc.run, tc.stop, tc.failOn); got != tc.want {
				t.Errorf("checkExitCode = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestExitCodesAreListedInHelp(t *testing.T) {
	res := runWith(t, "", nil, "", "--help")
	if res.code != exitOK {
		t.Fatalf("--help: exit %d", res.code)
	}
	for _, c := range exitCodes {
		if want := fmt.Sprintf("%3d  %s", c.code, c.meaning); !strings.Contains(res.stdout, want) {
			t.Errorf("--help does not list %q", want)
		}
	}
}
