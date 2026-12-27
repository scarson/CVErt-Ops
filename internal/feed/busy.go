// ABOUTME: Repeats a feed request while its source answers that it is busy or that the rate limit is reached.
// ABOUTME: Waits as long as the source asks, within a bound; a longer wait is left to the feed's next run.
package feed

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"time"
)

const (
	// maxBusyWait bounds the waits for one request together. A page must end inside the
	// time that the ingest handler keeps free for it, and other feeds wait for the run.
	maxBusyWait = 2 * time.Minute

	// timeToStore is how much of a job must be left after a wait, so that what the page
	// already holds is stored before the job ends.
	timeToStore = time.Minute

	// minBusyWait is the shortest wait before a request is repeated.
	minBusyWait = time.Second

	// maxRetryAfter bounds what BusyError.RetryAfter reports.
	maxRetryAfter = 24 * time.Hour
)

// busyWaits are the waits before each repetition when the source names none. NVD and
// others count requests over the last 30 seconds or minute.
var busyWaits = [...]time.Duration{10 * time.Second, 30 * time.Second, time.Minute}

// PageBudget is how long an adapter that sends one request for each record goes on adding
// records to a page that has some. The ingest handler starts a page only with three
// minutes of the job left (ingest.pageReserve), and the page must still be stored in them.
const PageBudget = 90 * time.Second

// BusyError reports a source that kept answering that it is busy, or that asked for a
// longer wait than a run can make.
type BusyError struct {
	StatusCode int
	// RetryAfter is how long the source asks to be left alone, zero when it does not say.
	RetryAfter time.Duration
}

func (e *BusyError) Error() string {
	if e.RetryAfter == 0 {
		return fmt.Sprintf("the source is busy: HTTP %d", e.StatusCode)
	}
	return fmt.Sprintf("the source is busy: HTTP %d, and asks for no request for %s", e.StatusCode, e.RetryAfter.Round(time.Second))
}

// Do sends a GET request of a feed adapter. While the source answers that it is busy (see
// isBusy), Do waits and sends the request again, up to len(busyWaits) times and for
// maxBusyWait in all. It then returns a *BusyError, as it does at once when the source asks
// for more time than that, or when the context's deadline is too near. Any other response
// is returned as it is.
func Do(client *http.Client, req *http.Request) (*http.Response, error) {
	ctx := req.Context()
	var waited time.Duration
	for repeated := 0; ; repeated++ {
		resp, err := client.Do(req) //nolint:gosec // G704: each adapter builds its URLs from its own constants, its configuration or an index checked against it
		if err != nil || !isBusy(resp) {
			return resp, err
		}
		DrainAndClose(resp.Body)

		busy := &BusyError{StatusCode: resp.StatusCode, RetryAfter: retryAfter(resp.Header)}
		if repeated == len(busyWaits) {
			return nil, busy
		}
		wait := busy.RetryAfter
		if wait == 0 {
			wait = busyWaits[repeated]
		}
		deadline, hasDeadline := ctx.Deadline()
		if waited+wait > maxBusyWait || (hasDeadline && time.Until(deadline) < wait+timeToStore) {
			return nil, busy
		}
		slog.WarnContext(ctx, "feed source is busy, waiting", "host", req.URL.Host, "status", resp.StatusCode, "wait", wait)
		if err := sleep(ctx, wait); err != nil {
			return nil, err
		}
		waited += wait
	}
}

func sleep(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// isBusy reports whether a response says that the same request can succeed later. GitHub
// answers 403 or 429 over its rate limit; the headers tell that 403 from a refusal.
func isBusy(resp *http.Response) bool {
	switch resp.StatusCode {
	case http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	case http.StatusForbidden:
		return retryAfter(resp.Header) > 0
	}
	return false
}

// retryAfter returns how long the headers ask to wait, from minBusyWait to maxRetryAfter,
// or zero when they do not say. X-RateLimit-Reset is GitHub's: the time, in seconds since
// 1970, at which a limit with nothing remaining starts again.
func retryAfter(h http.Header) time.Duration {
	value := h.Get("Retry-After")
	if seconds, err := strconv.ParseUint(value, 10, 63); err == nil {
		return max(time.Duration(min(seconds, uint64(maxRetryAfter/time.Second)))*time.Second, minBusyWait) //nolint:gosec // G115: at most a day
	}
	until, err := http.ParseTime(value)
	if err != nil {
		reset, err := strconv.ParseInt(h.Get("X-RateLimit-Reset"), 10, 64)
		if err != nil || h.Get("X-RateLimit-Remaining") != "0" {
			return 0
		}
		until = time.Unix(reset, 0)
	}
	return min(max(time.Until(until), minBusyWait), maxRetryAfter)
}
