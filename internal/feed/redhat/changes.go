// ABOUTME: Reads Red Hat's changes.csv, which lists every CVE's VEX file with the time it last changed.
// ABOUTME: The list says which CVEs to fetch again; the Security Data API has no filter on modification time.
package redhat

import (
	"bufio"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"time"

	"github.com/scarson/cvert-ops/internal/feed"
)

const (
	// changesURL lists one `"2026/cve-2026-3909.json","2026-12-22T14:42:09+00:00"`
	// row per VEX file, each path once, newest first, with no header row. Red Hat
	// rewrites it several times an hour.
	changesURL = "https://security.access.redhat.com/data/csaf/v2/vex/changes.csv"

	// maxChangesSize bounds changes.csv, which was 4.5 MB with 83,116 rows on
	// 2026-12-22. A longer file fails the run: read in part, it would hide changes.
	maxChangesSize = 32 << 20 // 32 MB

	// maxChangesLine bounds one row, which is under 60 bytes.
	maxChangesLine = 1024

	// changesOverlap is how far before the newest change each pass over
	// changes.csv starts. A CVE's VEX file can change hours before the Security Data
	// API shows the change, so a CVE fetched soon after its change is fetched
	// again by later passes. It also covers rows added late with an earlier time.
	changesOverlap = 48 * time.Hour
)

// changesRow matches one row of changes.csv: the CVE number, then the time.
var changesRow = regexp.MustCompile(`^"?\d{4}/cve-(\d{4}-\d{4,})\.json"?,"?([^",]+)"?$`)

// change is one row of changes.csv: a CVE and when its VEX file last changed.
type change struct {
	at    time.Time
	cveID string
}

// compare orders changes by time, then CVE ID, since several share a time.
func (c change) compare(other change) int {
	return cmp.Or(c.at.Compare(other.at), cmp.Compare(c.cveID, other.cveID))
}

// changeList is one download of changes.csv.
type changeList struct {
	changes []change // in compare order
	// servedAt is the response's Date header, zero when absent.
	servedAt time.Time
}

// parseChanges reads changes.csv one row at a time and returns its rows in
// compare order. Any row that does not name a CVE's VEX file and a time fails
// the parse, and so does a file with no rows or more than maxSize bytes: a
// change passed over here is not looked for again.
func parseChanges(r io.Reader, maxSize int64) ([]change, error) {
	// The reader returns an error, not a clean end, at the size limit.
	sc := bufio.NewScanner(http.MaxBytesReader(nil, io.NopCloser(r), maxSize))
	sc.Buffer(nil, maxChangesLine)
	var changes []change
	for sc.Scan() {
		var at time.Time
		m := changesRow.FindSubmatch(sc.Bytes())
		if m != nil {
			at = feed.ParseTime(string(m[2]))
		}
		if at.IsZero() {
			// A read that failed ends in a partial row; report the read's error.
			err := cmp.Or(sc.Err(), errMalformedRow)
			return nil, fmt.Errorf("redhat: parse changes.csv: row %d: %w: %q", len(changes)+1, err, feed.CutForLog(sc.Text()))
		}
		changes = append(changes, change{at: at, cveID: "CVE-" + string(m[1])})
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("redhat: parse changes.csv: row %d: %w", len(changes)+1, err)
	}
	if len(changes) == 0 {
		return nil, errors.New("redhat: parse changes.csv: no rows")
	}
	slices.SortFunc(changes, change.compare)
	return changes, nil
}

var errMalformedRow = errors.New("not a CVE's VEX file and a time")

// after returns the changes that come after position.
func (l *changeList) after(position change) []change {
	i := sort.Search(len(l.changes), func(i int) bool { return l.changes[i].compare(position) > 0 })
	return l.changes[i:]
}

// nextPass returns where the pass after one over l starts: changesOverlap
// before the newest change. A row dated after the server's own clock does not
// move it, or every change before that date would be passed over.
func (l *changeList) nextPass() time.Time {
	newest := l.changes[len(l.changes)-1].at
	if !l.servedAt.IsZero() && newest.After(l.servedAt) {
		newest = l.servedAt
	}
	return newest.Add(-changesOverlap)
}

// fetchChanges downloads and parses changes.csv.
func (a *Adapter) fetchChanges(ctx context.Context) (*changeList, error) {
	if err := a.rateLimiter.Wait(ctx); err != nil {
		return nil, fmt.Errorf("redhat: rate limit: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, changesURL, nil)
	if err != nil {
		return nil, fmt.Errorf("redhat: build changes.csv request: %w", err)
	}
	req.Header.Set("Accept", "text/csv")

	resp, err := a.client.Do(req) //nolint:gosec // G704: constant URL
	if err != nil {
		return nil, fmt.Errorf("redhat: fetch changes.csv: %w", err)
	}
	defer resp.Body.Close() //nolint:errcheck

	if resp.StatusCode != http.StatusOK {
		io.Copy(io.Discard, resp.Body) //nolint:errcheck,gosec // drain for connection reuse
		return nil, fmt.Errorf("redhat: changes.csv HTTP %d", resp.StatusCode)
	}
	changes, err := parseChanges(resp.Body, maxChangesSize)
	if err != nil {
		return nil, err
	}
	list := &changeList{changes: changes}
	if servedAt, err := http.ParseTime(resp.Header.Get("Date")); err == nil {
		list.servedAt = servedAt.UTC()
	}
	return list, nil
}
