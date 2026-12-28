// ABOUTME: OSV cursor and paging: a backfill over the ecosystem archives, and incremental runs that read modified_id.csv
// ABOUTME: and fetch only the advisories changed since the cursor, one by one and rate-limited.
package osv

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/scarson/cvert-ops/internal/ecosystem"
	"github.com/scarson/cvert-ops/internal/feed"
)

// rescanWindow is how far before a pass's Snapshot the next pass starts.
// modified_id.csv is exported separately from the advisories it lists and from
// the archives, so an advisory can appear in it after one with a later time. The
// window re-reads the last hour of changes instead of risking a miss, as the
// MITRE adapter does for the same reason.
const rescanWindow = time.Hour

// maxRecordSize bounds one advisory's JSON. The largest real advisories are a
// few hundred kilobytes.
const maxRecordSize = 16 << 20

// maxEcosystemsSize bounds ecosystems.txt, which was 409 bytes on 2026-12-28.
const maxEcosystemsSize = 1 << 20

// Cursor is the JSON-serializable sync state for the OSV adapter.
//
// Between passes it holds only LastModified. A zero LastModified means no
// backfill has completed, and the next run reads the archives. During a pass the
// cursor also holds Snapshot and After, so a later job continues the pass.
type Cursor struct {
	// LastModified selects the advisories an incremental pass reads: those
	// listed in modified_id.csv with a later time.
	LastModified time.Time `json:"last_modified"`
	// Snapshot is the newest time in modified_id.csv when the current pass
	// began. A pass reads changes up to it, and the next pass starts from it
	// less rescanWindow. Zero between passes.
	Snapshot time.Time `json:"snapshot,omitzero"`
	// After is where the current pass resumes: the last "<ecosystem>/<id>" read,
	// or "<ecosystem>/" when a backfill is to start on that ecosystem's archive.
	After string `json:"after,omitempty"`
}

// recordPage is one page of an ecosystem's archive, or of the advisories that changed.
type recordPage struct {
	feed.ArchivePage
	// interrupted is why the page ends before an advisory it was to read.
	interrupted error
}

// backfillPage returns the next page of the ecosystem archives, which are read
// one after the other in name order. The first page reads the newest time in
// modified_id.csv before downloading an archive; when the last archive is read,
// the next pass starts from that time less rescanWindow. The bucket's exporter
// rebuilds an archive after a change to its ecosystem, before or within minutes
// of the change's line in modified_id.csv, so an archive downloaded after that
// line was read holds the change, or the next pass fetches it.
func (a *Adapter) backfillPage(ctx context.Context, cur Cursor) (*recordPage, Cursor, error) {
	snapshot := cur.Snapshot
	if cur.After == "" {
		newest, err := a.newestChange(ctx)
		if err != nil {
			return nil, Cursor{}, err
		}
		snapshot = newest
	} else if snapshot.IsZero() {
		return nil, Cursor{}, fmt.Errorf("osv: backfill cursor resumes after %q but has no snapshot", cur.After)
	}

	ecosystems, err := a.readEcosystems(ctx)
	if err != nil {
		return nil, Cursor{}, err
	}
	reading, id, hasEcosystem := strings.Cut(cur.After, "/")
	if cur.After != "" && !hasEcosystem {
		return nil, Cursor{}, fmt.Errorf("osv: backfill position %.80q is not <ecosystem>/<id>", cur.After)
	}
	i, listed := slices.BinarySearch(ecosystems, reading)
	if i == len(ecosystems) {
		return a.endBackfill(new(recordPage), snapshot)
	}
	resumeAfter := ""
	if listed && id != "" {
		resumeAfter = id + entrySuffix
	}

	if err := a.selectArchive(ecosystems[i], snapshot); err != nil {
		return nil, Cursor{}, err
	}
	archivePage, err := a.pager.Page(ctx, resumeAfter)
	if err != nil {
		return nil, Cursor{}, fmt.Errorf("osv: archive of %s: %w", ecosystems[i], err)
	}
	page := &recordPage{ArchivePage: *archivePage}
	switch {
	case !page.Done:
		return page, Cursor{Snapshot: snapshot, After: ecosystems[i] + "/" + strings.TrimSuffix(page.Last, entrySuffix)}, nil
	case i+1 < len(ecosystems):
		page.Done = false
		return page, Cursor{Snapshot: snapshot, After: ecosystems[i+1] + "/"}, nil
	default:
		return a.endBackfill(page, snapshot)
	}
}

// endBackfill marks page as the last of a backfill that began at snapshot.
func (a *Adapter) endBackfill(page *recordPage, snapshot time.Time) (*recordPage, Cursor, error) {
	page.Done = true
	return page, Cursor{LastModified: snapshot.Add(-rescanWindow)}, a.pager.Close()
}

// selectArchive points the pager at an ecosystem's archive. It releases an archive
// that the pager holds from another ecosystem or another backfill: a change made
// between two backfills is before the later one's snapshot, so an archive older than
// the change would leave it out and no incremental pass would fetch it.
func (a *Adapter) selectArchive(eco string, snapshot time.Time) error {
	archiveURL := bucketURL + url.PathEscape(eco) + "/all.zip"
	if a.pager.URL == archiveURL && a.archiveSnapshot.Equal(snapshot) {
		return nil
	}
	if err := a.pager.Close(); err != nil {
		return err
	}
	a.pager.URL, a.archiveSnapshot = archiveURL, snapshot
	return nil
}

// readEcosystems returns the ecosystems a backfill imports, sorted bytewise.
func (a *Adapter) readEcosystems(ctx context.Context) ([]string, error) {
	if err := a.listLimiter.Wait(ctx); err != nil {
		return nil, fmt.Errorf("osv: rate limit: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ecosystemsURL, nil)
	if err != nil {
		return nil, fmt.Errorf("osv: read ecosystems.txt: %w", err)
	}
	resp, err := feed.Do(a.client, req)
	if err != nil {
		return nil, fmt.Errorf("osv: read ecosystems.txt: %w", err)
	}
	defer resp.Body.Close() //nolint:errcheck
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("osv: read ecosystems.txt: HTTP %d", resp.StatusCode)
	}
	list, err := io.ReadAll(feed.LimitBody(resp.Body, maxEcosystemsSize))
	if err != nil {
		return nil, fmt.Errorf("osv: read ecosystems.txt: %w", err)
	}

	var ecosystems []string
	for line := range strings.Lines(string(list)) {
		if name := strings.TrimSpace(line); name != "" && ecosystem.Imported(name) {
			ecosystems = append(ecosystems, name)
		}
	}
	if len(ecosystems) == 0 {
		return nil, errors.New("osv: ecosystems.txt lists no ecosystem to import")
	}
	slices.Sort(ecosystems)
	return ecosystems, nil
}

// changesPage returns the next page of advisories listed in modified_id.csv
// with a time after cur.LastModified and no later than the pass's Snapshot, in
// "<ecosystem>/<id>" order. An advisory that changes again after the pass
// began moves past the Snapshot and is left to the next pass.
//
// An advisory that is listed but missing from the bucket is passed over. When a pass asked
// for more than feed.MaxLeftOutRecords and none was there, it fails instead: a bucket whose
// layout changed looks like that. A pass that has got a record goes on, because its end is
// fixed: failed there, it would ask for the same missing advisories on every run.
//
// Once the pass has a record, a page ends at pageBudget or before an advisory that cannot
// be fetched, and the next page continues with that advisory.
func (a *Adapter) changesPage(ctx context.Context, cur Cursor) (*recordPage, Cursor, error) {
	changes, err := a.readChanges(ctx, cur.LastModified)
	if err != nil {
		return nil, Cursor{}, err
	}
	snapshot := cur.Snapshot
	if snapshot.IsZero() {
		if len(changes) == 0 {
			return &recordPage{ArchivePage: feed.ArchivePage{Done: true}}, Cursor{LastModified: cur.LastModified}, nil
		}
		snapshot = changes[0].modified
	}

	keys := make([]string, 0, len(changes))
	for _, c := range changes {
		if !c.modified.After(snapshot) {
			keys = append(keys, c.key)
		}
	}
	sort.Strings(keys)
	keys = slicesCompact(keys)

	i := sort.SearchStrings(keys, cur.After)
	if i < len(keys) && keys[i] == cur.After {
		i++
	}
	page := new(recordPage)
	missing := 0
	started, first := time.Now(), i
	// Fetch returns a position within a pass only once the pass has got a record.
	passHasRecord := cur.After != ""
	for ; i < len(keys) && len(page.Patches) < a.pager.PageSize && !page.Unreadable.TooMany(); i++ {
		canEnd := passHasRecord && i > first
		if canEnd && time.Since(started) >= a.pageBudget {
			break
		}
		patch, unreadable, err := a.fetchRecord(ctx, keys[i])
		if err != nil {
			if !canEnd {
				return nil, Cursor{}, err
			}
			page.interrupted = err
			break
		}
		passHasRecord = passHasRecord || patch != nil || unreadable != nil
		switch {
		case unreadable != nil:
			page.Unreadable.Add(slog.Default(), "skipping unreadable OSV advisory", unreadable,
				"feed", SourceName, "advisory", feed.CutForLog(keys[i]))
		case patch == nil:
			missing++
			if missing <= feed.MaxLeftOutRecords+1 {
				slog.WarnContext(ctx, "skipping OSV advisory missing from the bucket", "feed", SourceName, "advisory", feed.CutForLog(keys[i]))
			}
		default:
			page.Patches = append(page.Patches, *patch)
		}
	}
	if missing > feed.MaxLeftOutRecords+1 {
		slog.WarnContext(ctx, "OSV advisories missing from the bucket", "feed", SourceName, "count", missing)
	}
	if missing > feed.MaxLeftOutRecords && !passHasRecord {
		return nil, Cursor{}, fmt.Errorf("osv: the bucket has none of the %d changed advisories asked for", missing)
	}

	if i >= len(keys) {
		page.Done = true
		return page, Cursor{LastModified: snapshot.Add(-rescanWindow)}, nil
	}
	return page, Cursor{LastModified: cur.LastModified, Snapshot: snapshot, After: keys[i-1]}, nil
}

// slicesCompact removes adjacent duplicates from a sorted slice.
func slicesCompact(keys []string) []string {
	out := keys[:0]
	for i, k := range keys {
		if i == 0 || k != keys[i-1] {
			out = append(out, k)
		}
	}
	return out
}

// change is one modified_id.csv line.
type change struct {
	modified time.Time
	key      string // "<ecosystem>/<id>"
}

// errStopReading ends a read of modified_id.csv early.
var errStopReading = errors.New("stop reading modified_id.csv")

// readChanges returns the modified_id.csv lines of imported ecosystems with a
// time after since, newest first. The file is newest first, so reading stops at
// the first line at or before since and the rest of the file is never downloaded.
func (a *Adapter) readChanges(ctx context.Context, since time.Time) ([]change, error) {
	var changes []change
	err := a.readModifiedIDs(ctx, func(c change) error {
		if !c.modified.After(since) {
			return errStopReading
		}
		if eco, _, _ := strings.Cut(c.key, "/"); ecosystem.Imported(eco) {
			changes = append(changes, c)
		}
		return nil
	})
	return changes, err
}

// newestChange returns the time on the first line of modified_id.csv.
func (a *Adapter) newestChange(ctx context.Context) (time.Time, error) {
	var newest time.Time
	err := a.readModifiedIDs(ctx, func(c change) error {
		newest = c.modified
		return errStopReading
	})
	if err != nil {
		return time.Time{}, err
	}
	if newest.IsZero() {
		return time.Time{}, errors.New("osv: modified_id.csv lists no advisories")
	}
	return newest, nil
}

// readModifiedIDs streams modified_id.csv to visit, line by line, until visit
// returns errStopReading or the file ends.
func (a *Adapter) readModifiedIDs(ctx context.Context, visit func(change) error) error {
	if err := a.listLimiter.Wait(ctx); err != nil {
		return fmt.Errorf("osv: rate limit: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, modifiedIDsURL, nil)
	if err != nil {
		return fmt.Errorf("osv: read modified_id.csv: %w", err)
	}
	resp, err := feed.Do(a.client, req)
	if err != nil {
		return fmt.Errorf("osv: read modified_id.csv: %w", err)
	}
	defer resp.Body.Close() //nolint:errcheck
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("osv: read modified_id.csv: HTTP %d", resp.StatusCode)
	}

	scanner := bufio.NewScanner(resp.Body)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		c, err := parseChange(line)
		if err != nil {
			return err
		}
		if err := visit(c); err != nil {
			if errors.Is(err, errStopReading) {
				return nil
			}
			return err
		}
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("osv: read modified_id.csv: %w", err)
	}
	return nil
}

// parseChange parses "<RFC 3339 time>,<ecosystem>/<id>". A line that does not
// parse is an error: the file's newest-first order is what lets a run stop
// reading early, and a line without a time breaks it.
func parseChange(line string) (change, error) {
	ts, key, ok := strings.Cut(line, ",")
	if !ok || key == "" {
		return change{}, fmt.Errorf("osv: malformed modified_id.csv line %.80q", line)
	}
	modified, err := time.Parse(time.RFC3339Nano, ts)
	if err != nil {
		return change{}, fmt.Errorf("osv: malformed modified_id.csv time in %.80q", line)
	}
	return change{modified: modified, key: key}, nil
}

// fetchRecord downloads one advisory, <ecosystem>/<id>.json. An advisory listed
// in modified_id.csv but no longer in the bucket returns a nil patch. unreadable is
// why an advisory in the bucket gives no patch. Any other failure is err, so the page
// is retried.
func (a *Adapter) fetchRecord(ctx context.Context, key string) (patch *feed.CanonicalPatch, unreadable, err error) {
	if err := a.recordLimiter.Wait(ctx); err != nil {
		return nil, nil, fmt.Errorf("osv: rate limit: %w", err)
	}
	segments := strings.Split(key, "/")
	for i, s := range segments {
		segments[i] = url.PathEscape(s)
	}
	recordURL := bucketURL + strings.Join(segments, "/") + entrySuffix

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, recordURL, nil)
	if err != nil {
		return nil, nil, fmt.Errorf("osv: fetch %s: %w", key, err)
	}
	resp, err := feed.Do(a.client, req)
	if err != nil {
		return nil, nil, fmt.Errorf("osv: fetch %s: %w", key, err)
	}
	defer resp.Body.Close() //nolint:errcheck
	switch {
	case resp.StatusCode == http.StatusNotFound:
		return nil, nil, nil
	case resp.StatusCode != http.StatusOK:
		return nil, nil, fmt.Errorf("osv: fetch %s: HTTP %d", key, resp.StatusCode)
	}

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxRecordSize+1))
	if err != nil {
		return nil, nil, fmt.Errorf("osv: fetch %s: %w", key, err)
	}
	if len(raw) > maxRecordSize {
		return nil, nil, fmt.Errorf("osv: fetch %s: advisory exceeds %d bytes", key, maxRecordSize)
	}
	patch, unreadable = parseRecord(raw)
	return patch, unreadable, nil
}
