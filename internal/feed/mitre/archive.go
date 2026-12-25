// ABOUTME: Holds one downloaded cvelistV5 ZIP for the length of a job and selects the records a walk returns.
// ABOUTME: Selection reads each record's cveMetadata.dateUpdated, because every ZIP entry carries the same modified time.
package mitre

import (
	"archive/zip"
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/scarson/cvert-ops/internal/feed"
)

// archive is a downloaded cvelistV5 ZIP and the records selected from it.
type archive struct {
	file *feed.TempFile
	zr   *zip.Reader
	// stopRelease cancels the removal registered on the context of the job
	// that downloaded the archive.
	stopRelease func() bool

	// selected holds the records whose CVE ID sorts after selectedAfter and
	// whose dateUpdated is after selectedSince, ordered by CVE ID.
	selected      []cveEntry
	selectedSince time.Time
	selectedAfter string
	hasSelection  bool
	// latest is the latest dateUpdated among the records the selection read.
	latest time.Time
}

// cveEntry is one CVE record in the archive.
type cveEntry struct {
	cveID string
	file  *zip.File
}

// openArchive reads the central directory of a downloaded archive, which must list a CVE
// record.
func openArchive(f *feed.TempFile) (*archive, error) {
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat temp file: %w", err)
	}
	zr, err := zip.NewReader(f, info.Size())
	if err != nil {
		return nil, fmt.Errorf("open zip: %w", err)
	}
	if !slices.ContainsFunc(zr.File, func(f *zip.File) bool { return isCVEEntry(f.Name) }) {
		return nil, feed.ErrNoRecords
	}
	return &archive{file: f, zr: zr}, nil
}

// remove closes and deletes the archive's temp file.
func (ar *archive) remove() {
	if ar.stopRelease != nil {
		ar.stopRelease()
	}
	_ = ar.file.Close()
}

// covers reports whether the current selection holds every record a page
// starting at cur needs.
func (ar *archive) covers(cur Cursor) bool {
	return ar.hasSelection && ar.selectedSince.Equal(cur.LastModified) && cur.After >= ar.selectedAfter
}

// selectRecords reads the dateUpdated of every record whose CVE ID sorts after
// after, and keeps those updated after since. A record without a readable
// dateUpdated is kept, since nothing shows it unchanged, and the page that reaches
// it counts it if the rest is unreadable too. Only cveMetadata is
// decoded, so a record that lists it before its containers is not read in full.
func (ar *archive) selectRecords(ctx context.Context, since time.Time, after string) error {
	var selected []cveEntry
	var latest time.Time
	for _, f := range ar.zr.File {
		if !isCVEEntry(f.Name) {
			continue
		}
		id := strings.TrimSuffix(path.Base(f.Name), ".json")
		if id <= after {
			continue
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		updated := readDateUpdated(f)
		if updated.After(latest) {
			latest = updated
		}
		if updated.IsZero() || updated.After(since) {
			selected = append(selected, cveEntry{cveID: id, file: f})
		}
	}
	slices.SortFunc(selected, func(x, y cveEntry) int { return strings.Compare(x.cveID, y.cveID) })

	ar.selected = selected
	ar.selectedSince = since
	ar.selectedAfter = after
	ar.hasSelection = true
	ar.latest = latest
	return nil
}

// firstAfter returns the index of the first selected record whose CVE ID sorts after id.
func (ar *archive) firstAfter(id string) int {
	i, found := slices.BinarySearchFunc(ar.selected, id, func(r cveEntry, target string) int {
		return strings.Compare(r.cveID, target)
	})
	if found {
		i++
	}
	return i
}

// readDateUpdated returns a record's cveMetadata.dateUpdated, or the zero time
// when the record has none or cannot be read up to it. It stops reading the entry
// once cveMetadata is decoded.
func readDateUpdated(f *zip.File) time.Time {
	rc, err := f.Open()
	if err != nil {
		return time.Time{}
	}
	defer rc.Close() //nolint:errcheck // read-only entry

	dec := json.NewDecoder(bufio.NewReaderSize(rc, 4096))
	if feed.ExpectDelim(dec, '{') != nil {
		return time.Time{}
	}
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return time.Time{}
		}
		if key == "cveMetadata" {
			var meta struct {
				DateUpdated string `json:"dateUpdated"`
			}
			if dec.Decode(&meta) != nil {
				return time.Time{}
			}
			return feed.ParseTime(meta.DateUpdated)
		}
		var skip json.RawMessage
		if dec.Decode(&skip) != nil {
			return time.Time{}
		}
	}
	return time.Time{}
}
