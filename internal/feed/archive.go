// ABOUTME: Pages a downloaded ZIP archive in entry-name order, so reading it can span several worker jobs.
// ABOUTME: Used by the OSV adapter for a first backfill; a later process resumes after the last entry name read.
package feed

import (
	"archive/zip"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sort"

	"golang.org/x/time/rate"
)

// ArchivePageSize is the number of patches in one archive page. A page is the
// unit the feed handler checkpoints, and at the roughly 13 CVEs per second seen
// on a real backfill it merges in about 80 seconds, well inside the handler's
// page reserve.
const ArchivePageSize = 1000

// ArchivePageBytes is the size of the records that ends an archive page. A page is
// held in memory whole, as the records' JSON and what was parsed from it. OSV's
// Ubuntu archive has runs of 1,000 advisories with 474 MB of JSON (2026-12-28),
// against the 1 GB that the production container may use.
const ArchivePageBytes = 64 << 20

// ArchivePager downloads a ZIP archive and returns its record entries in pages,
// in entry-name order. The downloaded archive is kept between pages. Another pager
// downloads the current archive and continues after the last entry name read.
// Names, not positions, identify where to continue, because the upstream archive
// may have changed between the two downloads.
//
// The pager removes the downloaded archive when the last page is read; Close
// removes it before that, and must be called before URL is changed. An
// ArchivePager is not safe for concurrent use.
type ArchivePager struct {
	Client      *http.Client
	RateLimiter *rate.Limiter
	URL         string
	// TempPattern is the os.CreateTemp pattern for the downloaded archive.
	TempPattern string
	// SourceName prefixes errors.
	SourceName string
	PageSize   int
	// PageBytes ends a page once its entries reach this size uncompressed.
	PageBytes uint64
	// IsEntry reports whether an archive entry holds a record.
	IsEntry func(name string) bool
	// Parse reads one entry. An entry that gives an error is left out of the page and
	// counted as unreadable.
	Parse func(entry *zip.File) (*CanonicalPatch, error)

	archive *downloadedArchive
}

// ArchivePage is one page of an archive.
type ArchivePage struct {
	Patches    []CanonicalPatch
	Unreadable UnreadableRecords
	// Last is the name of the last entry this page read; the next page resumes
	// after it.
	Last string
	// Done reports that no entries remain after this page.
	Done bool
}

// downloadedArchive is an archive held between pages.
type downloadedArchive struct {
	file    *TempFile
	entries []*zip.File // record entries, sorted by name
}

// Page returns the next page of record entries whose names sort after
// resumeAfter. An empty resumeAfter starts a new read on a fresh download. A page with
// too many unreadable entries ends at the last of them.
func (p *ArchivePager) Page(ctx context.Context, resumeAfter string) (*ArchivePage, error) {
	if p.PageSize < 1 || p.PageBytes < 1 {
		return nil, fmt.Errorf("%s: archive page size of %d records or %d bytes is below 1", p.SourceName, p.PageSize, p.PageBytes)
	}
	// A new read uses the current archive, never one held from an earlier read.
	if resumeAfter == "" {
		if err := p.Close(); err != nil {
			return nil, err
		}
	}
	if p.archive == nil {
		if err := p.download(ctx); err != nil {
			return nil, err
		}
	}

	entries := p.archive.entries
	i := sort.Search(len(entries), func(k int) bool { return entries[k].Name > resumeAfter })

	page := &ArchivePage{Last: resumeAfter}
	var size uint64
	for ; i < len(entries) && len(page.Patches) < p.PageSize && size < p.PageBytes && !page.Unreadable.TooMany(); i++ {
		size += entries[i].UncompressedSize64
		p.readEntry(page, entries[i])
	}
	// Keep entries with the same name on one page: the next page starts after the
	// name, so a duplicate left behind would be skipped.
	for ; i > 0 && i < len(entries) && entries[i].Name == entries[i-1].Name; i++ {
		p.readEntry(page, entries[i])
	}
	if i > 0 {
		page.Last = entries[i-1].Name
	}

	if i >= len(entries) {
		page.Done = true
		if err := p.Close(); err != nil {
			return nil, err
		}
	}
	return page, nil
}

// readEntry parses an entry into the page. One that cannot be read is counted, so that it
// does not abort the read.
func (p *ArchivePager) readEntry(page *ArchivePage, entry *zip.File) {
	patch, err := p.Parse(entry)
	if err != nil {
		page.Unreadable.Add(slog.Default(), "skipping unreadable archive entry", err,
			"feed", p.SourceName, "entry", CutForLog(entry.Name))
		return
	}
	page.Patches = append(page.Patches, *patch)
}

// ErrNoRecords says that an archive has no entry for a record. A layout that changed
// upstream looks like that, and read as an empty feed it would go unnoticed.
var ErrNoRecords = errors.New("the archive holds no records")

// download fetches the archive to a temp file and indexes its record entries.
func (p *ArchivePager) download(ctx context.Context) error {
	if err := p.RateLimiter.Wait(ctx); err != nil {
		return fmt.Errorf("%s: rate limit: %w", p.SourceName, err)
	}

	// archive/zip needs an io.ReaderAt, so the archive goes to a temp file.
	f, err := DownloadToTemp(ctx, p.Client, p.URL, p.TempPattern, MaxDownloadSize)
	if err != nil {
		return fmt.Errorf("%s: download zip: %w", p.SourceName, err)
	}
	entries, err := p.recordEntries(f)
	if err != nil {
		_ = f.Close()
		return err
	}
	p.archive = &downloadedArchive{file: f, entries: entries}
	return nil
}

func (p *ArchivePager) recordEntries(f *TempFile) ([]*zip.File, error) {
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("%s: stat temp file: %w", p.SourceName, err)
	}
	zr, err := zip.NewReader(f, info.Size())
	if err != nil {
		return nil, fmt.Errorf("%s: open zip: %w", p.SourceName, err)
	}
	entries := make([]*zip.File, 0, len(zr.File))
	for _, e := range zr.File {
		if p.IsEntry(e.Name) {
			entries = append(entries, e)
		}
	}
	if len(entries) == 0 {
		return nil, fmt.Errorf("%s: %w", p.SourceName, ErrNoRecords)
	}
	sort.SliceStable(entries, func(a, b int) bool { return entries[a].Name < entries[b].Name })
	return entries, nil
}

// Close removes the downloaded archive, if one is held. It is safe to call more
// than once.
func (p *ArchivePager) Close() error {
	if p.archive == nil {
		return nil
	}
	f := p.archive.file
	p.archive = nil
	if err := f.Close(); err != nil {
		return fmt.Errorf("%s: remove downloaded archive: %w", p.SourceName, err)
	}
	return nil
}
