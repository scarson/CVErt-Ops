// ABOUTME: Walks a vendor's CSAF index (changes.csv, ROLIE or RSS) one page at a time for the generic adapter.
// ABOUTME: A ledger in the cursor records each document's index time, cache validator and content hash.
package generic

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/scarson/cvert-ops/internal/feed"
)

// maxIndexEntries caps the documents one index may list.
const maxIndexEntries = 100_000

// defaultPageBudget is how long one page keeps visiting documents. The
// ingest handler starts a page only with three minutes of job time left
// (ingest.pageReserve), and the page's patches must still be merged in it.
const defaultPageBudget = 90 * time.Second

// csafCursor is the sync state of a CSAF index feed.
type csafCursor struct {
	// Index names the index the ledger describes: "<kind> <URL>". A cursor for
	// another index is discarded.
	Index string `json:"index"`
	// Docs is the ledger: one record per listed document, keyed by its URL.
	Docs map[string]ledgerEntry `json:"docs,omitempty"`
	// PassID numbers the current pass over the index. A document visited in
	// this pass is not a candidate again until the pass ends, so documents
	// re-stamped before every run cannot keep the ones after them waiting.
	PassID int `json:"pass_id,omitempty"`
	// Doc, DocHash and Offset describe a document split across pages: its URL,
	// its content hash and how many of its patches earlier pages returned.
	Doc     string `json:"doc,omitempty"`
	DocHash string `json:"doc_hash,omitempty"`
	Offset  int    `json:"offset,omitempty"`
}

// ledgerEntry records the last complete visit to one document.
type ledgerEntry struct {
	T string `json:"t,omitempty"` // index time, RFC 3339
	E string `json:"e,omitempty"` // ETag
	M string `json:"m,omitempty"` // Last-Modified
	H string `json:"h,omitempty"` // content hash (csafDocument.hash)
	P int    `json:"p,omitempty"` // the pass that visited it
}

// listedDoc is an index entry resolved to an allowed document URL.
type listedDoc struct {
	url     string
	updated time.Time
}

// fetchCSAFIndex returns the next page of a CSAF index feed. A page visits
// candidates oldest first, by (index time, URL): the listed documents not yet
// visited in the current pass whose index time differs from the ledger's
// (changes.csv, ROLIE), or all of them (RSS, whose dates do not change when a
// document is revised). The pass ends when no candidate is left. A visit is a
// conditional request;
// a document whose content hash is unchanged returns no patches. A page ends
// after DocumentsPerPage visits or once it holds PatchesPerPage patches, and a
// document with more patches than fit is continued on the next page.
func (a *Adapter) fetchCSAFIndex(ctx context.Context, cursorJSON json.RawMessage) (*feed.FetchResult, error) {
	index := a.cfg.csafIndex()
	fingerprint := index + " " + a.cfg.URL

	cur := csafCursor{}
	if len(cursorJSON) > 0 && string(cursorJSON) != "null" {
		if err := json.Unmarshal(cursorJSON, &cur); err != nil {
			return nil, fmt.Errorf("generic %s: parse cursor: %w", a.cfg.Name, err)
		}
	}
	if cur.Index != fingerprint {
		if cur.Index != "" {
			slog.Warn("generic feed: cursor is for another index, walking the index from the start", //nolint:gosec // G706: values from admin config
				"feed", a.cfg.Name, "cursor_index", cur.Index, "index", fingerprint)
		}
		cur = csafCursor{Index: fingerprint}
	}
	if cur.Docs == nil {
		cur.Docs = make(map[string]ledgerEntry)
	}
	if cur.PassID == 0 {
		cur.PassID = 1 // a document with no ledger record has P 0
	}

	listed, err := a.listDocuments(ctx, index)
	if err != nil {
		return nil, err
	}

	// The ledger holds listed documents only, so it stays the size of the index.
	listedURLs := make(map[string]struct{}, len(listed))
	for _, d := range listed {
		listedURLs[d.url] = struct{}{}
	}
	for u := range cur.Docs {
		if _, ok := listedURLs[u]; !ok {
			delete(cur.Docs, u)
		}
	}
	if _, ok := listedURLs[cur.Doc]; !ok {
		cur.Doc, cur.DocHash, cur.Offset = "", "", 0
	}

	var candidates []listedDoc
	for _, d := range listed {
		if d.url == cur.Doc {
			// A document split across pages is finished whatever its index
			// time now says.
			candidates = append(candidates, d)
			continue
		}
		rec := cur.Docs[d.url]
		if rec.P == cur.PassID {
			continue // visited in this pass
		}
		if index == csafIndexRSS || rec.T != d.updated.Format(time.RFC3339Nano) {
			candidates = append(candidates, d)
		}
	}
	slices.SortFunc(candidates, func(x, y listedDoc) int {
		// A document split across pages continues first.
		if (x.url == cur.Doc) != (y.url == cur.Doc) {
			if x.url == cur.Doc {
				return -1
			}
			return 1
		}
		return cmp.Or(x.updated.Compare(y.updated), cmp.Compare(x.url, y.url))
	})

	// A page ends after docLimit visits once it holds a patch, at patchLimit
	// patches, or when pageBudget is spent, whichever comes first, so a slow
	// rate limit cannot make one page outlast the job. The ingest handler ends
	// a run on an empty page, so a page that is not the last holds at least
	// one patch: while the page is empty, visits continue past docLimit until
	// the budget is spent. A page still empty then is returned as the last
	// page of this run; the ledger keeps its visits, and the next run goes on
	// from there.
	docLimit := cmp.Or(a.cfg.CSAF.DocumentsPerPage, defaultCSAFDocumentsPerPage)
	patchLimit := cmp.Or(a.cfg.CSAF.PatchesPerPage, defaultCSAFPatchesPerPage)
	fetchedAt := time.Now().UTC()
	started := time.Now()
	var patches []feed.CanonicalPatch
	malformed := 0
	visited := 0
	for _, d := range candidates {
		if len(patches) >= patchLimit || (visited >= docLimit && len(patches) > 0) {
			break
		}
		if visited > 0 && time.Since(started) >= a.pageBudget {
			break
		}
		visited++
		prev := cur.Docs[d.url]
		resuming := d.url == cur.Doc
		visit, err := a.visitDocument(ctx, d.url, prev, !resuming && prev.H != "")
		if err != nil {
			return nil, err
		}
		done := ledgerEntry{T: d.updated.Format(time.RFC3339Nano), E: visit.etag, M: visit.lastModified, H: prev.H, P: cur.PassID}

		if visit.doc != nil && (resuming || visit.doc.hash != prev.H) {
			start := 0
			if resuming && cur.DocHash == visit.doc.hash {
				start = min(cur.Offset, len(visit.doc.patches))
			}
			if start == 0 {
				visit.doc.malformed.log(a.cfg.Name)
				malformed += visit.doc.malformed.count
			}
			rest := visit.doc.patches[start:]
			if room := patchLimit - len(patches); len(rest) > room {
				patches = append(patches, rest[:room]...)
				cur.Doc, cur.DocHash, cur.Offset = d.url, visit.doc.hash, start+room
				break
			}
			patches = append(patches, rest...)
			done.H = visit.doc.hash
		} else if visit.doc != nil {
			done.H = visit.doc.hash
		}

		// The document is complete: record it in the ledger.
		if resuming {
			cur.Doc, cur.DocHash, cur.Offset = "", "", 0
		}
		cur.Docs[d.url] = done
	}

	allVisited := cur.Doc == "" && visited == len(candidates)
	if allVisited {
		cur.PassID++ // the pass is complete
	}
	lastPage := allVisited || len(patches) == 0
	nextCursor, err := json.Marshal(cur)
	if err != nil {
		return nil, fmt.Errorf("generic %s: marshal cursor: %w", a.cfg.Name, err)
	}
	return &feed.FetchResult{
		Patches:      patches,
		MalformedIDs: malformed,
		SourceMeta:   feed.SourceMeta{SourceName: a.cfg.Name, FetchedAt: fetchedAt},
		NextCursor:   nextCursor,
		LastPage:     lastPage,
	}, nil
}

// listDocuments fetches and parses the index and returns its entries whose
// document URL is allowed, one per URL (the latest time when a URL repeats). An index
// none of whose entries can be used is an error: its format or its URLs have changed.
func (a *Adapter) listDocuments(ctx context.Context, index string) ([]listedDoc, error) {
	resp, err := a.get(ctx, a.cfg.URL, nil)
	if err != nil {
		return nil, fmt.Errorf("generic %s: fetch index: %w", a.cfg.Name, err)
	}
	defer resp.Body.Close() //nolint:errcheck
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("generic %s: index HTTP %d from %s", a.cfg.Name, resp.StatusCode, a.cfg.URL)
	}
	body := &cappedReader{r: resp.Body, remaining: a.maxBody}

	var entries []indexEntry
	var skipped int
	switch index {
	case csafIndexChangesCSV:
		entries, skipped, err = parseChangesCSV(body, maxIndexEntries)
	case csafIndexROLIE:
		entries, skipped, err = parseROLIE(body, maxIndexEntries)
	case csafIndexRSS:
		entries, skipped, err = parseRSS(body, a.cfg.CSAF.LinkElement, a.cfg.CSAF.LinkNamespace, maxIndexEntries)
	default:
		return nil, fmt.Errorf("generic %s: unknown csaf index %q", a.cfg.Name, index)
	}
	if err != nil {
		return nil, fmt.Errorf("generic %s: %w", a.cfg.Name, err)
	}

	base, err := url.Parse(a.cfg.URL)
	if err != nil {
		return nil, fmt.Errorf("generic %s: parse url: %w", a.cfg.Name, err)
	}
	byURL := make(map[string]time.Time, len(entries))
	refused := 0
	for _, e := range entries {
		docURL, ok := a.documentURL(base, e.Ref)
		if !ok {
			refused++
			continue
		}
		if t, seen := byURL[docURL]; !seen || e.Updated.After(t) {
			byURL[docURL] = e.Updated
		}
	}
	if skipped > 0 || refused > 0 {
		slog.Warn("generic feed: index entries not read", //nolint:gosec // G706: values from admin config
			"feed", a.cfg.Name, "unreadable", skipped, "url_not_allowed", refused)
	}
	if unused := skipped + refused; unused > 0 && len(byURL) == 0 {
		return nil, fmt.Errorf("generic %s: none of the %d index entries can be used: %d unreadable, %d with a URL that is not allowed",
			a.cfg.Name, unused, skipped, refused)
	}
	listed := make([]listedDoc, 0, len(byURL))
	for u, t := range byURL {
		listed = append(listed, listedDoc{url: u, updated: t})
	}
	return listed, nil
}

// documentURL resolves an index reference against the index URL and reports
// whether the document may be fetched (documentAllowed). The index is the
// vendor's file, not the operator's configuration, so it must not be able to
// send requests elsewhere.
func (a *Adapter) documentURL(base *url.URL, ref string) (string, bool) {
	u, err := base.Parse(ref)
	if err != nil {
		return "", false
	}
	u.Fragment = ""
	if !a.documentAllowed(u, base.Host) {
		return "", false
	}
	return u.String(), true
}

// documentAllowed reports whether a document URL, listed by the index or
// reached by a redirect, may be fetched: https, no user information, the host
// and port host, a path with no dot segments and no encoded ".", "/" or "\"
// (which a server may decode into a path above the one checked here), and
// under csaf.document_prefix when one is set, compared on the decoded path.
func (a *Adapter) documentAllowed(u *url.URL, host string) bool {
	if u.Scheme != "https" || u.User != nil || u.Host != host {
		return false
	}
	escaped := strings.ToLower(u.EscapedPath())
	for _, encoded := range []string{"%2e", "%2f", "%5c"} {
		if strings.Contains(escaped, encoded) {
			return false
		}
	}
	if strings.Contains(u.Path, `\`) {
		return false
	}
	if cleaned := path.Clean(u.Path); cleaned != u.Path && cleaned+"/" != u.Path {
		return false
	}
	if a.cfg.CSAF.DocumentPrefix == "" {
		return true
	}
	prefix, err := url.Parse(a.cfg.CSAF.DocumentPrefix)
	if err != nil || prefix.Host != host {
		return false
	}
	return strings.HasPrefix(u.Path, prefix.Path)
}

// documentVisit is the outcome of one document request: its validators, and
// the converted document unless the server answered 304 Not Modified.
type documentVisit struct {
	etag, lastModified string
	doc                *csafDocument
}

// visitDocument fetches a document, conditionally on prev's validators when
// conditional is true. Any status other than 200 or 304 is an error, so the
// page fails and is fetched again by the next run.
func (a *Adapter) visitDocument(ctx context.Context, docURL string, prev ledgerEntry, conditional bool) (*documentVisit, error) {
	header := http.Header{}
	if conditional {
		if prev.E != "" {
			header.Set("If-None-Match", prev.E)
		}
		if prev.M != "" {
			header.Set("If-Modified-Since", prev.M)
		}
	}
	resp, err := a.get(context.WithValue(ctx, documentRequestKey{}, true), docURL, header)
	if err != nil {
		return nil, fmt.Errorf("generic %s: fetch %s: %w", a.cfg.Name, docURL, err)
	}
	defer resp.Body.Close() //nolint:errcheck
	if conditional && resp.StatusCode == http.StatusNotModified {
		return &documentVisit{etag: prev.E, lastModified: prev.M}, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("generic %s: document HTTP %d from %s", a.cfg.Name, resp.StatusCode, docURL)
	}
	body, err := io.ReadAll(&cappedReader{r: resp.Body, remaining: a.maxBody})
	if err != nil {
		return nil, fmt.Errorf("generic %s: read %s: %w", a.cfg.Name, docURL, err)
	}
	doc, err := documentPatches(body, docURL)
	if err != nil {
		return nil, fmt.Errorf("generic %s: %s: %w", a.cfg.Name, docURL, err)
	}
	return &documentVisit{etag: resp.Header.Get("ETag"), lastModified: resp.Header.Get("Last-Modified"), doc: doc}, nil
}

// get sends a rate-limited GET with the feed's authentication.
func (a *Adapter) get(ctx context.Context, rawURL string, header http.Header) (*http.Response, error) {
	if err := a.rateLimiter.Wait(ctx); err != nil {
		return nil, fmt.Errorf("rate limit: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	for k, v := range header {
		req.Header[k] = v
	}
	a.applyAuth(req)
	return a.client.Do(req) //nolint:gosec // G704: index URL from admin config; document URLs checked by documentURL
}

// errBodyTooLarge reports a response body longer than the feed's cap.
var errBodyTooLarge = errors.New("response body exceeds the size cap")

// cappedReader reads at most remaining bytes and fails, rather than ending
// early, when the body is longer: a truncated changes.csv would otherwise
// parse as a shorter index.
type cappedReader struct {
	r         io.Reader
	remaining int64
}

func (c *cappedReader) Read(p []byte) (int, error) {
	if c.remaining < 0 {
		return 0, errBodyTooLarge
	}
	if int64(len(p)) > c.remaining+1 {
		p = p[:c.remaining+1]
	}
	n, err := c.r.Read(p)
	c.remaining -= int64(n)
	if c.remaining < 0 {
		return n + int(c.remaining), errBodyTooLarge
	}
	return n, err
}

// documentRequestKey marks the context of a request for a document listed by
// the index, so the redirect policy applies the document URL rules to it.
type documentRequestKey struct{}

// checkCSAFRedirect is the CheckRedirect policy of a CSAF index feed: a
// redirect must stay https on the origin of the first request, and a
// document's redirect must also stay under csaf.document_prefix, which keeps a
// document on a shared host from sending the feed's credentials to another
// publisher's path.
func (a *Adapter) checkCSAFRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 5 {
		return errors.New("stopped after 5 redirects")
	}
	first := via[0].URL
	if req.URL.Scheme != "https" || req.URL.Host != first.Host || req.URL.User != nil {
		return fmt.Errorf("redirect from %s to %s leaves the https origin", first.Redacted(), req.URL.Redacted())
	}
	if req.Context().Value(documentRequestKey{}) != nil && !a.documentAllowed(req.URL, first.Host) {
		return fmt.Errorf("redirect from %s to %s is not an allowed document URL", first.Redacted(), req.URL.Redacted())
	}
	return nil
}
