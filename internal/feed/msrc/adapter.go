// ABOUTME: Feed adapter for the Microsoft Security Response Center (MSRC) CSAF feed.
// ABOUTME: Fetches per-CVE CSAF 2.0 advisories via changes.csv, converts to CanonicalPatch with vendor enrichment.
package msrc

import (
	"bytes"
	"cmp"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"golang.org/x/time/rate"

	"github.com/scarson/cvert-ops/internal/feed"
	"github.com/scarson/cvert-ops/internal/feed/csaf"
)

const (
	// SourceName is the canonical feed name stored in cve_sources.
	SourceName = "msrc"

	// baseURL is the MSRC CSAF advisories base path.
	baseURL = "https://msrc.microsoft.com/csaf/advisories/"

	// maxChangesSize caps the changes.csv response body to prevent OOM from malformed responses.
	maxChangesSize = 10 << 20 // 10 MB

	// maxCSAFDocSize caps the CSAF response body to prevent OOM from malformed responses.
	maxCSAFDocSize = 1 << 20 // 1 MB

	// csafFilesPerPage is how many CSAF files one Fetch downloads. changes.csv lists
	// every file MSRC publishes (10,146 on 2026-11-11), far more than one job can
	// download at one request per second. At that rate a page ends at pageBudget with
	// a little fewer.
	csafFilesPerPage = 100

	// overlap is how far before the newest merged file each run starts. Most MSRC
	// timestamps carry only the release date, so a file can be listed after others
	// with the same or a later timestamp are merged, and a second revision on one
	// day keeps the timestamp of the first.
	overlap = 72 * time.Hour
)

// Cursor is the JSON-serializable sync state for the MSRC adapter. Files are
// merged in (timestamp, path) order; the cursor names the last file merged.
type Cursor struct {
	LastUpdated string `json:"last_updated"`
	// LastPath is the path of the last file merged at LastUpdated. Many files
	// share a timestamp, so a page can end partway through them.
	LastPath string `json:"last_path,omitempty"`
	// CaughtUp is true once a run has merged the last file listed. The next run
	// then starts overlap before LastUpdated. It is false partway through a run,
	// so the overlap is read once per run however many pages it takes.
	CaughtUp bool `json:"caught_up,omitempty"`
}

// start returns the position a Fetch call reads from.
func (c Cursor) start() Cursor {
	if !c.CaughtUp {
		return c
	}
	// Without a path, every file at the timestamp comes after the position.
	newest := feed.ParseTime(c.LastUpdated)
	if newest.IsZero() {
		return Cursor{LastUpdated: c.LastUpdated}
	}
	return Cursor{LastUpdated: newest.Add(-overlap).UTC().Format(time.RFC3339)}
}

// Adapter implements feed.Adapter for the MSRC CSAF feed.
type Adapter struct {
	client      *http.Client
	rateLimiter *rate.Limiter
	pageSize    int
	pageBudget  time.Duration
}

// New creates an MSRC adapter. Pass nil client to use http.DefaultClient.
func New(client *http.Client) *Adapter {
	if client == nil {
		client = http.DefaultClient
	}
	return &Adapter{
		client:      feed.WrapClientWithUA(client),
		rateLimiter: rate.NewLimiter(rate.Every(time.Second), 1),
		pageSize:    csafFilesPerPage,
		pageBudget:  feed.PageBudget,
	}
}

// changeEntry represents a single row in the MSRC changes.csv file.
type changeEntry struct {
	Path      string
	Timestamp string
}

// parseChangesCSV parses the MSRC changes.csv format: "path","timestamp" per line.
func parseChangesCSV(r io.Reader) ([]changeEntry, error) {
	cr := csv.NewReader(r)
	cr.FieldsPerRecord = 2
	cr.ReuseRecord = true
	var entries []changeEntry
	for {
		record, err := cr.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("msrc: parse changes.csv: %w", err)
		}
		entries = append(entries, changeEntry{
			Path:      strings.Clone(record[0]),
			Timestamp: strings.Clone(record[1]),
		})
	}
	return entries, nil
}

// parseCSAFDocument parses a raw CSAF JSON byte slice into a csaf.Document.
func parseCSAFDocument(data []byte) (*csaf.Document, error) {
	return csaf.Parse(bytes.NewReader(data))
}

// advisoryID matches the ID that MSRC puts in the cve field of an advisory about no
// CVE, such as ADV260001.
var advisoryID = regexp.MustCompile(`^ADV\d+$`)

// checkID returns an error when id is neither a CVE ID nor one of MSRC's own.
func checkID(id string) error {
	if advisoryID.MatchString(id) {
		return nil
	}
	return feed.CheckCVEID(id)
}

var errNoVulnerabilities = errors.New("the document lists no vulnerabilities")

// countUnreadable adds what csafToPatches leaves out of the document at path: each
// vulnerability without a usable ID, or the document when it lists none, as one with
// other field names would.
func countUnreadable(doc *csaf.Document, path string, unreadable *feed.UnreadableRecords) {
	const msg = "skipping unreadable MSRC vulnerability"
	if len(doc.Vulnerabilities) == 0 {
		unreadable.Add(slog.Default(), msg, errNoVulnerabilities, "feed", SourceName, "document", feed.CutForLog(path))
	}
	for _, vuln := range doc.Vulnerabilities {
		id := feed.StripNullBytes(vuln.CVE)
		if err := checkID(id); err != nil {
			unreadable.Add(slog.Default(), msg, err, "feed", SourceName, "document", feed.CutForLog(path), "cve_id", feed.CutForLog(id))
		}
	}
}

// csafToPatches converts a parsed CSAF document into CanonicalPatch values. A
// vulnerability without a usable ID gives none.
func csafToPatches(doc *csaf.Document) []feed.CanonicalPatch {
	lookup := doc.ProductTree.Lookup()
	products := doc.ProductTree.NamedProducts()
	var patches []feed.CanonicalPatch

	for _, vuln := range doc.Vulnerabilities {
		cveID := strings.Clone(feed.StripNullBytes(vuln.CVE))
		if checkID(cveID) != nil {
			continue
		}
		p := feed.CanonicalPatch{
			CVEID:    cveID,
			SourceID: cveID,
		}

		// Description from the note whose category (or type) is description.
		for _, note := range vuln.Notes {
			if note.Kind() == "description" {
				desc := strings.Clone(feed.StripNullBytes(note.Text))
				p.DescriptionPrimary = &desc
				break
			}
		}

		// CVSS: take the highest v3/v4 score across all product score entries.
		// A score of 0.0 is valid (CVSS "NONE" severity), so we track presence
		// with a bool rather than checking > 0.
		var bestV3Score float64
		var bestV3Vector string
		var hasV3 bool
		var bestV4Score float64
		var bestV4Vector string
		var hasV4 bool

		for _, score := range vuln.Scores {
			if score.CVSSv3 != nil && (!hasV3 || score.CVSSv3.BaseScore > bestV3Score) {
				bestV3Score = score.CVSSv3.BaseScore
				bestV3Vector = score.CVSSv3.VectorString
				hasV3 = true
			}
			if score.CVSSv4 != nil && (!hasV4 || score.CVSSv4.BaseScore > bestV4Score) {
				bestV4Score = score.CVSSv4.BaseScore
				bestV4Vector = score.CVSSv4.VectorString
				hasV4 = true
			}
		}
		if hasV3 {
			p.CVSSv3Score = &bestV3Score
			vec := strings.Clone(feed.StripNullBytes(bestV3Vector))
			p.CVSSv3Vector = &vec
		}
		if hasV4 {
			p.CVSSv4Score = &bestV4Score
			vec := strings.Clone(feed.StripNullBytes(bestV4Vector))
			p.CVSSv4Vector = &vec
		}

		// Dates from tracking metadata
		p.DatePublished = feed.ParseTimePtr(doc.DocumentMeta.Tracking.InitialReleaseDate)
		p.DateModified = feed.ParseTimePtr(doc.DocumentMeta.Tracking.CurrentReleaseDate)

		// References
		for _, ref := range vuln.References {
			if ref.URL == "" {
				continue
			}
			p.References = append(p.References, feed.ReferenceEntry{
				URL: strings.Clone(feed.StripNullBytes(ref.URL)),
			})
		}

		// MSRC names its products and sends no CPE for them, so AffectedCPEs stays empty.
		p.CNAAffected = affectedProducts(vuln.ProductStatus.KnownAffected, products)

		// Vendor enrichment
		enrichment := buildVendorEnrichment(vuln, lookup)
		p.VendorEnrichment = enrichment

		if rawBytes, err := json.Marshal(vuln); err == nil {
			p.RawPayload = rawBytes
		}
		patches = append(patches, p)
	}

	return patches
}

// affectedProducts returns one entry for each product name among the known_affected
// product IDs, with the versions it is affected in. An ID the product tree does not
// hold has no name and is left out.
func affectedProducts(ids []string, products map[string]csaf.NamedProduct) []feed.CNAAffected {
	var out []feed.CNAAffected
	index := make(map[string]int) // product name to its place in out
	for _, id := range ids {
		name := feed.StripNullBytes(products[id].Name)
		if name == "" {
			continue
		}
		i, ok := index[name]
		if !ok {
			i = len(out)
			index[name] = i
			out = append(out, feed.CNAAffected{Vendor: "Microsoft", Product: strings.Clone(name)})
		}
		v := affectedVersions(products[id].VersionRange)
		listed := slices.ContainsFunc(out[i].Versions, func(o feed.CNAVersion) bool {
			return o.LessThan == v.LessThan && o.LessThanOrEqual == v.LessThanOrEqual
		})
		if !listed {
			out[i].Versions = append(out[i].Versions, v)
		}
	}
	return out
}

// affectedVersions reads the version ranges MSRC sends, "<X" and "<=X", which give no
// lower bound. A product without a range, or whose bound is no version, is affected in
// versions MSRC does not state: some Office products have a link to their release
// notes for a bound.
func affectedVersions(versionRange string) feed.CNAVersion {
	v := feed.CNAVersion{Status: "affected"}
	bound, ok := strings.CutPrefix(feed.StripNullBytes(versionRange), "<")
	if !ok {
		return v
	}
	bound, inclusive := strings.CutPrefix(bound, "=")
	bound = strings.Clone(strings.TrimSpace(bound))
	switch {
	case bound == "" || bound[0] < '0' || bound[0] > '9':
	case inclusive:
		v.LessThanOrEqual = bound
	default:
		v.LessThan = bound
	}
	return v
}

// buildVendorEnrichment extracts MSRC-specific metadata from the vulnerability.
// Returns nil if no enrichment data is available.
func buildVendorEnrichment(vuln csaf.Vulnerability, lookup map[string]string) *feed.VendorEnrichment {
	// Check if any enrichment data exists before allocating.
	hasThreats := false
	for _, threat := range vuln.Threats {
		if (threat.Category == "impact" || threat.Category == "exploit_status") && threat.Details != "" {
			hasThreats = true
			break
		}
	}
	hasRemediations := len(vuln.Remediations) > 0

	if !hasThreats && !hasRemediations {
		return nil
	}

	enrichment := &feed.VendorEnrichment{}

	// VendorSeverity from threats[category=impact]
	for _, threat := range vuln.Threats {
		if threat.Category == "impact" && threat.Details != "" {
			sev := strings.Clone(feed.StripNullBytes(threat.Details))
			enrichment.VendorSeverity = &sev
			break
		}
	}

	// VendorFixState from remediations[category=vendor_fix] presence
	for _, rem := range vuln.Remediations {
		if rem.Category == "vendor_fix" {
			fixState := "Vendor Fix"
			enrichment.VendorFixState = &fixState
			break
		}
	}

	// Enrichment data: exploitability, kb_articles, remediation_urls, product_statuses
	// Only include keys with actual data to avoid junk JSONB.
	dataMap := make(map[string]any)

	for _, threat := range vuln.Threats {
		if threat.Category == "exploit_status" && threat.Details != "" {
			dataMap["exploitability"] = strings.Clone(feed.StripNullBytes(threat.Details))
			break
		}
	}

	var kbArticles []string
	var remediationURLs []string
	var productNames []string
	productSeen := make(map[string]struct{})

	for _, rem := range vuln.Remediations {
		if rem.Category == "vendor_fix" && rem.Details != "" {
			kbArticles = append(kbArticles, strings.Clone(feed.StripNullBytes(rem.Details)))
		}
		if rem.URL != "" {
			remediationURLs = append(remediationURLs, strings.Clone(feed.StripNullBytes(rem.URL)))
		}
		for _, pid := range rem.ProductIDs {
			name, ok := lookup[pid]
			if !ok {
				continue
			}
			if _, dup := productSeen[name]; dup {
				continue
			}
			productSeen[name] = struct{}{}
			productNames = append(productNames, strings.Clone(feed.StripNullBytes(name)))
		}
	}

	if len(kbArticles) > 0 {
		dataMap["kb_articles"] = kbArticles
	}
	if len(remediationURLs) > 0 {
		dataMap["remediation_urls"] = remediationURLs
	}
	if len(productNames) > 0 {
		dataMap["product_statuses"] = productNames
	}

	if len(dataMap) > 0 {
		data, err := json.Marshal(dataMap)
		if err == nil {
			enrichment.Data = data
		}
	}

	return enrichment
}

// Fetch implements feed.Adapter. Two-phase:
// 1. Download changes.csv to find the CSAF files after the start position, in (timestamp, path) order
// 2. Download the first page of those files, parse, convert to patches
//
// A page ends early at pageBudget, or before a file that cannot be fetched once it has read
// another. The cursor names the last file read, so the next page starts with that one.
func (a *Adapter) Fetch(ctx context.Context, cursorJSON json.RawMessage) (*feed.FetchResult, error) {
	var cur Cursor
	if len(cursorJSON) > 0 {
		if err := json.Unmarshal(cursorJSON, &cur); err != nil {
			return nil, fmt.Errorf("msrc: parse cursor: %w", err)
		}
	}

	// Phase 1: download and parse changes.csv
	if err := a.rateLimiter.Wait(ctx); err != nil {
		return nil, fmt.Errorf("msrc: rate limit: %w", err)
	}

	changesURL := baseURL + "changes.csv"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, changesURL, nil)
	if err != nil {
		return nil, fmt.Errorf("msrc: build changes request: %w", err)
	}
	req.Header.Set("Accept", "text/csv")

	resp, err := feed.Do(a.client, req)
	if err != nil {
		return nil, fmt.Errorf("msrc: fetch changes.csv: %w", err)
	}
	defer resp.Body.Close() //nolint:errcheck

	if resp.StatusCode != http.StatusOK {
		io.Copy(io.Discard, resp.Body) //nolint:errcheck,gosec // drain for connection reuse
		return nil, fmt.Errorf("msrc: changes.csv HTTP %d", resp.StatusCode)
	}

	allEntries, err := parseChangesCSV(feed.LimitBody(resp.Body, maxChangesSize))
	if err != nil {
		return nil, err
	}

	// Keep the entries after the start position, in the order they are merged.
	start := cur.start()
	var pending []changeEntry
	for _, entry := range allEntries {
		if compareEntry(entry, start) > 0 {
			pending = append(pending, entry)
		}
	}
	slices.SortFunc(pending, func(x, y changeEntry) int {
		return cmp.Or(cmp.Compare(x.Timestamp, y.Timestamp), cmp.Compare(x.Path, y.Path))
	})

	// Short-circuit: no pending entries
	if len(pending) == 0 {
		cur.CaughtUp = true
		nextCursorJSON, err := json.Marshal(cur)
		if err != nil {
			return nil, fmt.Errorf("msrc: marshal cursor: %w", err)
		}
		return &feed.FetchResult{
			SourceMeta: feed.SourceMeta{
				SourceName: SourceName,
				FetchedAt:  time.Now().UTC(),
			},
			NextCursor: nextCursorJSON,
			LastPage:   true,
		}, nil
	}

	lastPage := len(pending) <= a.pageSize
	if !lastPage {
		pending = pending[:a.pageSize]
	}

	// Phase 2: fetch the CSAF documents in this page
	fetchedAt := time.Now().UTC()
	var allPatches []feed.CanonicalPatch
	var unreadable feed.UnreadableRecords
	var interrupted error

	for i, entry := range pending {
		if i > 0 && time.Since(fetchedAt) >= a.pageBudget {
			pending, lastPage = pending[:i], false
			break
		}
		doc, err := a.fetchDocument(ctx, entry.Path)
		if err != nil {
			if i == 0 {
				return nil, err
			}
			pending, lastPage, interrupted = pending[:i], false, err
			break
		}
		countUnreadable(doc, entry.Path, &unreadable)
		allPatches = append(allPatches, csafToPatches(doc)...)
	}

	// The cursor names the last file read. On the last page that is the
	// newest file listed.
	last := pending[len(pending)-1]
	nextCursor := Cursor{LastUpdated: last.Timestamp, LastPath: last.Path, CaughtUp: lastPage}
	nextCursorJSON, err := json.Marshal(nextCursor)
	if err != nil {
		return nil, fmt.Errorf("msrc: marshal cursor: %w", err)
	}

	return &feed.FetchResult{
		Patches:     allPatches,
		Unreadable:  unreadable,
		Interrupted: interrupted,
		SourceMeta: feed.SourceMeta{
			SourceName: SourceName,
			FetchedAt:  fetchedAt,
		},
		NextCursor: nextCursorJSON,
		LastPage:   lastPage,
	}, nil
}

// fetchDocument downloads and parses the CSAF document at path, relative to baseURL.
func (a *Adapter) fetchDocument(ctx context.Context, path string) (*csaf.Document, error) {
	if err := a.rateLimiter.Wait(ctx); err != nil {
		return nil, fmt.Errorf("msrc: rate limit: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+path, nil)
	if err != nil {
		return nil, fmt.Errorf("msrc: build csaf request for %s: %w", path, err)
	}
	req.Header.Set("Accept", "application/json")

	resp, err := feed.Do(a.client, req)
	if err != nil {
		return nil, fmt.Errorf("msrc: fetch csaf %s: %w", path, err)
	}
	defer resp.Body.Close() //nolint:errcheck

	if resp.StatusCode != http.StatusOK {
		io.Copy(io.Discard, resp.Body) //nolint:errcheck,gosec // drain for connection reuse
		return nil, fmt.Errorf("msrc: csaf %s HTTP %d", path, resp.StatusCode)
	}

	body, err := io.ReadAll(feed.LimitBody(resp.Body, maxCSAFDocSize))
	if err != nil {
		return nil, fmt.Errorf("msrc: read csaf %s: %w", path, err)
	}
	doc, err := parseCSAFDocument(body)
	if err != nil {
		return nil, fmt.Errorf("msrc: parse csaf %s: %w", path, feed.WithoutValues(err))
	}
	return doc, nil
}

// compareEntry orders a changes.csv entry against the cursor by timestamp, then
// path. It returns a positive number when the entry comes after the cursor. An
// empty cursor comes before every entry.
func compareEntry(entry changeEntry, cur Cursor) int {
	return cmp.Or(cmp.Compare(entry.Timestamp, cur.LastUpdated), cmp.Compare(entry.Path, cur.LastPath))
}
