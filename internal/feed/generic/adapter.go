// ABOUTME: Config-driven generic feed adapter implementing feed.Adapter.
// ABOUTME: Fetches JSON/CSAF from configurable URLs with gjson field mapping, pagination, and auth.
package generic

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/tidwall/gjson"
	"golang.org/x/time/rate"

	"github.com/scarson/cvert-ops/internal/feed"
)

// maxResponseSize caps body reads to prevent OOM from malicious/oversized responses.
const maxResponseSize = 50 << 20 // 50 MB

// linkNextRe extracts the URL from a Link header with rel="next".
var linkNextRe = regexp.MustCompile(`<([^>]+)>;\s*rel="next"`)

// cursor tracks pagination state between Fetch calls.
type cursor struct {
	// Page is the 1-based page number for offset pagination.
	Page int `json:"page,omitempty"`
	// CursorValue is the opaque cursor string for cursor pagination.
	CursorValue string `json:"cursor_value,omitempty"`
	// NextURL is the absolute URL for link-header pagination.
	NextURL string `json:"next_url,omitempty"`
}

// Adapter implements feed.Adapter for config-driven generic feeds.
type Adapter struct {
	cfg         *Config
	client      *http.Client
	rateLimiter *rate.Limiter
	// maxBody caps a response body; a longer body is an error.
	maxBody int64
	// pageBudget bounds how long a CSAF index page visits documents
	// while it holds no patch.
	pageBudget time.Duration
}

// NewAdapter creates a generic feed adapter from a parsed config.
// Pass nil client to use a default client with the configured timeout.
// Requests carry the project User-Agent. A CSAF feed with an index follows
// only redirects that stay https on the same origin (checkCSAFRedirect), and any
// other feed with a credential only those on the same origin (feed.RedirectOnOrigin).
func NewAdapter(cfg *Config, client *http.Client) *Adapter {
	timeout := 30 * time.Second
	if d, err := time.ParseDuration(cfg.Timeout); err == nil && d > 0 {
		timeout = d
	}

	if client == nil {
		client = &http.Client{Timeout: timeout}
	} else {
		// Shallow copy to avoid mutating the caller's client.
		c := *client
		if c.Timeout == 0 {
			c.Timeout = timeout
		}
		client = &c
	}
	client = feed.WrapClientWithUA(client)

	rl := float64(1)
	if cfg.RateLimit > 0 {
		rl = cfg.RateLimit
	}

	a := &Adapter{
		cfg:         cfg,
		client:      client,
		rateLimiter: rate.NewLimiter(rate.Limit(rl), 1),
		maxBody:     maxResponseSize,
		pageBudget:  feed.PageBudget,
	}
	switch {
	case cfg.Format == "csaf" && cfg.csafIndex() != csafIndexDocument:
		client.CheckRedirect = a.checkCSAFRedirect
	case a.sendsCredential():
		client.CheckRedirect = feed.RedirectOnOrigin
	}
	return a
}

// Fetch retrieves one page of CVE data from the configured URL. It implements
// feed.Adapter. The cursor encodes pagination state; pass nil for the first page.
func (a *Adapter) Fetch(ctx context.Context, cursorJSON json.RawMessage) (*feed.FetchResult, error) {
	if a.cfg.Format == "csaf" {
		if a.cfg.csafIndex() == csafIndexDocument {
			return a.fetchCSAF(ctx)
		}
		return a.fetchCSAFIndex(ctx, cursorJSON)
	}
	return a.fetchJSON(ctx, cursorJSON)
}

func (a *Adapter) fetchJSON(ctx context.Context, cursorJSON json.RawMessage) (*feed.FetchResult, error) {
	var cur cursor
	if len(cursorJSON) > 0 {
		if err := json.Unmarshal(cursorJSON, &cur); err != nil {
			return nil, fmt.Errorf("generic %s: parse cursor: %w", a.cfg.Name, err)
		}
	}

	// A stored page address can be from before the operator changed the feed's URL or gave it a
	// credential. An error would repeat on every run, so the feed starts over.
	if stored, err := url.Parse(cur.NextURL); cur.NextURL != "" && (err != nil || !a.mayRequest(stored)) {
		slog.WarnContext(ctx, "generic feed: the stored next page is not on the feed's origin, starting from the first page",
			"feed", a.cfg.Name)
		cur = cursor{}
	}

	// Wait for rate limiter.
	if err := a.rateLimiter.Wait(ctx); err != nil {
		return nil, fmt.Errorf("generic %s: rate limit: %w", a.cfg.Name, err)
	}

	// Build request URL with pagination params.
	reqURL := a.buildURL(&cur)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return nil, fmt.Errorf("generic %s: build request: %w", a.cfg.Name, err)
	}
	a.applyAuth(req)

	resp, err := feed.Do(a.client, req)
	if err != nil {
		return nil, fmt.Errorf("generic %s: fetch: %w", a.cfg.Name, err)
	}
	defer resp.Body.Close() //nolint:errcheck

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("generic %s: HTTP %d from %s", a.cfg.Name, resp.StatusCode, addressForError(req.URL))
	}
	if resp.StatusCode == http.StatusNoContent {
		return a.endOfFeed(), nil
	}

	// Reject non-JSON responses early to avoid silent parse failures.
	ct := resp.Header.Get("Content-Type")
	if ct != "" && !strings.Contains(ct, "json") {
		return nil, fmt.Errorf("generic %s: unexpected content-type %.100q from %s", a.cfg.Name, ct, addressForError(req.URL))
	}

	// Simple root paths (no dots) use streaming JSON parse to avoid buffering
	// the full response body. Nested root paths require the buffered gjson approach.
	// Also fall back to buffered when cursor pagination uses a nested cursor path,
	// since the streaming path can only read sibling keys at the root level.
	canStream := !strings.Contains(a.cfg.Mapping.Root, ".")
	if canStream && a.cfg.Pagination.Type == "cursor" && strings.Contains(a.cfg.Pagination.CursorPath, ".") {
		canStream = false
	}
	if canStream {
		return a.fetchJSONStream(ctx, resp, &cur)
	}
	return a.fetchJSONBuffered(ctx, resp, &cur)
}

// addressForError returns u without its password, and only the start of a long one: the next page's
// address comes from the feed.
func addressForError(u *url.URL) string {
	const limit = 300
	address := u.Redacted()
	if len(address) > limit {
		return strings.ToValidUTF8(address[:limit], "") + "…"
	}
	return address
}

// fetchJSONBuffered reads the entire response body and uses gjson to extract records.
// Used for nested root paths (e.g. "data.items") that require full-body access.
func (a *Adapter) fetchJSONBuffered(_ context.Context, resp *http.Response, cur *cursor) (*feed.FetchResult, error) {
	body, err := io.ReadAll(feed.LimitBody(resp.Body, a.maxBody))
	if err != nil {
		return nil, fmt.Errorf("generic %s: read body: %w", a.cfg.Name, err)
	}
	// gjson reads what it can of a body that ends early, so the records and the
	// next page's cursor after the cut would be missed without an error.
	if !gjson.ValidBytes(body) {
		return nil, fmt.Errorf("generic %s: body is not complete, valid JSON", a.cfg.Name)
	}

	// Extract the array of records using the configured gjson root path.
	rootResult := gjson.GetBytes(body, a.cfg.Mapping.Root)
	if rootResult.Exists() && rootResult.Type != gjson.Null && !rootResult.IsArray() {
		return nil, a.errRootNotArray()
	}
	if !rootResult.Exists() {
		return a.pageWithoutRoot(cur, cveMention.Match(body))
	}
	if !rootResult.IsArray() {
		return a.endOfFeed(), nil // null
	}

	var records pageRecords
	rootResult.ForEach(func(_, record gjson.Result) bool {
		a.addRecord(&records, record)
		return true
	})
	records.malformed.log(a.cfg.Name)

	// Determine pagination state using raw record count (before CVE ID filtering)
	// so that filtered-out records don't cause premature last-page detection.
	lastPage, nextCur, err := a.nextPage(body, resp, cur, records.count)
	if err != nil {
		return nil, err
	}

	nextCurJSON, _ := json.Marshal(nextCur)
	return &feed.FetchResult{
		Patches:      records.patches,
		MalformedIDs: records.malformed.count,
		Unreadable:   records.unreadable,
		SourceMeta:   feed.SourceMeta{SourceName: a.cfg.Name, FetchedAt: time.Now().UTC()},
		NextCursor:   nextCurJSON,
		LastPage:     lastPage,
	}, nil
}

// fetchJSONStream parses the response using json.Decoder to avoid buffering the full
// body. It streams through a top-level JSON object, processing the array at the
// configured root key element-by-element.
func (a *Adapter) fetchJSONStream(_ context.Context, resp *http.Response, cur *cursor) (*feed.FetchResult, error) {
	dec := json.NewDecoder(feed.LimitBody(resp.Body, a.maxBody))

	// Expect opening '{' of top-level object.
	if err := feed.ExpectDelim(dec, '{'); err != nil {
		return nil, fmt.Errorf("generic %s: stream: read object open: %w", a.cfg.Name, err)
	}

	// Determine if cursor path is a simple sibling key (no dots) that we can
	// read during streaming.
	cursorKey := ""
	if a.cfg.Pagination.Type == "cursor" && !strings.Contains(a.cfg.Pagination.CursorPath, ".") {
		cursorKey = a.cfg.Pagination.CursorPath
	}

	var records pageRecords
	var nextCursorValue string
	foundRoot, rootIsNull := false, false
	mentionsCVE := false // outside the root array

	// Iterate over top-level keys.
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("generic %s: stream: read key: %w", a.cfg.Name, err)
		}
		key, ok := keyTok.(string)
		if !ok {
			return nil, fmt.Errorf("generic %s: stream: expected string key, got %T", a.cfg.Name, keyTok)
		}

		switch {
		case key == a.cfg.Mapping.Root:
			foundRoot = true
			// Consume '[' opening the array, or null in its place.
			arrTok, err := dec.Token()
			if err != nil {
				return nil, fmt.Errorf("generic %s: stream: read array open: %w", a.cfg.Name, err)
			}
			if rootIsNull = arrTok == nil; rootIsNull {
				continue
			}
			if arrTok != json.Delim('[') {
				return nil, a.errRootNotArray()
			}

			for dec.More() {
				var raw json.RawMessage
				if err := dec.Decode(&raw); err != nil {
					return nil, fmt.Errorf("generic %s: stream: decode record: %w", a.cfg.Name, err)
				}
				a.addRecord(&records, gjson.ParseBytes(raw))
			}

			// Consume ']' closing the array.
			if _, err := dec.Token(); err != nil {
				return nil, fmt.Errorf("generic %s: stream: read array close: %w", a.cfg.Name, err)
			}

		case cursorKey != "" && key == cursorKey:
			// Read the cursor value — decode as RawMessage then coerce to string
			// so numeric cursors (e.g. 42) work the same as the buffered gjson path.
			var rawVal json.RawMessage
			if err := dec.Decode(&rawVal); err != nil {
				return nil, fmt.Errorf("generic %s: stream: decode cursor value: %w", a.cfg.Name, err)
			}
			nextCursorValue = gjson.ParseBytes(rawVal).String()

		default:
			// Skip unknown keys.
			var skip json.RawMessage
			if err := dec.Decode(&skip); err != nil {
				return nil, fmt.Errorf("generic %s: stream: skip key %q: %w", a.cfg.Name, feed.CutForLog(key), err)
			}
			mentionsCVE = mentionsCVE || cveMention.Match(skip)
		}
	}

	// More reports false on a read error too, so a body that ends between two
	// members stops the loop above as the closing brace does.
	if err := feed.ExpectDelim(dec, '}'); err != nil {
		return nil, fmt.Errorf("generic %s: stream: read object close: %w", a.cfg.Name, err)
	}

	records.malformed.log(a.cfg.Name)

	if !foundRoot {
		return a.pageWithoutRoot(cur, mentionsCVE)
	}
	if rootIsNull {
		return a.endOfFeed(), nil
	}

	lastPage, nextCur, err := a.nextPageFromStream(nextCursorValue, resp, cur, records.count)
	if err != nil {
		return nil, err
	}

	nextCurJSON, _ := json.Marshal(nextCur)
	return &feed.FetchResult{
		Patches:      records.patches,
		MalformedIDs: records.malformed.count,
		Unreadable:   records.unreadable,
		SourceMeta:   feed.SourceMeta{SourceName: a.cfg.Name, FetchedAt: time.Now().UTC()},
		NextCursor:   nextCurJSON,
		LastPage:     lastPage,
	}, nil
}

func (a *Adapter) errRootNotArray() error {
	return fmt.Errorf("generic %s: the value at the root path %q is not an array", a.cfg.Name, a.cfg.Mapping.Root)
}

// cveMention finds a CVE ID anywhere in a text.
var cveMention = regexp.MustCompile(`CVE-\d{4}-\d`)

// pageWithoutRoot returns the result of a page that has nothing at the root path. Some
// sources leave the array out when they have no records to list, or past the last page. A
// first page that names a CVE somewhere else is a feed whose layout has changed: read as an
// empty one, that would go unnoticed.
func (a *Adapter) pageWithoutRoot(cur *cursor, mentionsCVE bool) (*feed.FetchResult, error) {
	if *cur == (cursor{}) {
		if mentionsCVE {
			return nil, fmt.Errorf("generic %s: the first page names CVEs but has nothing at the root path %q", a.cfg.Name, a.cfg.Mapping.Root)
		}
		slog.Warn("generic feed: nothing at the root path, reading the feed as empty", //nolint:gosec // G706: values from admin config
			"feed", a.cfg.Name, "root", a.cfg.Mapping.Root)
	}
	return a.endOfFeed(), nil
}

// endOfFeed returns the result of a page without records, after which there are no pages.
func (a *Adapter) endOfFeed() *feed.FetchResult {
	nextCursor, _ := json.Marshal(cursor{})
	return &feed.FetchResult{
		SourceMeta: feed.SourceMeta{SourceName: a.cfg.Name, FetchedAt: time.Now().UTC()},
		NextCursor: nextCursor,
		LastPage:   true,
	}
}

// pageRecords collects the records of one page of a JSON feed.
type pageRecords struct {
	count      int // every element of the array
	patches    []feed.CanonicalPatch
	malformed  malformedIDs
	unreadable feed.UnreadableRecords
}

var errNoFields = errors.New("the record is neither an object nor an array")

// addRecord maps an element of the array and adds it to the page. An object without a CVE
// ID is passed over, because a feed can list advisories that have no CVE. An element that
// has no fields to map, and is not itself the CVE ID, is unreadable.
func (a *Adapter) addRecord(page *pageRecords, record gjson.Result) {
	page.count++
	patch := a.mapRecord(record)
	switch {
	case feed.IsCVEID(patch.CVEID):
		page.patches = append(page.patches, patch)
	case patch.CVEID == "" && !record.IsObject() && !record.IsArray():
		page.unreadable.Add(slog.Default(), "generic feed: skipping unreadable record", errNoFields,
			"feed", a.cfg.Name, "position", page.count)
	default:
		page.malformed.add(patch.CVEID)
	}
}

// maxLoggedMalformedIDs is how many malformed CVE IDs the warning about a page names.
const maxLoggedMalformedIDs = 5

// malformedIDs collects the records of one page that name a CVE ID which is not one.
type malformedIDs struct {
	count int
	first []string // the first few, cut for the log
}

// add records an ID that is not a CVE ID. A record without an ID is not malformed: a feed
// can list advisories that have no CVE.
func (m *malformedIDs) add(id string) {
	if id == "" {
		return
	}
	m.count++
	if len(m.first) < maxLoggedMalformedIDs {
		m.first = append(m.first, feed.CutForLog(id))
	}
}

// log warns about the page's malformed IDs, if it has any.
func (m *malformedIDs) log(feedName string) {
	if m.count == 0 {
		return
	}
	slog.Warn("generic feed: records with a malformed CVE ID left out",
		"feed", feedName, "records", m.count, "cve_ids", m.first)
}

// buildURL constructs the request URL with pagination query parameters.
func (a *Adapter) buildURL(cur *cursor) string {
	switch a.cfg.Pagination.Type {
	case "link-header":
		if cur.NextURL != "" {
			return cur.NextURL
		}
		return a.cfg.URL

	case "offset":
		page := cur.Page
		if page == 0 {
			page = 1
		}
		sep := "?"
		if strings.Contains(a.cfg.URL, "?") {
			sep = "&"
		}
		u := a.cfg.URL
		if a.cfg.Pagination.PageParam != "" {
			u += fmt.Sprintf("%s%s=%d", sep, a.cfg.Pagination.PageParam, page)
			sep = "&"
		}
		if a.cfg.Pagination.SizeParam != "" && a.cfg.Pagination.PageSize > 0 {
			u += fmt.Sprintf("%s%s=%d", sep, a.cfg.Pagination.SizeParam, a.cfg.Pagination.PageSize)
		}
		return u

	case "cursor":
		if cur.CursorValue == "" {
			return a.cfg.URL
		}
		sep := "?"
		if strings.Contains(a.cfg.URL, "?") {
			sep = "&"
		}
		return a.cfg.URL + fmt.Sprintf("%s%s=%s", sep, a.cfg.Pagination.CursorParam, url.QueryEscape(cur.CursorValue))

	default:
		return a.cfg.URL
	}
}

// nextPage computes whether this is the last page and the cursor for the next Fetch call.
func (a *Adapter) nextPage(body []byte, resp *http.Response, cur *cursor, patchCount int) (lastPage bool, next cursor, err error) {
	switch a.cfg.Pagination.Type {
	case "offset":
		lastPage, next = a.nextOffsetPage(cur, patchCount)
		return lastPage, next, nil

	case "cursor":
		nextVal := gjson.GetBytes(body, a.cfg.Pagination.CursorPath).String()
		if nextVal == "" {
			return true, cursor{}, nil
		}
		return false, cursor{CursorValue: nextVal}, nil

	case "link-header":
		return a.linkedPage(resp)

	default:
		// "none" or unset — single request.
		return true, cursor{}, nil
	}
}

// nextPageFromStream computes pagination state using a cursor value extracted
// during streaming (instead of from the buffered body). For offset and
// link-header pagination, delegates to the same logic as nextPage. For cursor
// pagination with a nested CursorPath (dots), returns lastPage=true since the
// streaming path cannot read nested cursor values.
func (a *Adapter) nextPageFromStream(nextCursorValue string, resp *http.Response, cur *cursor, patchCount int) (lastPage bool, next cursor, err error) {
	switch a.cfg.Pagination.Type {
	case "offset":
		lastPage, next = a.nextOffsetPage(cur, patchCount)
		return lastPage, next, nil

	case "cursor":
		if strings.Contains(a.cfg.Pagination.CursorPath, ".") {
			// Nested cursor path — streaming couldn't extract it.
			return true, cursor{}, nil
		}
		if nextCursorValue == "" {
			return true, cursor{}, nil
		}
		return false, cursor{CursorValue: nextCursorValue}, nil

	case "link-header":
		return a.linkedPage(resp)

	default:
		return true, cursor{}, nil
	}
}

// linkedPage reads the next page's address from the Link header of resp. A feed that sends a
// credential cannot name a page on another origin, which would get the credential.
func (a *Adapter) linkedPage(resp *http.Response) (lastPage bool, next cursor, err error) {
	m := linkNextRe.FindStringSubmatch(resp.Header.Get("Link"))
	if m == nil {
		return true, cursor{}, nil
	}
	// A relative link is relative to the page that holds it, which a redirect can have moved.
	link, err := resp.Request.URL.Parse(m[1])
	if err != nil {
		// The error holds the whole link, which can be of any length.
		return false, cursor{}, fmt.Errorf("generic %s: the next link is no valid URL: %q", a.cfg.Name, feed.CutForLog(m[1]))
	}
	if !a.mayRequest(link) {
		return false, cursor{}, fmt.Errorf("generic %s: next link to %s leaves the origin of a feed with a credential",
			a.cfg.Name, feed.OriginForLog(link))
	}
	link.User = nil // a relative link takes over the page's, and the cursor is stored
	return false, cursor{NextURL: link.String()}, nil
}

// sendsCredential reports whether the feed's requests carry a credential (applyAuth).
func (a *Adapter) sendsCredential() bool {
	return a.cfg.Auth.Type != "" && a.cfg.Auth.Type != "none"
}

// mayRequest reports whether the feed can request page: one that sends a credential stays on the
// origin of its configured URL.
func (a *Adapter) mayRequest(page *url.URL) bool {
	if !a.sendsCredential() {
		return true
	}
	configured, err := url.Parse(a.cfg.URL)
	return err == nil && feed.SameOrigin(page, configured)
}

// nextOffsetPage returns the cursor for the page after cur under offset
// pagination, and whether cur's page was the last: it held no records, or
// fewer than page_size when page_size is set. recordCount counts the page's
// records before records without a CVE ID are dropped. The cursor after the last
// page is empty, so the next run reads the feed from page 1.
func (a *Adapter) nextOffsetPage(cur *cursor, recordCount int) (lastPage bool, next cursor) {
	if recordCount == 0 || (a.cfg.Pagination.PageSize > 0 && recordCount < a.cfg.Pagination.PageSize) {
		return true, cursor{}
	}
	return false, cursor{Page: max(cur.Page, 1) + 1}
}

// mapScore reads the CVSS score mapped to field. It returns nil when the field
// is unmapped or absent, and drops a non-finite score with a warning: gjson's
// Float parses a string value with strconv.ParseFloat, which accepts NaN and
// infinity spellings, and turns a number too large for float64 into +Inf. A
// non-finite score cannot be marshaled to JSON, so merge.Ingest would
// refuse the whole record.
func (a *Adapter) mapScore(raw, field, cveID string) *float64 {
	path, ok := a.cfg.Mapping.Fields[field]
	if !ok {
		return nil
	}
	v := gjson.Get(raw, path)
	if !v.Exists() {
		return nil
	}
	f := v.Float()
	if math.IsNaN(f) || math.IsInf(f, 0) {
		slog.Warn("generic feed: dropping non-finite CVSS score",
			"feed", a.cfg.Name, "cve_id", feed.CutForLog(cveID), "field", field, "score_raw", feed.CutForLog(v.Raw))
		return nil
	}
	return &f
}

// mapRecord converts a single gjson Result (one array element) to a CanonicalPatch.
func (a *Adapter) mapRecord(record gjson.Result) feed.CanonicalPatch {
	raw := record.Raw
	p := feed.CanonicalPatch{
		CVEID: strings.TrimSpace(feed.StripNullBytes(gjson.Get(raw, a.cfg.Mapping.Fields["cve_id"]).String())),
	}

	if path, ok := a.cfg.Mapping.Fields["description"]; ok {
		if v := gjson.Get(raw, path); v.Exists() {
			s := feed.StripNullBytes(v.String())
			p.DescriptionPrimary = &s
		}
	}

	if path, ok := a.cfg.Mapping.Fields["severity"]; ok {
		if v := gjson.Get(raw, path); v.Exists() {
			s := feed.StripNullBytes(v.String())
			p.Severity = &s
		}
	}

	p.CVSSv3Score = a.mapScore(raw, "cvss_v3_score", p.CVEID)

	if path, ok := a.cfg.Mapping.Fields["cvss_v3_vector"]; ok {
		if v := gjson.Get(raw, path); v.Exists() {
			s := feed.StripNullBytes(v.String())
			p.CVSSv3Vector = &s
		}
	}

	p.CVSSv4Score = a.mapScore(raw, "cvss_v4_score", p.CVEID)

	if path, ok := a.cfg.Mapping.Fields["cvss_v4_vector"]; ok {
		if v := gjson.Get(raw, path); v.Exists() {
			s := feed.StripNullBytes(v.String())
			p.CVSSv4Vector = &s
		}
	}

	if path, ok := a.cfg.Mapping.Fields["date_published"]; ok {
		if v := gjson.Get(raw, path); v.Exists() {
			if t := feed.ParseTimePtr(v.String()); t != nil {
				p.DatePublished = t
			}
		}
	}

	if path, ok := a.cfg.Mapping.Fields["date_modified"]; ok {
		if v := gjson.Get(raw, path); v.Exists() {
			if t := feed.ParseTimePtr(v.String()); t != nil {
				p.DateModified = t
			}
		}
	}

	if path, ok := a.cfg.Mapping.Fields["references"]; ok {
		if v := gjson.Get(raw, path); v.Exists() && v.IsArray() {
			v.ForEach(func(_, item gjson.Result) bool {
				url := feed.StripNullBytes(item.String())
				if url != "" {
					p.References = append(p.References, feed.ReferenceEntry{URL: url})
				}
				return true
			})
		}
	}

	if path, ok := a.cfg.Mapping.Fields["raw_payload"]; ok {
		if v := gjson.Get(raw, path); v.Exists() {
			p.RawPayload = json.RawMessage(v.Raw)
		}
	}

	return p
}

// applyAuth sets authentication headers on the request based on config.
func (a *Adapter) applyAuth(req *http.Request) {
	switch a.cfg.Auth.Type {
	case "bearer":
		token := os.Getenv(a.cfg.Auth.TokenEnv)
		if token == "" {
			if a.cfg.Auth.TokenEnv != "" {
				slog.Warn("generic feed: auth env var not set, sending request without auth", //nolint:gosec // G706: values from admin config, not user input
					"feed", a.cfg.Name, "env_var", a.cfg.Auth.TokenEnv)
			}
			return
		}
		req.Header.Set("Authorization", "Bearer "+token)

	case "basic":
		user := os.Getenv(a.cfg.Auth.UsernameEnv)
		pass := os.Getenv(a.cfg.Auth.PasswordEnv)
		if user == "" && pass == "" {
			slog.Warn("generic feed: auth env vars not set, sending request without auth", //nolint:gosec // G706: values from admin config, not user input
				"feed", a.cfg.Name)
			return
		}
		req.SetBasicAuth(user, pass)

	case "header":
		value := os.Getenv(a.cfg.Auth.HeaderValueEnv)
		if value == "" {
			if a.cfg.Auth.HeaderValueEnv != "" {
				slog.Warn("generic feed: auth env var not set, sending request without auth", //nolint:gosec // G706: values from admin config, not user input
					"feed", a.cfg.Name, "env_var", a.cfg.Auth.HeaderValueEnv)
			}
			return
		}
		req.Header.Set(a.cfg.Auth.HeaderName, value)
	}
}

// fetchCSAF fetches a CSAF document and converts it to CanonicalPatches using
// the shared CSAF parser.
func (a *Adapter) fetchCSAF(ctx context.Context) (*feed.FetchResult, error) {
	resp, err := a.get(ctx, a.cfg.URL, nil)
	if err != nil {
		return nil, fmt.Errorf("generic %s: fetch: %w", a.cfg.Name, err)
	}
	defer resp.Body.Close() //nolint:errcheck

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("generic %s: HTTP %d", a.cfg.Name, resp.StatusCode)
	}

	body, err := io.ReadAll(feed.LimitBody(resp.Body, a.maxBody))
	if err != nil {
		return nil, fmt.Errorf("generic %s: read CSAF: %w", a.cfg.Name, err)
	}
	doc, err := documentPatches(body, a.cfg.URL)
	if err != nil {
		return nil, fmt.Errorf("generic %s: parse CSAF: %w", a.cfg.Name, err)
	}

	doc.malformed.log(a.cfg.Name)

	cursorJSON, _ := json.Marshal(cursor{})

	return &feed.FetchResult{
		Patches:      doc.patches,
		MalformedIDs: doc.malformed.count,
		SourceMeta:   feed.SourceMeta{SourceName: a.cfg.Name, FetchedAt: time.Now().UTC()},
		NextCursor:   cursorJSON,
		LastPage:     true, // CSAF is always single-document.
	}, nil
}

// ensure Adapter implements feed.Adapter.
var _ feed.Adapter = (*Adapter)(nil)
