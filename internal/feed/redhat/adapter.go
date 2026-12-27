// ABOUTME: Feed adapter for the Red Hat Security Data API.
// ABOUTME: Walks the full CVE list once, then fetches again the CVEs changes.csv lists as changed.
package redhat

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/time/rate"

	"github.com/scarson/cvert-ops/internal/feed"
)

const (
	// SourceName is the canonical feed name stored in cve_sources.
	SourceName = "redhat"

	// baseURL is the Red Hat Security Data API base endpoint.
	baseURL = "https://access.redhat.com/hydra/rest/securitydata/"

	// listPageSize is the number of CVEs per list page.
	listPageSize = 100

	// changesPageSize is how many changed CVEs one page fetches. At the rate
	// limit, 100 take about 50 seconds, inside the ingest handler's per-page
	// time reserve.
	changesPageSize = 100

	// maxNotHeldPerFetch ends a Fetch that found no record among this many
	// changed CVEs. At the rate limit they take over 4 minutes of a job's 10. The
	// longest such run in changes.csv was 269 on 2026-12-22.
	maxNotHeldPerFetch = 500

	// minNotHeldToFail is how many CVEs, all answered with 404, show that the API
	// is not serving records rather than that it does not hold those CVEs.
	minNotHeldToFail = 100

	// maxListSize caps the CVE list response body to prevent OOM from malformed responses.
	maxListSize = 5 << 20 // 5 MB

	// maxDetailSize caps the detail response body to prevent OOM from malformed responses.
	maxDetailSize = 10 << 20 // 10 MB
)

// Cursor is the JSON-serializable sync state for the Red Hat adapter.
//
// The first run walks the API's CVE list page by page. Every later run is a
// pass over changes.csv from ChangedAt to its end. A cursor with neither a walk
// nor a position in changes.csv starts a walk, whatever else it holds: nothing
// then says which stored CVEs are current.
type Cursor struct {
	// Page is the next list page of the walk.
	Page int `json:"page,omitempty"`
	// PageRead is how many entries of that list page the walk has read. The list is newest
	// first, so CVEs added since then move entries back, and some are read again.
	PageRead int `json:"page_read,omitempty"`
	// ChangedAt and ChangedCVE name the last change merged. Changes are merged
	// in (time, CVE ID) order, and several can share a time. Between passes
	// ChangedAt is where the next pass starts, and ChangedCVE is empty.
	ChangedAt  time.Time `json:"changed_at,omitzero"`
	ChangedCVE string    `json:"changed_cve,omitempty"`
	// NextPass is where the pass after the current walk or pass starts. It is
	// set from changes.csv when the walk or pass begins and kept across jobs, so
	// a change made at any time during it is seen by the next pass.
	NextPass time.Time `json:"next_pass,omitzero"`
	// CaughtUp is true once a walk has reached its last list page. A cleared
	// cursor starts false, so a refill reports Red Hat data as incomplete until
	// it finishes.
	CaughtUp bool `json:"caught_up,omitempty"`
}

// Adapter implements feed.Adapter for the Red Hat Security Data API.
type Adapter struct {
	client      *http.Client
	rateLimiter *rate.Limiter
	log         *slog.Logger
	pageSize    int // changed CVEs per page
	pageBudget  time.Duration

	// changes is the changes.csv of the current pass, held so that a run of
	// several pages downloads it once. The ingest handler makes an adapter per run.
	changes *changeList
}

// New creates a Red Hat adapter. Pass nil client to use http.DefaultClient.
func New(client *http.Client) *Adapter {
	if client == nil {
		client = http.DefaultClient
	}
	return &Adapter{
		client:      feed.WrapClientWithUA(client),
		rateLimiter: rate.NewLimiter(rate.Every(500*time.Millisecond), 1),
		log:         slog.Default(),
		pageSize:    changesPageSize,
		pageBudget:  feed.PageBudget,
	}
}

// listEntry represents a single CVE in the Red Hat list endpoint response.
type listEntry struct {
	CVE string `json:"CVE"`
}

// detailRecord represents the full Red Hat CVE detail response.
type detailRecord struct {
	Name            string              `json:"name"`
	ThreatSeverity  string              `json:"threat_severity"`
	PublicDate      string              `json:"public_date"`
	CWE             string              `json:"cwe"`
	CVSS3           *cvss3Info          `json:"cvss3"`
	Details         []string            `json:"details"`
	References      []string            `json:"references"`
	Bugzilla        *bugzillaInfo       `json:"bugzilla"`
	AffectedRelease affectedReleaseList `json:"affected_release"`
	PackageState    packageStateList    `json:"package_state"`
	Mitigation      *mitigationInfo     `json:"mitigation"`
	UpstreamFix     string              `json:"upstream_fix"`
}

type cvss3Info struct {
	BaseScore     string `json:"cvss3_base_score"`
	ScoringVector string `json:"cvss3_scoring_vector"`
}

type bugzillaInfo struct {
	ID          string `json:"id"`
	URL         string `json:"url"`
	Description string `json:"description"`
}

type affectedRelease struct {
	ProductName string `json:"product_name"`
	// ReleaseDate is the date Red Hat released the advisory for this product,
	// as Red Hat sends it (RFC 3339, for example "2025-12-24T00:00:00Z").
	ReleaseDate string `json:"release_date"`
	Advisory    string `json:"advisory"`
	CPE         string `json:"cpe"`
	Package     string `json:"package"`
}

// affectedReleaseList handles the Red Hat API quirk where affected_release
// can be either a JSON array or a single object (when exactly one entry exists).
type affectedReleaseList []affectedRelease

func (l *affectedReleaseList) UnmarshalJSON(data []byte) error {
	var arr []affectedRelease
	if err := json.Unmarshal(data, &arr); err == nil {
		*l = arr
		return nil
	}
	var single affectedRelease
	if err := json.Unmarshal(data, &single); err != nil {
		return err
	}
	*l = affectedReleaseList{single}
	return nil
}

type packageState struct {
	ProductName string `json:"product_name"`
	FixState    string `json:"fix_state"`
	CPE         string `json:"cpe"`
	PackageName string `json:"package_name"`
}

// packageStateList handles the Red Hat API quirk where package_state
// can be either a JSON array or a single object (when exactly one entry exists).
type packageStateList []packageState

func (l *packageStateList) UnmarshalJSON(data []byte) error {
	var arr []packageState
	if err := json.Unmarshal(data, &arr); err == nil {
		*l = arr
		return nil
	}
	var single packageState
	if err := json.Unmarshal(data, &single); err != nil {
		return err
	}
	*l = packageStateList{single}
	return nil
}

type mitigationInfo struct {
	Value string `json:"value"`
}

// fixStatePriority maps fix state strings to severity rankings.
// Lower number = more severe. States not in the map get priority 0 (worst).
// "Out of support scope" ranks below "Will not fix" and above "Fix deferred": no
// fix is coming in either of the first two, but an out-of-support product was not
// assessed, while "Will not fix" is an assessed decision. A deferred fix may
// still ship.
var fixStatePriority = map[string]int{
	"Affected":             1,
	"Will not fix":         2,
	"Out of support scope": 3,
	"Fix deferred":         4,
	"Under investigation":  5,
	"Not affected":         6,
}

// readFixState returns the fixStatePriority spelling of a fix_state Red Hat sent,
// whatever its letter case and spacing. Any other value is returned as sent.
func readFixState(sent string) string {
	words := strings.Join(strings.Fields(sent), " ")
	for known := range fixStatePriority {
		if strings.EqualFold(words, known) {
			return known
		}
	}
	return sent
}

// parseListResponse decodes the Red Hat CVE list endpoint JSON array.
func parseListResponse(r io.Reader) ([]listEntry, error) {
	var entries []listEntry
	if err := json.NewDecoder(r).Decode(&entries); err != nil {
		return nil, fmt.Errorf("redhat: parse list: %w", feed.WithoutValues(err))
	}
	return entries, nil
}

// recordJSON returns the detail record in a response body. Red Hat's edge cache can hold a
// detail as one JSON string that has the record's JSON as its text, for as long as the entry
// lives. Any other body is returned as it is.
func recordJSON(body []byte) []byte {
	var text string
	if !bytes.HasPrefix(bytes.TrimSpace(body), []byte{'"'}) || json.Unmarshal(body, &text) != nil {
		return body
	}
	return []byte(text)
}

// parseDetailResponse decodes a Red Hat CVE detail JSON response.
func parseDetailResponse(r io.Reader) (*detailRecord, error) {
	var detail detailRecord
	if err := json.NewDecoder(r).Decode(&detail); err != nil {
		return nil, err
	}
	for i := range detail.PackageState {
		detail.PackageState[i].FixState = readFixState(detail.PackageState[i].FixState)
	}
	return &detail, nil
}

// detailToPatch converts a Red Hat detail record to a CanonicalPatch.
func detailToPatch(d detailRecord) feed.CanonicalPatch {
	cveID := strings.Clone(feed.StripNullBytes(d.Name))
	p := feed.CanonicalPatch{
		CVEID:    cveID,
		SourceID: cveID,
	}

	// Description from details[0]
	if len(d.Details) > 0 && d.Details[0] != "" {
		desc := strings.Clone(feed.StripNullBytes(d.Details[0]))
		p.DescriptionPrimary = &desc
	}

	// Date published from public_date
	p.DatePublished = feed.ParseTimePtr(d.PublicDate)

	// CVSS v3: score is a string in the API, needs parsing. ParseFloat accepts
	// NaN and infinity spellings; a non-finite score cannot be marshaled to JSON,
	// so merge.Ingest would refuse the whole record. Fetch logs the drop.
	if d.CVSS3 != nil && d.CVSS3.BaseScore != "" {
		score, err := strconv.ParseFloat(d.CVSS3.BaseScore, 64)
		if err == nil && !math.IsNaN(score) && !math.IsInf(score, 0) {
			p.CVSSv3Score = &score
			vec := strings.Clone(feed.StripNullBytes(d.CVSS3.ScoringVector))
			p.CVSSv3Vector = &vec
		}
	}

	// CWE: may be "CWE-NNN->CWE-MMM" chain format, take first
	if d.CWE != "" {
		cweID := d.CWE
		if idx := strings.Index(cweID, "->"); idx >= 0 {
			cweID = cweID[:idx]
		}
		cleaned := strings.Clone(feed.StripNullBytes(cweID))
		if cleaned != "" {
			p.CWEIDs = []string{cleaned}
		}
	}

	// References: bugzilla.url first, then references[]
	if d.Bugzilla != nil && d.Bugzilla.URL != "" {
		p.References = append(p.References, feed.ReferenceEntry{
			URL: strings.Clone(feed.StripNullBytes(d.Bugzilla.URL)),
		})
	}
	for _, ref := range d.References {
		if ref != "" {
			p.References = append(p.References, feed.ReferenceEntry{
				URL: strings.Clone(feed.StripNullBytes(ref)),
			})
		}
	}

	// Affected CPEs (dedup on normalized key). Red Hat sends CPE 2.2 URIs; a value
	// that is no CPE name is left out, and fetchDetail logs it.
	seen := make(map[string]struct{})
	for _, sent := range affectedProductCPEs(d) {
		cpe, ok := feed.NewAffectedCPE(sent)
		if !ok {
			continue
		}
		if _, dup := seen[cpe.CPENormalized]; dup {
			continue
		}
		seen[cpe.CPENormalized] = struct{}{}
		p.AffectedCPEs = append(p.AffectedCPEs, cpe)
	}

	// Vendor enrichment
	p.VendorEnrichment = buildVendorEnrichment(d)

	return p
}

// affectedProductCPEs returns the product CPEs of the entries that say a product is
// affected, as Red Hat sent them and once each: every affected_release, which is a
// shipped fix, and the package_state entries with an affected state. A product with
// one affected package is affected, whatever the state of its other packages.
func affectedProductCPEs(d detailRecord) []string {
	var cpes []string
	add := func(cpe string) {
		if cpe != "" && !slices.Contains(cpes, cpe) {
			cpes = append(cpes, cpe)
		}
	}
	for _, ar := range d.AffectedRelease {
		add(ar.CPE)
	}
	for _, ps := range d.PackageState {
		if isAffectedState(ps.FixState) {
			add(ps.CPE)
		}
	}
	return cpes
}

// isAffectedState reports whether a package_state fix_state says the product is
// affected. Red Hat's CSAF VEX files list the products it gives as "Affected", "Will
// not fix", "Fix deferred" and "Out of support scope" as known_affected, and
// those "Under investigation" under a status of their own: Red Hat has not decided
// yet, and its record changes when it does. A value Red Hat is not known to send
// counts as affected, as in the fix-status view: package_state holds no fixed
// package, and a missed alert is worse than one too many. fetchDetail logs it.
func isAffectedState(fixState string) bool {
	return fixState != "Not affected" && fixState != "Under investigation"
}

// unknownFixStates returns the fix states Red Hat is not known to send, once each.
func unknownFixStates(states []packageState) []string {
	var unknown []string
	for _, ps := range states {
		if _, known := fixStatePriority[ps.FixState]; !known && !slices.Contains(unknown, ps.FixState) {
			unknown = append(unknown, ps.FixState)
		}
	}
	return unknown
}

// buildVendorEnrichment extracts Red Hat-specific metadata.
// Returns nil if no enrichment data is available.
func buildVendorEnrichment(d detailRecord) *feed.VendorEnrichment {
	hasEnrichment := d.ThreatSeverity != "" || len(d.PackageState) > 0 ||
		d.Bugzilla != nil || len(d.AffectedRelease) > 0 ||
		(d.Mitigation != nil && d.Mitigation.Value != "") || d.UpstreamFix != ""

	if !hasEnrichment {
		return nil
	}

	enrichment := &feed.VendorEnrichment{}

	// VendorSeverity from threat_severity
	if d.ThreatSeverity != "" {
		sev := strings.Clone(feed.StripNullBytes(d.ThreatSeverity))
		enrichment.VendorSeverity = &sev
	}

	// VendorFixState: worst-case across all package_state[].fix_state
	if len(d.PackageState) > 0 {
		worst := worstFixState(d.PackageState)
		enrichment.VendorFixState = &worst
	}

	// Enrichment data: bugzilla, affected_release, package_state, mitigation, upstream_fix
	// All string fields are sanitized to prevent null byte insertion into JSONB.
	dataMap := make(map[string]any)

	if d.Bugzilla != nil {
		dataMap["bugzilla"] = map[string]any{
			"id":          feed.StripNullBytes(d.Bugzilla.ID),
			"url":         feed.StripNullBytes(d.Bugzilla.URL),
			"description": feed.StripNullBytes(d.Bugzilla.Description),
		}
	}

	if len(d.AffectedRelease) > 0 {
		sanitized := make([]map[string]string, len(d.AffectedRelease))
		for i, ar := range d.AffectedRelease {
			sanitized[i] = map[string]string{
				"product_name": feed.StripNullBytes(ar.ProductName),
				"advisory":     feed.StripNullBytes(ar.Advisory),
				"cpe":          feed.StripNullBytes(ar.CPE),
				"package":      feed.StripNullBytes(ar.Package),
			}
			// The key is omitted when Red Hat sends no date, so readers of the
			// stored enrichment see a missing date in one form only: no key.
			if ar.ReleaseDate != "" {
				sanitized[i]["release_date"] = feed.StripNullBytes(ar.ReleaseDate)
			}
		}
		dataMap["affected_release"] = sanitized
	}

	if len(d.PackageState) > 0 {
		sanitized := make([]map[string]string, len(d.PackageState))
		for i, ps := range d.PackageState {
			sanitized[i] = map[string]string{
				"product_name": feed.StripNullBytes(ps.ProductName),
				"fix_state":    feed.StripNullBytes(ps.FixState),
				"cpe":          feed.StripNullBytes(ps.CPE),
				"package_name": feed.StripNullBytes(ps.PackageName),
			}
		}
		dataMap["package_state"] = sanitized
	}

	if d.Mitigation != nil && d.Mitigation.Value != "" {
		dataMap["mitigation"] = feed.StripNullBytes(d.Mitigation.Value)
	}

	if d.UpstreamFix != "" {
		dataMap["upstream_fix"] = feed.StripNullBytes(d.UpstreamFix)
	}

	data, err := json.Marshal(dataMap)
	if err == nil {
		enrichment.Data = data
	}

	return enrichment
}

// worstFixState returns the most severe fix state across all package states.
// Priority: Affected > Will not fix > Out of support scope > Fix deferred >
// Under investigation > Not affected.
func worstFixState(states []packageState) string {
	worst := ""
	worstPri := 999

	for _, s := range states {
		pri, known := fixStatePriority[s.FixState]
		if !known {
			// Unknown states are treated as worst-case (more severe than "Affected").
			pri = 0
		}
		if pri < worstPri {
			worstPri = pri
			worst = s.FixState
		}
	}

	return worst
}

// Fetch implements feed.Adapter. It returns one page of the first walk over
// the CVE list, or one page of a pass over changes.csv.
func (a *Adapter) Fetch(ctx context.Context, cursorJSON json.RawMessage) (*feed.FetchResult, error) {
	var cur Cursor
	if len(cursorJSON) > 0 {
		if err := json.Unmarshal(cursorJSON, &cur); err != nil {
			return nil, fmt.Errorf("redhat: parse cursor: %w", err)
		}
	}
	if cur.ChangedAt.IsZero() {
		return a.fetchWalkPage(ctx, cur)
	}
	return a.fetchChangesPage(ctx, cur)
}

// fetchWalkPage fetches one page of /cve.json, then the detail of each CVE on it. Once it
// has a record it ends at pageBudget or before a detail that cannot be fetched, and the
// next page continues with that entry.
func (a *Adapter) fetchWalkPage(ctx context.Context, cur Cursor) (*feed.FetchResult, error) {
	if cur.NextPass.IsZero() {
		list, err := a.fetchChanges(ctx)
		if err != nil {
			return nil, err
		}
		cur = Cursor{Page: 1, NextPass: list.nextPass()}
	}

	fetchedAt := time.Now().UTC()
	entries, err := a.fetchList(ctx, cur.Page)
	if err != nil {
		return nil, err
	}

	if len(entries) == 0 && cur.Page == 1 {
		// Taken as the end of the list, it would finish the walk with no data.
		return nil, errors.New("redhat: list page 1 is empty")
	}

	var page detailPage
	notHeld := 0
	read := min(cur.PageRead, len(entries))
	for _, e := range entries[read:] {
		if page.unreadable.TooMany() || page.isDue(fetchedAt, a.pageBudget) {
			break
		}
		if err := feed.CheckCVEID(e.CVE); err != nil {
			page.unreadable.Add(a.log, "redhat: skipping unreadable list entry", err, "cve_id", feed.CutForLog(e.CVE))
			read++
			continue
		}
		held, err := a.addDetail(ctx, &page, e.CVE)
		if err != nil {
			if page.empty() {
				return nil, err
			}
			page.interrupted = err
			break
		}
		read++
		if !held {
			a.log.WarnContext(ctx, "redhat: detail 404, skipping CVE",
				slog.String("cve_id", e.CVE))
			notHeld++
		}
	}
	if page.empty() && notHeld >= minNotHeldToFail {
		return nil, fmt.Errorf("redhat: the API answered 404 for all %d CVEs on list page %d", notHeld, cur.Page)
	}

	lastPage := false
	switch {
	case read < len(entries):
		cur.PageRead = read
	case len(entries) < listPageSize:
		cur, lastPage = Cursor{ChangedAt: cur.NextPass, CaughtUp: true}, true
	default:
		cur.Page, cur.PageRead = cur.Page+1, 0
	}
	return newResult(page, fetchedAt, cur, lastPage)
}

// fetchChangesPage fetches the details of the next CVEs changes.csv lists after
// the cursor. About one VEX file in eight is for a CVE the API does not hold, and
// they come in runs longer than a page. Such a page is passed over for the one after
// it, up to maxNotHeldPerFetch CVEs: a run of them longer than one job has time for
// would otherwise hold the pass at the same position for good. Once it has a record, a
// page ends at pageBudget or before a detail that cannot be fetched, and the next page
// continues with that change.
//
// A pass that asked for minNotHeldToFail CVEs and got no record fails and keeps
// its position, so an API that answers 404 for everything is reported. Once a
// pass has got a record, that many without one can be a real run of them, so CVEs
// the API lists are asked for to tell the two apart.
func (a *Adapter) fetchChangesPage(ctx context.Context, cur Cursor) (*feed.FetchResult, error) {
	if a.changes == nil {
		list, err := a.fetchChanges(ctx)
		if err != nil {
			return nil, err
		}
		a.changes = list
	}
	if cur.NextPass.IsZero() {
		cur.NextPass = a.changes.nextPass()
	}

	// Fetch returns a position within a pass only once the pass has got a record.
	passHasRecord := cur.ChangedCVE != ""

	fetchedAt := time.Now().UTC()
	pending := a.changes.after(change{at: cur.ChangedAt, cveID: cur.ChangedCVE})
	var page detailPage
	notHeld := 0
	for page.empty() && len(pending) > 0 && notHeld < maxNotHeldPerFetch {
		asked := pending[:min(len(pending), a.pageSize)]
		for _, c := range asked {
			if page.unreadable.TooMany() || page.isDue(fetchedAt, a.pageBudget) {
				break
			}
			held, err := a.addDetail(ctx, &page, c.cveID)
			if err != nil {
				if page.empty() {
					return nil, err
				}
				page.interrupted = err
				break
			}
			if !held {
				notHeld++
			}
			cur.ChangedAt, cur.ChangedCVE = c.at, c.cveID
			pending = pending[1:]
		}
	}
	if page.empty() && notHeld >= minNotHeldToFail {
		if !passHasRecord {
			return nil, fmt.Errorf("redhat: the API answered 404 for all %d changed CVEs asked for", notHeld)
		}
		if err := a.checkServesRecords(ctx); err != nil {
			return nil, err
		}
	}
	if notHeld > 0 {
		a.log.InfoContext(ctx, "redhat: changed CVEs not in the Security Data API",
			slog.Int("count", notHeld))
	}

	lastPage := len(pending) == 0
	if lastPage {
		cur = Cursor{ChangedAt: cur.NextPass, CaughtUp: cur.CaughtUp}
		a.changes = nil
	}
	return newResult(page, fetchedAt, cur, lastPage)
}

// detailPage collects the detail records of one page.
type detailPage struct {
	patches    []feed.CanonicalPatch
	unreadable feed.UnreadableRecords
	// interrupted is why the page ends before a detail it was to read.
	interrupted error
}

// isDue reports whether a page that began at start has a record and has taken its time.
func (p *detailPage) isDue(start time.Time, budget time.Duration) bool {
	return !p.empty() && time.Since(start) >= budget
}

// empty reports whether the API has served no detail record for the page.
func (p *detailPage) empty() bool {
	return len(p.patches) == 0 && p.unreadable.Count == 0
}

const unreadableDetail = "redhat: skipping unreadable detail"

// isAnotherForm reports whether err, from fetchDetail, says that the API answered with JSON
// of another form than a detail record. The API holds the CVE, and only this record is lost.
func isAnotherForm(err error) bool {
	_, ok := errors.AsType[*json.UnmarshalTypeError](err)
	return ok
}

// addDetail fetches a CVE's detail record and adds it to the page. held is false when the
// API does not hold the CVE.
func (a *Adapter) addDetail(ctx context.Context, page *detailPage, cveID string) (held bool, err error) {
	patch, err := a.fetchDetail(ctx, cveID)
	if isAnotherForm(err) {
		page.unreadable.Add(a.log, unreadableDetail, err, "cve_id", cveID)
		return true, nil
	}
	if err != nil || patch == nil {
		return false, err
	}
	if err := feed.CheckCVEID(patch.CVEID); err != nil {
		page.unreadable.Add(a.log, unreadableDetail, err, "cve_id", cveID, "name", feed.CutForLog(patch.CVEID))
		return true, nil
	}
	page.patches = append(page.patches, *patch)
	return true, nil
}

// checkServesRecords fails when the API answers 404 for every CVE on the first
// page of its own list.
func (a *Adapter) checkServesRecords(ctx context.Context) error {
	entries, err := a.fetchList(ctx, 1)
	if err != nil {
		return err
	}
	asked := 0
	for _, e := range entries {
		if feed.CheckCVEID(e.CVE) != nil {
			continue
		}
		asked++
		detail, err := a.fetchDetail(ctx, e.CVE)
		if detail != nil || isAnotherForm(err) {
			return nil
		}
		if err != nil {
			return err
		}
	}
	return fmt.Errorf("redhat: the API answered 404 for all %d CVEs on list page 1", asked)
}

// newResult builds the result of one page. NextCursor is always set, so the
// caller persists the position.
func newResult(page detailPage, fetchedAt time.Time, next Cursor, lastPage bool) (*feed.FetchResult, error) {
	nextCursor, err := json.Marshal(next)
	if err != nil {
		return nil, fmt.Errorf("redhat: marshal cursor: %w", err)
	}
	return &feed.FetchResult{
		Patches:     page.patches,
		Unreadable:  page.unreadable,
		Interrupted: page.interrupted,
		// Only CVEs that the API does not hold make a page empty. The list ends, and so
		// does changes.csv.
		PassedEmpty: page.empty() && !lastPage,
		SourceMeta: feed.SourceMeta{
			SourceName: SourceName,
			FetchedAt:  fetchedAt,
		},
		NextCursor: nextCursor,
		LastPage:   lastPage,
	}, nil
}

// fetchList fetches one page of the API's list of every CVE.
func (a *Adapter) fetchList(ctx context.Context, page int) ([]listEntry, error) {
	if err := a.rateLimiter.Wait(ctx); err != nil {
		return nil, fmt.Errorf("redhat: rate limit: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"cve.json", nil)
	if err != nil {
		return nil, fmt.Errorf("redhat: build list request: %w", err)
	}
	q := req.URL.Query()
	q.Set("per_page", strconv.Itoa(listPageSize))
	q.Set("page", strconv.Itoa(page))
	req.URL.RawQuery = q.Encode()
	req.Header.Set("Accept", "application/json")

	resp, err := feed.Do(a.client, req)
	if err != nil {
		return nil, fmt.Errorf("redhat: fetch list: %w", err)
	}
	defer resp.Body.Close() //nolint:errcheck

	if resp.StatusCode != http.StatusOK {
		io.Copy(io.Discard, resp.Body) //nolint:errcheck,gosec // drain for connection reuse
		return nil, fmt.Errorf("redhat: list HTTP %d", resp.StatusCode)
	}
	return parseListResponse(feed.LimitBody(resp.Body, maxListSize))
}

// fetchDetail fetches one CVE's detail record and converts it to a patch. It
// returns nil when the API answers 404.
func (a *Adapter) fetchDetail(ctx context.Context, cveID string) (*feed.CanonicalPatch, error) {
	if err := a.rateLimiter.Wait(ctx); err != nil {
		return nil, fmt.Errorf("redhat: rate limit: %w", err)
	}

	detailURL := baseURL + "cve/" + url.PathEscape(cveID) + ".json"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, detailURL, nil)
	if err != nil {
		return nil, fmt.Errorf("redhat: build detail request for %s: %w", cveID, err)
	}
	req.Header.Set("Accept", "application/json")

	resp, err := feed.Do(a.client, req)
	if err != nil {
		return nil, fmt.Errorf("redhat: fetch detail %s: %w", cveID, err)
	}
	defer resp.Body.Close() //nolint:errcheck

	if resp.StatusCode != http.StatusOK {
		io.Copy(io.Discard, resp.Body) //nolint:errcheck,gosec // drain for connection reuse
		if resp.StatusCode == http.StatusNotFound {
			return nil, nil
		}
		return nil, fmt.Errorf("redhat: detail %s HTTP %d", cveID, resp.StatusCode)
	}

	raw, err := io.ReadAll(feed.LimitBody(resp.Body, maxDetailSize))
	io.Copy(io.Discard, resp.Body) //nolint:errcheck,gosec // drain remainder for connection reuse
	if err != nil {
		return nil, fmt.Errorf("redhat: read detail %s: %w", cveID, err)
	}

	raw = recordJSON(raw)
	detail, err := parseDetailResponse(bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("redhat: parse detail %s: %w", cveID, err)
	}

	if detail.Name == "" {
		return nil, fmt.Errorf("redhat: detail %s has no name", cveID)
	}

	patch := detailToPatch(*detail)
	if detail.CVSS3 != nil && detail.CVSS3.BaseScore != "" && patch.CVSSv3Score == nil {
		a.log.WarnContext(ctx, "redhat: dropping unusable CVSS v3 score",
			slog.String("cve_id", cveID),
			slog.String("score_raw", feed.CutForLog(detail.CVSS3.BaseScore)))
	}
	for _, cpe := range affectedProductCPEs(*detail) {
		if _, ok := feed.NewAffectedCPE(cpe); !ok {
			a.log.WarnContext(ctx, "redhat: dropping unusable CPE",
				slog.String("cve_id", cveID),
				slog.String("cpe_raw", feed.CutForLog(cpe)))
		}
	}
	for _, state := range unknownFixStates(detail.PackageState) {
		a.log.WarnContext(ctx, "redhat: unknown fix state counts as affected",
			slog.String("cve_id", cveID),
			slog.String("fix_state", feed.CutForLog(state)))
	}
	patch.RawPayload = raw
	return &patch, nil
}
