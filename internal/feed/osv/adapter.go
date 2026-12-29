// ABOUTME: Feed adapter for the OSV (Open Source Vulnerabilities) bucket: a backfill from archives, then modified_id.csv increments.
// ABOUTME: Pages both kinds of run so they resume across worker jobs, and resolves CVE aliases.
//
// OSV publishes its data in the osv-vulnerabilities GCS bucket
// (https://google.github.io/osv.dev/data/): ecosystems.txt with the name of each
// ecosystem, <ecosystem>/all.zip with that ecosystem's advisories, one JSON object
// per advisory at <ecosystem>/<id>.json, and modified_id.csv, which lists
// "<modified time>,<ecosystem>/<id>" for every advisory, newest first. An advisory
// that affects several ecosystems is filed under each. Each advisory conforms to
// the OSV schema v1:
// https://ossf.github.io/osv-schema/
//
// A first run (zero cursor) is a backfill: it reads the archives one ecosystem
// after the other, one page per Fetch, and downloads each once however many jobs
// the reading takes. The bucket also has one all.zip for all ecosystems. It is not
// used: 3.5 GB on 2026-12-28, it takes that much disk and 700 MB of memory for its
// index, where the largest archive of one ecosystem takes 1 GB of disk.
// ecosystem.Imported says which ecosystems are left out.
//
// The archives stamp every entry with the same zero MS-DOS time, so their entry
// times cannot say what changed. Later runs therefore read modified_id.csv up to
// the cursor and fetch only the advisories listed as changed. See Cursor for how both
// kinds of run resume.
//
// Alias resolution: if aliases[] contains a CVE ID, it becomes the canonical
// cve_id. The native OSV/GHSA/RUSTSEC ID becomes source_id. The merge pipeline
// performs late-binding PK migration when needed (§3.2).
package osv

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"golang.org/x/time/rate"

	"github.com/scarson/cvert-ops/internal/ecosystem"
	"github.com/scarson/cvert-ops/internal/feed"
	"github.com/scarson/cvert-ops/internal/version"
)

const (
	// SourceName is the canonical feed name stored in cve_sources.
	SourceName = "osv"

	// bucketURL is the base URL of the osv-vulnerabilities bucket.
	bucketURL = "https://osv-vulnerabilities.storage.googleapis.com/"

	// ecosystemsURL lists the ecosystems, one per line. Each has an archive.
	ecosystemsURL = bucketURL + "ecosystems.txt"

	// entrySuffix ends the name of an advisory in an archive and in the bucket.
	entrySuffix = ".json"

	// modifiedIDsURL lists every advisory as "<modified time>,<ecosystem>/<id>",
	// newest first.
	modifiedIDsURL = bucketURL + "modified_id.csv"

	// rangeTypeVersions marks a row built from an advisory's versions list.
	rangeTypeVersions = "VERSIONS"

	// maxListedVersionRows bounds the rows one affected entry's versions list can
	// add, because every row is rewritten on each merge of its CVE under the merge lock.
	maxListedVersionRows = 1000
)

// Adapter implements feed.Adapter for the OSV bucket. One Adapter serves every
// OSV job of a process, one at a time: it keeps the archive that a backfill is
// reading until the archive is read, so that a job does not download again what the
// one before it did. It is not safe for concurrent use.
type Adapter struct {
	client *http.Client
	pager  *feed.ArchivePager
	// archiveSnapshot is the Snapshot of the backfill that pager.URL was set for.
	archiveSnapshot time.Time
	// listLimiter paces reads of ecosystems.txt and modified_id.csv, one per page.
	listLimiter *rate.Limiter
	// recordLimiter paces single-advisory fetches on an incremental run.
	recordLimiter *rate.Limiter
	pageBudget    time.Duration
}

// New creates an OSV adapter. Pass nil client to use http.DefaultClient.
func New(client *http.Client) *Adapter {
	if client == nil {
		client = http.DefaultClient
	}
	client = feed.WrapClientWithUA(client)
	return &Adapter{
		client: client,
		pager: &feed.ArchivePager{
			Client: client,
			// Most archives are small and read in one page.
			RateLimiter: rate.NewLimiter(rate.Every(5*time.Second), 1),
			TempPattern: "cvert-osv-*.zip",
			SourceName:  SourceName,
			PageSize:    feed.ArchivePageSize,
			PageBytes:   feed.ArchivePageBytes,
			IsEntry:     isAdvisoryEntry,
			Parse:       parseEntry,
		},
		listLimiter: rate.NewLimiter(rate.Every(time.Second), 1),
		// 20 advisories a second fetches a 1,000-advisory page in 50 seconds,
		// faster than the page merges, and is light load on a public bucket.
		recordLimiter: rate.NewLimiter(rate.Every(50*time.Millisecond), 1),
		pageBudget:    feed.PageBudget,
	}
}

// Fetch returns the next page of a backfill when the cursor has no
// LastModified, and the next page of advisories changed since LastModified
// otherwise.
func (a *Adapter) Fetch(ctx context.Context, cursorJSON json.RawMessage) (*feed.FetchResult, error) {
	var cur Cursor
	if len(cursorJSON) > 0 {
		if err := json.Unmarshal(cursorJSON, &cur); err != nil {
			return nil, fmt.Errorf("osv: parse cursor: %w", err)
		}
	}
	readPage := a.changesPage
	if cur.LastModified.IsZero() {
		readPage = a.backfillPage
	} else if err := a.pager.Close(); err != nil { // another process finished the backfill
		return nil, err
	}
	page, next, err := readPage(ctx, cur)
	if err != nil {
		return nil, err
	}
	nextJSON, err := json.Marshal(next)
	if err != nil {
		return nil, fmt.Errorf("osv: marshal cursor: %w", err)
	}
	return &feed.FetchResult{
		Patches:     page.Patches,
		Unreadable:  page.Unreadable,
		Interrupted: page.interrupted,
		// Only advisories missing from the bucket, or from an archive downloaded again,
		// make a page empty, and the listed ones come to an end.
		PassedEmpty: len(page.Patches) == 0 && page.Unreadable.Count == 0 && !page.Done,
		SourceMeta:  feed.SourceMeta{SourceName: SourceName, FetchedAt: time.Now().UTC()},
		NextCursor:  nextJSON,
		LastPage:    page.Done,
	}, nil
}

// isAdvisoryEntry returns true if the ZIP entry is an OSV advisory JSON file.
// An archive holds each of its ecosystem's advisories as ADVISORY_ID.json.
func isAdvisoryEntry(name string) bool {
	return strings.HasSuffix(name, entrySuffix)
}

// parseEntry opens a ZIP entry, decodes the OSV advisory JSON, and returns a
// patch. Uses explicit rc.Close() — never defer inside a loop body (FD exhaustion).
func parseEntry(entry *zip.File) (*feed.CanonicalPatch, error) {
	rc, err := entry.Open()
	if err != nil {
		return nil, err
	}
	raw, err := io.ReadAll(rc)
	_ = rc.Close() // explicit close per iteration — NEVER defer inside loop
	if err != nil {
		return nil, err
	}
	return parseRecord(raw)
}

var errNoID = errors.New("the advisory has no ID")

// parseRecord decodes one advisory's JSON into a patch carrying the raw JSON.
// An advisory without an ID is an error.
func parseRecord(raw []byte) (*feed.CanonicalPatch, error) {
	patch, err := parseAdvisory(bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	if patch == nil {
		return nil, errNoID
	}
	patch.RawPayload = raw
	return patch, nil
}

// --- OSV advisory JSON types ---

// osvAdvisory represents an OSV schema v1 advisory record.
type osvAdvisory struct {
	ID         string         `json:"id"`
	Aliases    []string       `json:"aliases"`
	Published  string         `json:"published"`
	Modified   string         `json:"modified"`
	Withdrawn  string         `json:"withdrawn"` // non-empty = withdrawn; absent on active advisories
	Summary    string         `json:"summary"`
	Details    string         `json:"details"`
	Affected   []osvAffected  `json:"affected"`
	Severity   []osvSeverity  `json:"severity"`
	References []osvReference `json:"references"`
}

// osvAffected describes a package + version ranges affected by the advisory.
type osvAffected struct {
	Package osvPackage `json:"package"`
	Ranges  []osvRange `json:"ranges"`
	// Versions lists affected versions individually; a version is affected if it
	// is inside a range or listed here.
	Versions []string `json:"versions"`
}

type osvPackage struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
}

// osvRange describes version ranges. The `type` determines the range semantics
// (SEMVER, ECOSYSTEM, GIT). Events is a raw JSON array because each element
// is a single-key object ({introduced}, {fixed}, or {last_affected}).
type osvRange struct {
	Type   string          `json:"type"`
	Events json.RawMessage `json:"events"` // polymorphic per event type
}

// osvSeverity holds a CVSS score entry. The `score` field is the full CVSS
// vector string (e.g., "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H").
// OSV does not provide a separate numeric base score — it is encoded in the
// vector and computed by the consumer. We store the vector and leave the
// numeric score nil; NVD/MITRE provide the authoritative numeric scores.
type osvSeverity struct {
	Type  string `json:"type"`  // "CVSS_V3", "CVSS_V4", "CVSS_V2"
	Score string `json:"score"` // full CVSS vector string
}

type osvReference struct {
	Type string `json:"type"`
	URL  string `json:"url"`
}

// parseAdvisory decodes a single OSV advisory JSON file from r.
func parseAdvisory(r io.Reader) (*feed.CanonicalPatch, error) {
	var adv osvAdvisory
	if err := json.NewDecoder(r).Decode(&adv); err != nil {
		return nil, err
	}

	nativeID := strings.Clone(feed.StripNullBytes(adv.ID))
	if nativeID == "" {
		return nil, nil // no advisory
	}

	// Alias resolution: if aliases contains a CVE ID, use it as the canonical
	// primary key. The native advisory ID becomes source_id. The merge pipeline
	// will perform late-binding PK migration if necessary (§3.2).
	aliases := make([]string, 0, len(adv.Aliases))
	for _, a := range adv.Aliases {
		aliases = append(aliases, strings.Clone(feed.StripNullBytes(a)))
	}
	canonicalID := feed.ResolveCanonicalID(nativeID, aliases)

	patch := &feed.CanonicalPatch{
		CVEID:    canonicalID,
		SourceID: nativeID, // always the native OSV ID (GHSA-xxx, RUSTSEC-xxx, etc.)
	}

	// Withdrawn: non-empty withdrawn field → tombstone.
	// Also set Status so cves.status reflects withdrawal when OSV is the sole source.
	// The merge pipeline's TombstoneCVE step NULLs out all CVSS/EPSS scores when
	// IsWithdrawn is true — IsWithdrawn is the canonical tombstone signal.
	if adv.Withdrawn != "" {
		patch.IsWithdrawn = true
		patch.Status = "withdrawn"
	}

	patch.DatePublished = feed.ParseTimePtr(adv.Published)
	patch.DateModified = feed.ParseTimePtr(adv.Modified)

	// Description: prefer details (longer) over summary.
	desc := strings.Clone(feed.StripNullBytes(adv.Details))
	if desc == "" {
		desc = strings.Clone(feed.StripNullBytes(adv.Summary))
	} else {
		patch.AdvisorySummary = strings.Clone(feed.StripNullBytes(adv.Summary))
	}
	if desc != "" {
		patch.DescriptionPrimary = &desc
	}

	// Affected packages — extract from each affected[].ranges[] entry.
	for _, aff := range adv.Affected {
		eco := strings.Clone(feed.StripNullBytes(aff.Package.Ecosystem))
		pkg := strings.Clone(feed.StripNullBytes(aff.Package.Name))
		if eco == "" || pkg == "" {
			continue
		}
		var rows []feed.AffectedPackage
		for _, rng := range aff.Ranges {
			rows = append(rows, extractPackageRanges(eco, pkg, rng)...)
		}
		patch.AffectedPackages = append(patch.AffectedPackages, rows...)
		patch.AffectedPackages = append(patch.AffectedPackages, packagesFromVersions(eco, pkg, aff.Versions, rows)...)
	}

	// CVSS vectors from severity[]. OSV provides the vector string only; no
	// numeric score. Store the vector for completeness; NVD/MITRE provide scores.
	for _, sev := range adv.Severity {
		vec := strings.Clone(feed.StripNullBytes(sev.Score))
		if vec == "" {
			continue
		}
		switch strings.ToUpper(sev.Type) {
		case "CVSS_V3":
			if patch.CVSSv3Vector == nil {
				patch.CVSSv3Vector = &vec
			}
		case "CVSS_V4":
			if patch.CVSSv4Vector == nil {
				patch.CVSSv4Vector = &vec
			}
		}
	}

	// References.
	for _, ref := range adv.References {
		if ref.URL == "" {
			continue
		}
		url := strings.Clone(feed.StripNullBytes(ref.URL))
		var tags []string
		if t := strings.Clone(feed.StripNullBytes(ref.Type)); t != "" {
			tags = []string{t}
		}
		patch.References = append(patch.References, feed.ReferenceEntry{
			URL:  url,
			Tags: tags,
		})
	}

	return patch, nil
}

// extractPackageRanges converts an OSV range to one or more AffectedPackage entries.
// Each introduced/fixed or introduced/last_affected event pair produces a separate entry.
// Returns nil for a range with no events. When any of the events cannot be read, the
// result ends with a row that has no bounds: the range may cover versions that the
// other rows exclude, and a version check cannot evaluate that row.
func extractPackageRanges(ecosystem, pkgName string, rng osvRange) []feed.AffectedPackage {
	rangeType := strings.Clone(feed.StripNullBytes(rng.Type))

	if len(rng.Events) == 0 {
		return nil
	}

	// Parse the events array. Each element is a single-key object:
	// {"introduced": "1.0.0"}, {"fixed": "1.2.3"}, or {"last_affected": "1.2.2"}
	var events []json.RawMessage
	if err := json.Unmarshal(rng.Events, &events); err != nil {
		slog.Warn("unreadable OSV version range", "ecosystem", feed.CutForLog(ecosystem), "package", feed.CutForLog(pkgName), "error", feed.WithoutValues(err))
		return []feed.AffectedPackage{unreadableRange(ecosystem, pkgName, rangeType)}
	}

	// Walk through events collecting introduced/fixed pairs. Each "introduced"
	// starts a new range; subsequent "fixed" or "last_affected" closes it.
	var result []feed.AffectedPackage
	var introduced string
	var unreadable bool
	for _, ev := range events {
		var obj map[string]string
		if err := json.Unmarshal(ev, &obj); err != nil || !hasEventKind(obj) {
			slog.Warn("unreadable OSV version range event", "ecosystem", feed.CutForLog(ecosystem), "package", feed.CutForLog(pkgName), "error", feed.WithoutValues(err))
			unreadable = true
			continue
		}
		if v, ok := obj["introduced"]; ok {
			// If there's a pending introduced without a closing event, flush it.
			if introduced != "" {
				result = append(result, feed.AffectedPackage{
					Ecosystem:   ecosystem,
					PackageName: pkgName,
					RangeType:   rangeType,
					Introduced:  introduced,
					Events:      rng.Events,
				})
			}
			introduced = strings.Clone(feed.StripNullBytes(v))
		}
		if v, ok := obj["fixed"]; ok {
			result = append(result, feed.AffectedPackage{
				Ecosystem:   ecosystem,
				PackageName: pkgName,
				RangeType:   rangeType,
				Introduced:  introduced,
				Fixed:       strings.Clone(feed.StripNullBytes(v)),
				Events:      rng.Events,
			})
			introduced = ""
		}
		if v, ok := obj["last_affected"]; ok {
			result = append(result, feed.AffectedPackage{
				Ecosystem:    ecosystem,
				PackageName:  pkgName,
				RangeType:    rangeType,
				Introduced:   introduced,
				LastAffected: strings.Clone(feed.StripNullBytes(v)),
				Events:       rng.Events,
			})
			introduced = ""
		}
	}
	// Flush trailing introduced with no closing event.
	if introduced != "" {
		result = append(result, feed.AffectedPackage{
			Ecosystem:   ecosystem,
			PackageName: pkgName,
			RangeType:   rangeType,
			Introduced:  introduced,
			Events:      rng.Events,
		})
	}
	if unreadable {
		result = append(result, unreadableRange(ecosystem, pkgName, rangeType))
	}
	return result
}

// hasEventKind reports whether event states a version for a kind the OSV schema
// defines. A limit is one, although no row stores it: without it a row covers more
// versions, not fewer.
func hasEventKind(event map[string]string) bool {
	for _, kind := range []string{"introduced", "fixed", "last_affected", "limit"} {
		if event[kind] != "" {
			return true
		}
	}
	return false
}

// unreadableRange returns a row with no bounds for a range whose events cannot be
// read. A GIT range keeps its type, because commit ranges are never compared.
func unreadableRange(ecosystem, pkgName, rangeType string) feed.AffectedPackage {
	if rangeType != "GIT" {
		rangeType = rangeTypeVersions
	}
	return feed.AffectedPackage{Ecosystem: ecosystem, PackageName: pkgName, RangeType: rangeType}
}

// packagesFromVersions returns rows for the versions an affected entry lists,
// beyond those its version ranges already cover. A row with no bounds keeps the
// package named on the advisory and makes a version check answer "cannot evaluate";
// it stands in for an entry with nothing to evaluate and for one too large to store.
func packagesFromVersions(eco, pkgName string, versions []string, ranges []feed.AffectedPackage) []feed.AffectedPackage {
	noBounds := []feed.AffectedPackage{{Ecosystem: eco, PackageName: pkgName, RangeType: rangeTypeVersions}}
	if len(ranges) > 0 && !version.Supported(eco) {
		return nil
	}

	var rows []feed.AffectedPackage
	for _, raw := range versions {
		listed := strings.Clone(feed.StripNullBytes(raw))
		if listed == "" || coveredByRange(eco, listed, ranges) {
			continue
		}
		rows = append(rows, feed.AffectedPackage{
			Ecosystem: eco, PackageName: pkgName, RangeType: rangeTypeVersions,
			Introduced: listed, LastAffected: listed,
		})
	}
	switch {
	case len(rows) > maxListedVersionRows:
		return noBounds
	case len(rows) == 0 && len(ranges) == 0:
		return noBounds
	}
	return rows
}

// coveredByRange reports whether a version range of the entry contains listed. A
// GIT range holds commit hashes, and a SEMVER range in an ecosystem with another
// native order cannot be judged by that ecosystem's comparator, so neither can
// show a listed version is redundant.
func coveredByRange(eco, listed string, ranges []feed.AffectedPackage) bool {
	for _, r := range ranges {
		if r.RangeType == "GIT" || (r.RangeType == "SEMVER" && !ecosystem.OrdersBySemver(eco)) {
			continue
		}
		status, _ := version.Check(eco, listed, version.Range{Introduced: r.Introduced, Fixed: r.Fixed, LastAffected: r.LastAffected})
		if status == version.Affected {
			return true
		}
	}
	return false
}
