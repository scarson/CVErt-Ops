// ABOUTME: Feed adapter for the CISA Known Exploited Vulnerabilities (KEV) catalog.
// ABOUTME: Downloads the full JSON catalog, short-circuits on unchanged version, converts to CanonicalPatch.
//
// KEV is a flag-setter: its primary write is in_cisa_kev = true on the canonical
// cves row. Per PLAN.md §5.1, CISA KEV is the authoritative source for the
// exploit-known flag. Description and CVSS data from KEV is stored in cve_sources
// but defers to NVD/MITRE at resolution time.
//
// Cursor format: {"catalog_version": "2024.09.03", "date_released": "...", "patch_version": 1}
// Short-circuits processing when catalogVersion is unchanged and the cursor's
// patch version is patchVersion.
package kev

import (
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

	"github.com/scarson/cvert-ops/internal/feed"
)

const (
	// SourceName is the canonical feed name stored in cve_sources.
	SourceName = "kev"

	// feedURL is the CISA KEV JSON catalog endpoint.
	feedURL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

	// patchVersion identifies the set of fields in the patches this adapter
	// emits. The cursor records the patch version the stored KEV source rows
	// were written with. A stored cursor whose patch version differs from
	// patchVersion makes the adapter emit the whole catalogue, so every stored
	// KEV source row is rewritten with the fields this adapter emits.
	patchVersion = 1
)

// Cursor is the JSON-serializable sync state for the KEV adapter.
// PatchVersion is the patch version the stored KEV source rows were written
// with, and 0 when the cursor records none.
type Cursor struct {
	CatalogVersion string `json:"catalog_version"`
	DateReleased   string `json:"date_released"`
	PatchVersion   int    `json:"patch_version,omitempty"`
}

// Adapter implements feed.FeedAdapter for the CISA KEV catalog.
type Adapter struct {
	client      *http.Client
	rateLimiter *rate.Limiter
}

// New creates a KEV adapter. Pass nil client to use http.DefaultClient.
func New(client *http.Client) *Adapter {
	if client == nil {
		client = http.DefaultClient
	}
	// Daily fetch at most; 1 request per 5 seconds is a generous rate limit.
	return &Adapter{
		client:      feed.WrapClientWithUA(client),
		rateLimiter: rate.NewLimiter(rate.Every(5*time.Second), 1),
	}
}

// Fetch downloads the KEV catalog and returns CanonicalPatches with
// InCISAKEV = true. Returns an empty Patches slice when catalogVersion
// is unchanged from the stored cursor and the stored cursor's patch version
// is patchVersion (nothing new to process).
//
// KEV is a single-file, non-paginated feed. NextCursor holds
// Cursor{CatalogVersion, DateReleased, PatchVersion}, which the caller
// persists after each run. When the catalogue could not be read in full,
// NextCursor is the stored cursor (see parseCatalogue).
func (a *Adapter) Fetch(ctx context.Context, cursorJSON json.RawMessage) (*feed.FetchResult, error) {
	var cur Cursor
	if len(cursorJSON) > 0 {
		if err := json.Unmarshal(cursorJSON, &cur); err != nil {
			return nil, fmt.Errorf("kev: parse cursor: %w", err)
		}
	}

	if err := a.rateLimiter.Wait(ctx); err != nil {
		return nil, fmt.Errorf("kev: rate limit: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, feedURL, nil)
	if err != nil {
		return nil, fmt.Errorf("kev: build request: %w", err)
	}
	resp, err := a.client.Do(req) //nolint:gosec // G704: URL is a hardcoded constant
	if err != nil {
		return nil, fmt.Errorf("kev: fetch: %w", err)
	}
	defer resp.Body.Close() //nolint:errcheck

	if resp.StatusCode != http.StatusOK {
		io.Copy(io.Discard, resp.Body) //nolint:errcheck,gosec // drain for connection reuse
		return nil, fmt.Errorf("kev: HTTP %d", resp.StatusCode)
	}

	fetchedAt := time.Now().UTC()

	const maxKEVSize = 20 << 20 // 20 MB
	catalogue, err := parseCatalogue(feed.LimitBody(resp.Body, maxKEVSize), cur)
	if err != nil {
		return nil, fmt.Errorf("kev: parse feed: %w", err)
	}

	// Marshal the new cursor so the handler can persist it to feed_sync_state.
	// We always return a non-nil NextCursor for KEV so the handler knows what to save;
	// the caller must not call Fetch again immediately — it re-enqueues via scheduling.
	nextCursorJSON, err := json.Marshal(catalogue.next)
	if err != nil {
		return nil, fmt.Errorf("kev: marshal cursor: %w", err)
	}

	return &feed.FetchResult{
		Patches:    catalogue.patches,
		Unreadable: catalogue.unreadable,
		Incomplete: catalogue.incomplete,
		SourceMeta: feed.SourceMeta{
			SourceName: SourceName,
			FetchedAt:  fetchedAt,
		},
		// Single-file feed — no pagination, but NextCursor carries the new catalog
		// version for the handler to persist as the next-run cursor. The handler
		// MUST NOT call Fetch again in a tight loop; re-invocation is via scheduling.
		NextCursor: nextCursorJSON,
		LastPage:   true,
	}, nil
}

// kevRecord represents a single KEV catalog entry.
type kevRecord struct {
	CVEID                      string          `json:"cveID"`
	VendorProject              string          `json:"vendorProject"`
	Product                    string          `json:"product"`
	VulnerabilityName          string          `json:"vulnerabilityName"`
	DateAdded                  string          `json:"dateAdded"`
	ShortDescription           string          `json:"shortDescription"`
	RequiredAction             string          `json:"requiredAction"`
	DueDate                    string          `json:"dueDate"`
	KnownRansomwareCampaignUse string          `json:"knownRansomwareCampaignUse"`
	Notes                      string          `json:"notes"`
	CWEs                       json.RawMessage `json:"cwes"` // absent, null, or []string
}

// kevCatalogue is what the KEV feed holds.
type kevCatalogue struct {
	patches    []feed.CanonicalPatch
	unreadable feed.UnreadableRecords
	// incomplete says why the records after patches could not be read, or is nil.
	incomplete error
	next       Cursor // for the next run
}

// parseCatalogue streams the KEV JSON feed and returns patches and the cursor for
// the next run. If the stored cursor's catalog version matches the incoming
// catalogVersion and its patch version is patchVersion, returns nil patches
// (short-circuit: nothing changed).
//
// The next cursor records the served catalogue only when the vulnerabilities
// array was read to its end. When a JSON syntax error stops the stream, or the
// feed has no complete array, the catalogue is incomplete: parseCatalogue returns the
// records read so far and the stored cursor unchanged, so the next run emits the
// catalogue in full.
//
//nolint:cyclop // streaming JSON navigation is inherently branchy
func parseCatalogue(body io.Reader, stored Cursor) (*kevCatalogue, error) {
	catalogue := &kevCatalogue{next: stored}
	var catalogVersion, dateReleased string
	dec := json.NewDecoder(body)

	// The top-level structure is a JSON object. Navigate it by consuming tokens
	// looking for the keys we need.
	//
	// Order of keys in the CISA feed:
	//   title, catalogVersion, dateReleased, count, vulnerabilities
	//
	// We must handle them in streaming order; do not assume key order.

	// Consume opening '{'
	if _, err := dec.Token(); err != nil {
		return nil, fmt.Errorf("consume opening brace: %w", err)
	}

	var (
		inVulnArray bool
		arrayRead   bool // the vulnerabilities array was read to its closing ']'
		gotVersion  bool
		gotReleased bool
	)

	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("read key token: %w", err)
		}

		keyStr, ok := key.(string)
		if !ok {
			// Non-string key — consume the value and continue.
			var discard json.RawMessage
			if err := dec.Decode(&discard); err != nil {
				return nil, fmt.Errorf("discard value: %w", err)
			}
			continue
		}

		switch keyStr {
		case "catalogVersion":
			if err := dec.Decode(&catalogVersion); err != nil {
				return nil, fmt.Errorf("decode catalogVersion: %w", err)
			}
			gotVersion = true

		case "dateReleased":
			if err := dec.Decode(&dateReleased); err != nil {
				return nil, fmt.Errorf("decode dateReleased: %w", err)
			}
			gotReleased = true

		case "vulnerabilities":
			inVulnArray = true
			// Consume opening '['. Any other value (null, an object, a scalar)
			// is skipped and leaves arrayRead false, so the stored cursor is kept.
			open, err := dec.Token()
			if err != nil {
				return nil, fmt.Errorf("consume vulnerabilities '[': %w", err)
			}
			if open != json.Delim('[') {
				if err := skipValue(dec, open); err != nil {
					return nil, fmt.Errorf("skip vulnerabilities value: %w", err)
				}
				slog.Warn("vulnerabilities is not an array, keeping the stored cursor", "feed", SourceName)
				continue
			}

			// Short-circuit: if catalogVersion matched and the stored rows were
			// written with patchVersion, skip the array. Otherwise stream records.
			if gotVersion && catalogVersion == stored.CatalogVersion && stored.PatchVersion == patchVersion {
				// Drain the array tokens so the decoder doesn't break.
				var discard json.RawMessage
				for dec.More() {
					if err := dec.Decode(&discard); err != nil {
						return nil, fmt.Errorf("drain skipped array: %w", err)
					}
				}
			} else {
				for dec.More() {
					var rec kevRecord
					unreadable, err := feed.DecodeRecord(dec, &rec)
					if err != nil {
						var syntaxErr *json.SyntaxError
						if errors.As(err, &syntaxErr) {
							slog.Warn("JSON syntax error in feed stream, stopping parse",
								"feed", SourceName, "error", err)
							catalogue.incomplete = fmt.Errorf("kev: the catalogue cannot be read to its end: %w", err)
							return catalogue, nil
						}
						return nil, fmt.Errorf("decode vulnerability: %w", err)
					}
					cveID := feed.StripNullBytes(rec.CVEID)
					if unreadable == nil {
						unreadable = feed.CheckCVEID(cveID)
					}
					if unreadable != nil {
						catalogue.unreadable.Add(slog.Default(), "skipping malformed record in feed stream", unreadable,
							"feed", SourceName, "cve_id", feed.CutForLog(cveID))
						continue
					}
					patch := recordToPatch(rec)
					if rawBytes, err := json.Marshal(rec); err == nil {
						patch.RawPayload = rawBytes
					}
					catalogue.patches = append(catalogue.patches, *patch)
				}
			}

			// Consume closing ']'.
			closing, err := dec.Token()
			if err != nil {
				return nil, fmt.Errorf("consume vulnerabilities ']': %w", err)
			}
			if closing != json.Delim(']') {
				return nil, fmt.Errorf("vulnerabilities array closed by %v, want ']'", closing)
			}
			_ = inVulnArray // mark navigated
			arrayRead = true

		default:
			// Unknown key: discard value.
			var discard json.RawMessage
			if err := dec.Decode(&discard); err != nil {
				return nil, fmt.Errorf("discard unknown key %q: %w", feed.CutForLog(keyStr), err)
			}
		}
	}

	_ = gotVersion
	_ = gotReleased

	if !arrayRead {
		slog.Warn("no complete vulnerabilities array in feed, keeping the stored cursor",
			"feed", SourceName, "catalog_version", feed.CutForLog(catalogVersion))
		catalogue.incomplete = errors.New("kev: the feed has no complete vulnerabilities array")
		return catalogue, nil
	}
	catalogue.next = Cursor{CatalogVersion: catalogVersion, DateReleased: dateReleased, PatchVersion: patchVersion}
	return catalogue, nil
}

// skipValue consumes the rest of the JSON value whose first token, first, the
// decoder has already read. A scalar is complete in its one token. An object or
// array is read to its matching closing delimiter.
func skipValue(dec *json.Decoder, first json.Token) error {
	depth := 0
	for tok := first; ; {
		if d, ok := tok.(json.Delim); ok {
			switch d {
			case '[', '{':
				depth++
			case ']', '}':
				depth--
			}
		}
		if depth == 0 {
			return nil
		}
		var err error
		if tok, err = dec.Token(); err != nil {
			return err
		}
	}
}

// recordToPatch converts a KEV record to a CanonicalPatch.
func recordToPatch(rec kevRecord) *feed.CanonicalPatch {
	if rec.CVEID == "" {
		return nil
	}

	cveID := strings.Clone(feed.StripNullBytes(rec.CVEID))
	kevTrue := true
	ransomwareUse := feed.StripNullBytes(rec.KnownRansomwareCampaignUse) == "Known"

	patch := &feed.CanonicalPatch{
		CVEID:            cveID,
		SourceID:         cveID,
		InCISAKEV:        &kevTrue,
		ExploitAvailable: &kevTrue, // KEV entries have known exploits
		KEVRansomwareUse: &ransomwareUse,
		KEVDateAdded:     calendarDate(rec.DateAdded),
		KEVDueDate:       calendarDate(rec.DueDate),
	}

	// DatePublished from KEV's dateAdded (best available published date for KEV-only CVEs).
	if t := feed.ParseTimePtr(rec.DateAdded); t != nil {
		patch.DatePublished = t
		patch.DateModified = t
	}

	// Description: shortDescription may be empty on older records.
	if desc := strings.Clone(feed.StripNullBytes(rec.ShortDescription)); desc != "" {
		patch.DescriptionPrimary = &desc
	}

	// CWE IDs from the cwes field (absent on pre-2023 entries, null-safe).
	patch.CWEIDs = extractCWEs(rec.CWEs)

	// Vendor enrichment — preserve KEV-specific fields that don't map to CanonicalPatch.
	enrichmentData, err := json.Marshal(map[string]any{
		"required_action": feed.StripNullBytes(rec.RequiredAction),
		"due_date":        feed.StripNullBytes(rec.DueDate),
		"ransomware_use":  ransomwareUse,
		"vendor_project":  feed.StripNullBytes(rec.VendorProject),
		"product":         feed.StripNullBytes(rec.Product),
		"notes":           feed.StripNullBytes(rec.Notes),
	})
	if err == nil {
		patch.VendorEnrichment = &feed.VendorEnrichment{
			Data: enrichmentData,
		}
	}

	return patch
}

// calendarDate parses a KEV date (published as YYYY-MM-DD) and returns 00:00
// UTC on that calendar date. A timestamp is reduced to its calendar date in
// UTC. Returns nil for an empty or malformed value.
func calendarDate(s string) *time.Time {
	t := feed.ParseTimePtr(s)
	if t == nil {
		return nil
	}
	d := time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC)
	return &d
}

// extractCWEs parses the polymorphic cwes field.
// The field may be absent (nil raw message), null, or []string.
func extractCWEs(raw json.RawMessage) []string {
	if len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	var ids []string
	if err := json.Unmarshal(raw, &ids); err != nil {
		return nil
	}
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		if cleaned := strings.Clone(feed.StripNullBytes(id)); cleaned != "" {
			out = append(out, cleaned)
		}
	}
	return out
}
