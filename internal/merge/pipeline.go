// ABOUTME: CVE merge pipeline that combines data from multiple feed sources.
// ABOUTME: Resolves field conflicts by source priority, computes material hashes, and persists canonical CVE rows.
package merge

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"github.com/sqlc-dev/pqtype"

	"github.com/scarson/cvert-ops/internal/dbutil"
	"github.com/scarson/cvert-ops/internal/ecosystem"
	"github.com/scarson/cvert-ops/internal/feed"
	generated "github.com/scarson/cvert-ops/internal/store/generated"
)

// Ingest merges a single source patch into the canonical CVE corpus.
// It executes all steps within a single database/sql transaction protected by
// a per-CVE advisory lock (PLAN.md §D4).
//
// Steps (within the advisory-locked transaction):
//  1. pg_advisory_xact_lock — serializes concurrent writes for the same CVE
//  2. Upsert cve_sources — store normalized source data (IS DISTINCT FROM guard)
//  3. Insert cve_raw_payloads — store original payload for audit/debugging
//  4. Read all cve_sources → resolve() — compute canonical field values
//  5. Compute material_hash — detect material changes
//     5.5. Compute match_inputs_hash — detect changes to rule match inputs outside material_hash
//  6. Upsert cves — update canonical row (IS DISTINCT FROM guard on each hash)
//  7. Tombstone — NULL out CVSS/EPSS/KEV if status is rejected/withdrawn
//  8. Delete + re-insert child tables — references, packages, CPEs, CPE matches, CNA affected
//     8.5. Upsert vendor enrichment — optional, only vendor-specific adapters
//  9. Apply staged EPSS — drain epss_staging for this CVE (always delete)
//  10. Upsert FTS index — update cve_search_index (IS DISTINCT FROM guard) from bounded text (searchTextOf)
//
// A value too long for its index is left out with a warning and the rest is stored
// (dropUnindexable). A record that its own data keeps from being stored gives a RefusedError,
// which wraps ErrIDTooLong when its CVE ID or source ID is too long. A failed merge leaves
// nothing stored and no lock held.
func Ingest(
	ctx context.Context,
	s Store,
	patch feed.CanonicalPatch,
	sourceName string,
) error {
	err := ingest(ctx, s, patch, sourceName)
	if refusedByDatabase(err) {
		return &RefusedError{cause: err}
	}
	return err
}

// ingest does the work of Ingest. It returns a RefusedError only for a refusal of its own
// code, and the database's as they are.
func ingest(ctx context.Context, s Store, patch feed.CanonicalPatch, sourceName string) error {
	// A feed with no native advisory ID identifies its row by the CVE.
	sourceID := patch.SourceID
	if sourceID == "" {
		sourceID = patch.CVEID
	}
	if err := checkIDLengths(patch.CVEID, sourceID); err != nil {
		return &RefusedError{cause: err}
	}

	patch.AffectedPackages = withStorableEvents(patch.AffectedPackages)

	// Serialize and sanitize normalized patch for cve_sources.normalized_json.
	normalizedJSON, err := json.Marshal(patch)
	if err != nil {
		return &RefusedError{cause: fmt.Errorf("merge: marshal patch: %w", err)}
	}
	// Text jsonb rejects (pitfall DB-10) can reach the patch through embedded
	// raw JSON, such as OSV affected-range events, and through strings an
	// adapter did not clean. The JSON encoder writes U+0000 as an escape, so a
	// byte-level strip would not see it.
	storable := feed.StorableJSON(normalizedJSON)
	if storable == nil {
		return &RefusedError{cause: fmt.Errorf("merge: patch for %s holds a number Postgres cannot store", patch.CVEID)}
	}
	normalizedJSON = storable

	tx, err := s.DB().BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("merge: begin tx: %w", err)
	}
	// Rollback is a no-op after Commit; always safe to defer.
	defer func() { _ = tx.Rollback() }()

	// Per-advisory lock, taken before any CVE lock: two merges of one advisory
	// cannot place it under two CVEs.
	if _, err := tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock($1)", SourceAdvisoryKey(sourceName, sourceID)); err != nil {
		return fmt.Errorf("merge: advisory lock (source): %w", err)
	}

	// Step 1: per-CVE advisory lock — serializes all writers for this CVE.
	if _, err := tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock($1)", CVEAdvisoryKey(patch.CVEID)); err != nil {
		return fmt.Errorf("merge: advisory lock: %w", err)
	}

	// Bind sqlc queries to this transaction.
	q := generated.New(tx)

	// Step 1.5: an advisory stored under a different CVE moves to the one it now names.
	if err := bindAdvisoryToCVE(ctx, tx, q, patch, sourceName, sourceID); err != nil {
		return err
	}

	// Step 2: upsert cve_sources. IS DISTINCT FROM guard in SQL prevents TOAST
	// bloat for unchanged normalized_json.
	if err := q.UpsertCVESource(ctx, generated.UpsertCVESourceParams{
		CveID:              patch.CVEID,
		SourceName:         sourceName,
		SourceID:           sourceID,
		NormalizedJson:     normalizedJSON,
		SourceDateModified: toNullTimePtr(patch.DateModified),
		SourceUrl:          sql.NullString{}, // not available in CanonicalPatch
	}); err != nil {
		return fmt.Errorf("merge: upsert cve_sources: %w", err)
	}

	// Step 3: insert raw payload for audit / debugging (best-effort; skip if nil).
	// Adapters pass upstream bytes through, which can hold text jsonb rejects;
	// a payload that is not JSON at all is skipped rather than failing the merge.
	if rawPayload := feed.StorableJSON(patch.RawPayload); rawPayload != nil {
		if err := q.InsertCVERawPayload(ctx, generated.InsertCVERawPayloadParams{
			CveID:      patch.CVEID,
			SourceName: sourceName,
			Payload:    rawPayload,
		}); err != nil {
			return fmt.Errorf("merge: insert raw payload: %w", err)
		}
	}

	// Steps 4 to 10, except 8.5, which reads this patch's vendor data.
	if err := canonicalize(ctx, q, patch.CVEID); err != nil {
		return err
	}

	// Step 8.5: upsert vendor enrichment (optional — only vendor-specific adapters populate this).
	// The row is keyed by (cve_id, source_name), and every feed that sends
	// enrichment (KEV, MSRC, Red Hat) has one cve_sources row per CVE, so the
	// latest patch states the source's enrichment. A live patch without
	// enrichment removes the row, or a fix the vendor no longer lists would
	// still be read. A withdrawn patch without enrichment leaves it: readers
	// that act on it, such as the fix-status view, drop the enrichment of a
	// source whose rows are all withdrawn.
	if patch.VendorEnrichment == nil && !patch.IsWithdrawn {
		if err := q.DeleteVendorEnrichment(ctx, generated.DeleteVendorEnrichmentParams{
			CveID:      patch.CVEID,
			SourceName: sourceName,
		}); err != nil {
			return fmt.Errorf("merge: delete vendor enrichment: %w", err)
		}
	}
	if patch.VendorEnrichment != nil {
		enrichmentJSON := json.RawMessage(`{}`)
		if patch.VendorEnrichment.Data != nil {
			enrichmentJSON = feed.StorableJSON(patch.VendorEnrichment.Data)
			if enrichmentJSON == nil {
				return &RefusedError{cause: fmt.Errorf("merge: vendor enrichment for %s is not storable JSON", patch.CVEID)}
			}
		}
		severity := indexableVendorValue(ctx, patch.CVEID, sourceName, "vendor severity", patch.VendorEnrichment.VendorSeverity)
		fixState := indexableVendorValue(ctx, patch.CVEID, sourceName, "vendor fix state", patch.VendorEnrichment.VendorFixState)
		if err := q.UpsertVendorEnrichment(ctx, generated.UpsertVendorEnrichmentParams{
			CveID:          patch.CVEID,
			SourceName:     sourceName,
			VendorSeverity: dbutil.NullString(feed.StripNullBytes(derefString(severity))),
			VendorFixState: dbutil.NullString(feed.StripNullBytes(derefString(fixState))),
			Enrichment:     enrichmentJSON,
		}); err != nil {
			return fmt.Errorf("merge: upsert vendor enrichment: %w", err)
		}
	}

	return tx.Commit()
}

// canonicalize recomputes one CVE's canonical row and child tables from its
// current cve_sources rows. The caller holds the CVE's advisory lock.
func canonicalize(ctx context.Context, q *generated.Queries, cveID string) error {
	// Step 4: read all sources and resolve canonical field values.
	sources, err := q.GetAllCVESources(ctx, cveID)
	if err != nil {
		return fmt.Errorf("merge: get cve sources: %w", err)
	}
	resolved, err := resolve(sources)
	if err != nil {
		return fmt.Errorf("merge: resolve sources: %w", err)
	}
	for _, v := range resolved.leftOut {
		v.log(ctx, cveID)
	}

	// Step 5: compute material_hash.
	materialHash := ComputeMaterialHash(MaterialFields{
		Status:           resolved.Status,
		Severity:         resolved.Severity,
		CVSSv3Score:      resolved.CVSSv3Score,
		CVSSv3Vector:     resolved.CVSSv3Vector,
		CVSSv4Score:      resolved.CVSSv4Score,
		CVSSv4Vector:     resolved.CVSSv4Vector,
		CWEIDs:           resolved.CWEIDs,
		ExploitAvail:     resolved.ExploitAvailable,
		InCISAKEV:        resolved.InCISAKEV,
		KEVRansomwareUse: resolved.KEVRansomwareUse,
		AffectedPkgs:     buildAffectedPkgKeys(resolved.AffectedPackages),
		AffectedCPEs:     buildCPEStrings(resolved.AffectedCPEs),
	})

	// Step 5.5: compute match_inputs_hash over the alert rule match inputs that
	// material_hash leaves out, so a change to them re-checks the CVE without
	// firing rules whose match did not change.
	matchInputsHash := ComputeMatchInputsHash(MatchInputFields{
		CNAAffected:   resolved.CNAAffected,
		CPEMatches:    resolved.CPEMatches,
		KEVDateAdded:  resolved.KEVDateAdded,
		KEVDueDate:    resolved.KEVDueDate,
		Description:   resolved.DescriptionPrimary,
		DatePublished: resolved.DatePublished,
		PackageNames:  collectPackageNames(resolved.AffectedPackages),
	})

	// Ensure slices are non-nil so pq.Array sends "[]" not "null".
	cweIDs := resolved.CWEIDs
	if cweIDs == nil {
		cweIDs = []string{}
	}

	// Step 6: upsert cves. All resolved fields are always written; date_modified_canonical
	// is only bumped when material_hash changes, and date_match_inputs_changed only
	// when match_inputs_hash changes, both to this one clock value (CASE expressions in SQL).
	if err := q.UpsertCVE(ctx, generated.UpsertCVEParams{
		CveID:                 cveID,
		Status:                dbutil.NullString(resolved.Status),
		DatePublished:         toNullTimePtr(resolved.DatePublished),
		DateModifiedSourceMax: toNullTimePtr(resolved.DateModifiedSourceMax),
		DateModifiedCanonical: time.Now().UTC(),
		DescriptionPrimary:    dbutil.NullStringPtr(resolved.DescriptionPrimary),
		Severity:              dbutil.NullString(resolved.Severity),
		CvssV3Score:           toNullFloat64(resolved.CVSSv3Score),
		CvssV3Vector:          dbutil.NullString(resolved.CVSSv3Vector),
		CvssV3Source:          dbutil.NullString(resolved.CVSSv3Source),
		CvssV4Score:           toNullFloat64(resolved.CVSSv4Score),
		CvssV4Vector:          dbutil.NullString(resolved.CVSSv4Vector),
		CvssV4Source:          dbutil.NullString(resolved.CVSSv4Source),
		CvssScoreDiverges:     resolved.CVSSScoreDiverges,
		CweIds:                cweIDs,
		ExploitAvailable:      resolved.ExploitAvailable,
		InCisaKev:             resolved.InCISAKEV,
		MaterialHash:          dbutil.NullString(materialHash),
		MatchInputsHash:       dbutil.NullString(matchInputsHash),
		KevRansomwareUse:      resolved.KEVRansomwareUse,
		KevDateAdded:          toNullTimePtr(resolved.KEVDateAdded),
		KevDueDate:            toNullTimePtr(resolved.KEVDueDate),
	}); err != nil {
		return fmt.Errorf("merge: upsert cves: %w", err)
	}

	// Step 7: tombstone — NULL out sensitive fields for rejected/withdrawn CVEs.
	if resolved.IsWithdrawn {
		if err := q.TombstoneCVE(ctx, cveID); err != nil {
			return fmt.Errorf("merge: tombstone: %w", err)
		}
	}

	// Step 8: delete + re-insert child tables.
	// References — deduplicated by url_canonical via ON CONFLICT DO NOTHING.
	if err := q.DeleteCVEReferences(ctx, cveID); err != nil {
		return fmt.Errorf("merge: delete references: %w", err)
	}
	for _, ref := range resolved.References {
		tags := ref.Tags
		if tags == nil {
			tags = []string{}
		}
		if err := q.InsertCVEReference(ctx, generated.InsertCVEReferenceParams{
			CveID:        cveID,
			Url:          ref.URL,
			UrlCanonical: ref.URLCanonical,
			Tags:         tags,
		}); err != nil {
			return fmt.Errorf("merge: insert reference: %w", err)
		}
	}

	// Affected packages.
	if err := q.DeleteCVEAffectedPackages(ctx, cveID); err != nil {
		return fmt.Errorf("merge: delete affected packages: %w", err)
	}
	for _, pkg := range resolved.AffectedPackages {
		if err := q.InsertAffectedPackage(ctx, generated.InsertAffectedPackageParams{
			CveID:        cveID,
			Ecosystem:    pkg.Ecosystem,
			PackageName:  pkg.PackageName,
			Namespace:    dbutil.NullString(pkg.Namespace),
			RangeType:    dbutil.NullString(pkg.RangeType),
			Introduced:   dbutil.NullString(pkg.Introduced),
			Fixed:        dbutil.NullString(pkg.Fixed),
			LastAffected: dbutil.NullString(pkg.LastAffected),
			Events:       toNullRawMessage(pkg.Events),
		}); err != nil {
			return fmt.Errorf("merge: insert affected package: %w", err)
		}
	}

	// Record the first sighting of each distribution fix. This insert never changes
	// an existing row, so a fix keeps the date of the first merge that showed it,
	// even after its sources stop listing it.
	if fixes := fixFirstSeenParams(cveID, resolved.AffectedPackages); len(fixes.FixedVersions) > 0 {
		if err := q.InsertCVEFixFirstSeen(ctx, fixes); err != nil {
			return fmt.Errorf("merge: record fix first seen: %w", err)
		}
	}

	// Affected CPEs — deduplicated by cpe_normalized via ON CONFLICT DO NOTHING.
	if err := q.DeleteCVEAffectedCPEs(ctx, cveID); err != nil {
		return fmt.Errorf("merge: delete affected CPEs: %w", err)
	}
	for _, cpe := range resolved.AffectedCPEs {
		if err := q.InsertAffectedCPE(ctx, generated.InsertAffectedCPEParams{
			CveID:         cveID,
			Cpe:           cpe.CPE,
			CpeNormalized: cpe.CPENormalized,
		}); err != nil {
			return fmt.Errorf("merge: insert affected CPE: %w", err)
		}
	}

	// CPE match ranges and CNA affected entries. Neither is a material_hash input,
	// so a change here alone does not bump date_modified_canonical. Their CNA names
	// and vulnerable CPE products are match_inputs_hash inputs (step 5.5).
	if err := replaceVersionRanges(ctx, q, cveID, resolved); err != nil {
		return err
	}

	// Step 9: apply staged EPSS. The staging row is always deleted regardless
	// of whether a score was found — prevents stale accumulation (pitfall §2.7).
	// Skip applying the score if the CVE is withdrawn/rejected (tombstoned in Step 7).
	staging, err := q.GetEPSSStaging(ctx, cveID)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("merge: get EPSS staging: %w", err)
	}
	if err == nil && !resolved.IsWithdrawn {
		// Score in staging: apply to cves. IS DISTINCT FROM guard prevents
		// dead tuples if score happens to match the current value.
		if err := q.UpdateCVEEPSS(ctx, generated.UpdateCVEEPSSParams{
			CveID:     cveID,
			EpssScore: sql.NullFloat64{Float64: staging.EpssScore, Valid: true},
		}); err != nil {
			return fmt.Errorf("merge: apply staged EPSS: %w", err)
		}
	}
	// Always drain staging entry — even on sql.ErrNoRows (no-op DELETE is fine).
	if err := q.DeleteEPSSStaging(ctx, cveID); err != nil {
		return fmt.Errorf("merge: delete EPSS staging: %w", err)
	}

	// Step 10: update FTS index. IS DISTINCT FROM guard in SQL prevents writing
	// when tsvector content hasn't changed (e.g., only timestamps/scores changed).
	text := searchTextOf(derefString(resolved.DescriptionPrimary), resolved.CWEIDs, collectPackageNames(resolved.AffectedPackages))
	if text.cut {
		slog.WarnContext(ctx, "merge: text too long for the search index, a search does not find the end of it",
			"cve_id", cveID, "limit_bytes", maxSearchTextBytes)
	}
	if err := q.UpsertCVESearchIndex(ctx, generated.UpsertCVESearchIndexParams{
		CveID:        cveID,
		Description:  text.description,
		CweNames:     text.cweNames,
		PackageNames: text.packageNames,
	}); err != nil {
		return fmt.Errorf("merge: upsert search index: %w", err)
	}

	return nil
}

// replaceVersionRanges rewrites a CVE's cve_cpe_matches and cve_cna_affected rows
// from the resolved sources.
func replaceVersionRanges(ctx context.Context, q *generated.Queries, cveID string, resolved ResolvedCVE) error {
	if err := q.DeleteCVECPEMatches(ctx, cveID); err != nil {
		return fmt.Errorf("merge: delete CPE matches: %w", err)
	}
	for _, m := range resolved.CPEMatches {
		if err := q.InsertCPEMatch(ctx, generated.InsertCPEMatchParams{
			CveID:                 cveID,
			Cpe:                   m.CPE,
			CpeNormalized:         m.CPENormalized,
			VersionStartIncluding: dbutil.NullString(m.VersionStartIncluding),
			VersionStartExcluding: dbutil.NullString(m.VersionStartExcluding),
			VersionEndIncluding:   dbutil.NullString(m.VersionEndIncluding),
			VersionEndExcluding:   dbutil.NullString(m.VersionEndExcluding),
			Vulnerable:            m.Vulnerable,
		}); err != nil {
			return fmt.Errorf("merge: insert CPE match: %w", err)
		}
	}

	if err := q.DeleteCVECNAAffected(ctx, cveID); err != nil {
		return fmt.Errorf("merge: delete CNA affected: %w", err)
	}
	for _, a := range resolved.CNAAffected {
		versions := a.Versions
		if versions == nil {
			versions = []feed.CNAVersion{}
		}
		versionsJSON, err := json.Marshal(versions)
		if err != nil {
			return fmt.Errorf("merge: marshal CNA versions: %w", err)
		}
		if err := q.InsertCNAAffected(ctx, generated.InsertCNAAffectedParams{
			CveID:         cveID,
			Vendor:        dbutil.NullString(a.Vendor),
			Product:       dbutil.NullString(a.Product),
			PackageName:   dbutil.NullString(a.PackageName),
			CollectionUrl: dbutil.NullString(a.CollectionURL),
			DefaultStatus: dbutil.NullString(a.DefaultStatus),
			Versions:      versionsJSON,
			PackageKey:    dbutil.NullString(a.PackageKey),
		}); err != nil {
			return fmt.Errorf("merge: insert CNA affected: %w", err)
		}
	}
	return nil
}

// --- sql.Null* conversion helpers ---

func toNullFloat64(f *float64) sql.NullFloat64 {
	if f == nil {
		return sql.NullFloat64{}
	}
	return sql.NullFloat64{Float64: *f, Valid: true}
}

func toNullTimePtr(t *time.Time) sql.NullTime {
	if t == nil {
		return sql.NullTime{}
	}
	return sql.NullTime{Time: *t, Valid: true}
}

func toNullRawMessage(msg json.RawMessage) pqtype.NullRawMessage {
	if msg == nil {
		return pqtype.NullRawMessage{}
	}
	return pqtype.NullRawMessage{RawMessage: msg, Valid: true}
}

func derefString(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// --- material_hash helper types ---

// buildAffectedPkgKeys converts resolved packages to the minimal key form
// used in material_hash computation.
func buildAffectedPkgKeys(pkgs []feed.AffectedPackage) []affectedPkgKey {
	keys := make([]affectedPkgKey, 0, len(pkgs))
	for _, p := range pkgs {
		keys = append(keys, affectedPkgKey{
			Ecosystem:    p.Ecosystem,
			PackageName:  ecosystem.FoldPackageName(p.Ecosystem, p.PackageName),
			Introduced:   p.Introduced,
			Fixed:        p.Fixed,
			LastAffected: p.LastAffected,
			RangeClass:   rangeClass(p),
		})
	}
	return keys
}

// buildCPEStrings extracts the normalized CPE strings for material_hash.
func buildCPEStrings(cpes []feed.AffectedCPE) []string {
	out := make([]string, 0, len(cpes))
	for _, c := range cpes {
		out = append(out, c.CPENormalized)
	}
	return out
}

// fixFirstSeenParams lists a CVE's distribution fixes for InsertCVEFixFirstSeen:
// one entry per range whose ecosystem is a distribution release, that has a
// fixed version and that is not a GIT range. The query reads the three arrays in parallel, so they are built
// here together and always have equal lengths.
func fixFirstSeenParams(cveID string, pkgs []feed.AffectedPackage) generated.InsertCVEFixFirstSeenParams {
	params := generated.InsertCVEFixFirstSeenParams{
		CveID:         cveID,
		Ecosystems:    []string{},
		PackageNames:  []string{},
		FixedVersions: []string{},
	}
	for _, p := range pkgs {
		// A GIT range's fixed value is a source commit, not a shipped version.
		if p.Fixed == "" || !ecosystem.IsDistro(p.Ecosystem) || p.RangeType == "GIT" {
			continue
		}
		params.Ecosystems = append(params.Ecosystems, p.Ecosystem)
		params.PackageNames = append(params.PackageNames, p.PackageName)
		params.FixedVersions = append(params.FixedVersions, p.Fixed)
	}
	return params
}

// collectPackageNames extracts unique package names for FTS indexing, sorted
// lexicographically so feed reordering does not change the tsvector (§5.3).
func collectPackageNames(pkgs []feed.AffectedPackage) []string {
	names := make([]string, 0, len(pkgs))
	for _, p := range pkgs {
		names = append(names, p.PackageName)
	}
	return ftsPackageNames(names)
}

// ftsPackageNames returns names de-duplicated and sorted bytewise. Merge and
// the search index rebuild both order package names with it (searchTextOf), so the same
// packages always produce the same tsvector regardless of database collation.
func ftsPackageNames(names []string) []string {
	sorted := slices.Clone(names)
	slices.Sort(sorted)
	return slices.Compact(sorted)
}

// bindAdvisoryToCVE handles an advisory stored under a different CVE from the one
// it now names. If it is that CVE's only source the whole record follows it.
// Otherwise only its row leaves, and Ingest's upsert writes it under the new CVE.
func bindAdvisoryToCVE(ctx context.Context, tx *sql.Tx, q *generated.Queries, patch feed.CanonicalPatch, sourceName, sourceID string) error {
	oldCVEID, err := q.FindCVEBySourceID(ctx, generated.FindCVEBySourceIDParams{
		SourceName: sourceName,
		SourceID:   sourceID,
		CveID:      patch.CVEID,
	})
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("merge: find CVE by source ID: %w", err)
	}

	// Lock the old CVE too. Lock order is new ID (held), then old ID; Postgres's
	// deadlock detector handles the rare crossed pair.
	if oldKey := CVEAdvisoryKey(oldCVEID); oldKey != CVEAdvisoryKey(patch.CVEID) {
		if _, err := tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock($1)", oldKey); err != nil {
			return fmt.Errorf("merge: advisory lock (old ID): %w", err)
		}
	}

	remaining, err := q.CountCVESources(ctx, oldCVEID)
	if err != nil {
		return fmt.Errorf("merge: count sources: %w", err)
	}
	if remaining == 1 {
		if err := migrateCVEPK(ctx, tx, oldCVEID, patch.CVEID); err != nil {
			return fmt.Errorf("merge: migrate CVE PK: %w", err)
		}
		return nil
	}

	// Only the advisory's row moves. Its distribution fixes that the new ID does not
	// hold yet are recorded there with this merge's time, because cve_fix_first_seen
	// rows carry no source and cannot be attributed to the moved advisory. The old ID
	// keeps its rows.
	if err := q.DeleteCVESource(ctx, generated.DeleteCVESourceParams{
		CveID: oldCVEID, SourceName: sourceName, SourceID: sourceID,
	}); err != nil {
		return fmt.Errorf("merge: remove advisory from old CVE: %w", err)
	}
	return canonicalize(ctx, q, oldCVEID)
}

// moveAlertEvents carries a CVE's alert events to its new ID and reports whether any
// moved. alert_events is org-scoped, and this worker path acts across orgs. Each event's
// outcome depends on what the new ID already holds for the same org and rule:
//   - an event at the same hash, open or resolved: the event would collide with it. It
//     stays on the old ID and is closed, because it cannot stay open against a CVE that
//     no longer exists. Its fan-out payload is retired, and only an event that changes
//     from open to resolved takes a new feed position;
//   - an open event at another hash: the event moves and its payload is retired, because
//     that CVE's alert is already sent, owed or suppressed;
//   - only resolved events at other hashes, or none: the event moves and its payload's
//     cve_id is rewritten to the new ID, so the alert it owes is still delivered.
//
// Moved events take new feed positions, so a feed poller sees them change.
func moveAlertEvents(ctx context.Context, tx *sql.Tx, oldID, newID string) (bool, error) {
	if _, err := tx.ExecContext(ctx, "SET LOCAL app.bypass_rls = 'on'"); err != nil {
		return false, fmt.Errorf("enable rls bypass (%s→%s): %w", oldID, newID, err)
	}
	// Positions may be drawn only under each org's feed lock, taken before the rows. The
	// first event of another org can commit under oldID while this transaction waits for
	// the locks or moves the rows. Locking that org's feed as well would break the lock-key
	// order of lockAlertEventFeedsFor and could deadlock with another rename. Rolling back
	// to the savepoint releases the locks and undoes the moves, so each attempt locks
	// every org's feed in order. The loop ends when no other org has an event under oldID.
	if _, err := tx.ExecContext(ctx, "SAVEPOINT move_alert_events"); err != nil {
		return false, fmt.Errorf("set savepoint (%s→%s): %w", oldID, newID, err)
	}
	for {
		locked, err := lockAlertEventFeedsFor(ctx, tx, oldID)
		if err != nil {
			return false, fmt.Errorf("lock alert event feeds (%s→%s): %w", oldID, newID, err)
		}
		// A match that is recorded on its own, which is one that can be delivered, holds the
		// CVE's row until its event commits (store.AlertRecheck). This lock waits for it and
		// keeps the next one out, so the check below sees the event of any org.
		if _, err := tx.ExecContext(ctx, "SELECT FROM cves WHERE cve_id = $1 FOR UPDATE", oldID); err != nil {
			return false, fmt.Errorf("lock CVE (%s→%s): %w", oldID, newID, err)
		}
		// The EXISTS reads the statement's snapshot, so events this statement moves do not
		// count. jsonb_set of a null payload is null.
		res, err := tx.ExecContext(ctx, `
			UPDATE alert_events a SET cve_id = $2, feed_seq = nextval('alert_event_feed_seq'),
			    fanout_payload = CASE
			        WHEN EXISTS (SELECT 1 FROM alert_events o
			                     WHERE o.org_id = a.org_id AND o.rule_id = a.rule_id
			                       AND o.cve_id = $2 AND o.last_match_state)
			        THEN NULL
			        ELSE jsonb_set(a.fanout_payload, '{cve_id}', to_jsonb($2::text))
			    END
			WHERE a.cve_id = $1 AND a.org_id = ANY($3)
			  AND NOT EXISTS (
			      SELECT 1 FROM alert_events t
			      WHERE t.org_id = a.org_id AND t.rule_id = a.rule_id
			        AND t.cve_id = $2 AND t.material_hash = a.material_hash
			  )`, oldID, newID, pq.Array(locked))
		if err != nil {
			return false, fmt.Errorf("move alert events (%s→%s): %w", oldID, newID, err)
		}
		// CASE evaluates nextval only in the branch taken, so only an event that changes
		// from open to resolved draws a new feed position.
		if _, err := tx.ExecContext(ctx, `
			UPDATE alert_events
			SET fanout_payload = NULL,
			    last_match_state = false,
			    resolved_at = COALESCE(resolved_at, statement_timestamp()),
			    feed_seq = CASE WHEN last_match_state THEN nextval('alert_event_feed_seq') ELSE feed_seq END
			WHERE cve_id = $1 AND org_id = ANY($2) AND (last_match_state OR fanout_payload IS NOT NULL)`, oldID, pq.Array(locked)); err != nil {
			return false, fmt.Errorf("close alert events (%s→%s): %w", oldID, newID, err)
		}
		count, err := res.RowsAffected()
		if err != nil {
			return false, fmt.Errorf("count moved alert events (%s→%s): %w", oldID, newID, err)
		}
		var otherOrgs bool
		if err := tx.QueryRowContext(ctx,
			"SELECT EXISTS(SELECT 1 FROM alert_events WHERE cve_id = $1 AND org_id <> ALL($2))",
			oldID, pq.Array(locked)).Scan(&otherOrgs); err != nil {
			return false, fmt.Errorf("check for events left to move (%s→%s): %w", oldID, newID, err)
		}
		if !otherOrgs {
			return count > 0, nil
		}
		if _, err := tx.ExecContext(ctx, "ROLLBACK TO SAVEPOINT move_alert_events"); err != nil {
			return false, fmt.Errorf("roll back to savepoint (%s→%s): %w", oldID, newID, err)
		}
	}
}

// lockAlertEventFeedsFor takes the feed lock (LockAlertEventFeed) of each org that has
// an event under cveID, and returns those orgs. The caller holds no other feed lock.
// Locks are taken in lock-key order, so two transactions locking overlapping sets of
// orgs cannot each wait for a lock the other holds.
func lockAlertEventFeedsFor(ctx context.Context, tx *sql.Tx, cveID string) ([]uuid.UUID, error) {
	rows, err := tx.QueryContext(ctx, `
		SELECT DISTINCT org_id, hashtext(org_id::text) AS lock_key
		FROM alert_events
		WHERE cve_id = $1
		ORDER BY lock_key, org_id`, cveID)
	if err != nil {
		return nil, err
	}
	orgs := []uuid.UUID{} // not nil: <> ALL of a null array is null
	for rows.Next() {
		var org uuid.UUID
		var key int32
		if err := rows.Scan(&org, &key); err != nil {
			_ = rows.Close()
			return nil, err
		}
		orgs = append(orgs, org)
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	q := generated.New(tx)
	for _, org := range orgs {
		if err := q.LockAlertEventFeed(ctx, org); err != nil {
			return nil, err
		}
	}
	return orgs, nil
}

// migrateCVEPK renames a CVE's primary key from oldID to newID across all
// tables. Called within an advisory-locked transaction when alias resolution
// promotes a native OSV/GHSA advisory ID (e.g., GHSA-xxxx) to a canonical
// CVE ID (e.g., CVE-2024-1234).
//
// Handles two cases:
//   - Simple rename: newID doesn't exist yet — update all rows from old to new.
//   - Collision (merge-and-delete): newID already exists (e.g., NVD published
//     CVE-2024-1234 independently). Move cve_sources from old to new, delete
//     orphaned old rows, and let Ingest re-resolve from all sources.
func migrateCVEPK(ctx context.Context, tx *sql.Tx, oldID, newID string) error {
	alertsMoved, err := moveAlertEvents(ctx, tx, oldID, newID)
	if err != nil {
		return err
	}
	// Both cases below take oldID out of cves: the rename changes the key, which the
	// foreign key refuses while rows still name oldID, and the collision deletes the
	// row, which would cascade to them. So the fix sightings move first.
	if err := moveFixFirstSeen(ctx, tx, oldID, newID); err != nil {
		return err
	}

	// Check whether the target CVE already exists.
	var targetExists bool
	err = tx.QueryRowContext(ctx,
		"SELECT EXISTS(SELECT 1 FROM cves WHERE cve_id = $1)", newID).Scan(&targetExists)
	if err != nil {
		return fmt.Errorf("check target exists (%s→%s): %w", oldID, newID, err)
	}

	if targetExists {
		err = migrateCVEPKMerge(ctx, tx, oldID, newID)
	} else {
		err = migrateCVEPKRename(ctx, tx, oldID, newID)
	}
	if err != nil {
		return err
	}

	// The CVE ID is a match input for rules keyed on it (CVE-ID watchlist items,
	// cve_id conditions), and neither change hash covers it. Without this stamp a
	// failed realtime evaluation of the new ID would never be retried by the batch
	// evaluator. The merge's later UpsertCVE keeps the stamp when match_inputs_hash
	// is unchanged and replaces it with its own clock value when the hash changes.
	if _, err := tx.ExecContext(ctx,
		"UPDATE cves SET date_match_inputs_changed = now() WHERE cve_id = $1", newID); err != nil {
		return fmt.Errorf("mark renamed CVE for re-check (%s→%s): %w", oldID, newID, err)
	}
	if !alertsMoved {
		return nil
	}

	// A moved alert may not match its new CVE, and must resolve when it does not.
	// The re-check stamp above brings the CVE to the batch evaluator, which selects
	// on either date; a CVE whose alerts moved is also marked modified here. The EPSS
	// evaluator, which alone runs EPSS-only rules, selects on the date of the score, so
	// that date is stamped too, even when newID has no score.
	if _, err := tx.ExecContext(ctx,
		"UPDATE cves SET date_modified_canonical = now(), date_epss_updated = now() WHERE cve_id = $1", newID); err != nil {
		return fmt.Errorf("mark moved alert target (%s→%s): %w", oldID, newID, err)
	}
	return nil
}

// moveFixFirstSeen moves a CVE's cve_fix_first_seen rows to its new ID. When the
// new ID already holds the same fix, the earlier sighting is kept, with its package
// name spelling, and a NULL date counts as earliest: it means the fix was stored
// before tracking began. The insert names the target CVE before its cves row may
// exist, which the deferred foreign key allows.
func moveFixFirstSeen(ctx context.Context, tx *sql.Tx, oldID, newID string) error {
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO cve_fix_first_seen (cve_id, ecosystem, package_name, fixed_version, first_seen_at)
		SELECT $2, ecosystem, package_name, fixed_version, first_seen_at
		FROM cve_fix_first_seen
		WHERE cve_id = $1
		ON CONFLICT (cve_id, fix_key) DO UPDATE
		SET package_name = EXCLUDED.package_name, first_seen_at = EXCLUDED.first_seen_at
		WHERE cve_fix_first_seen.first_seen_at IS NOT NULL
		  AND (EXCLUDED.first_seen_at IS NULL OR EXCLUDED.first_seen_at < cve_fix_first_seen.first_seen_at)`,
		oldID, newID); err != nil {
		return fmt.Errorf("move fix first seen (%s→%s): %w", oldID, newID, err)
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM cve_fix_first_seen WHERE cve_id = $1", oldID); err != nil {
		return fmt.Errorf("delete old fix first seen (%s→%s): %w", oldID, newID, err)
	}
	return nil
}

// migrateCVEPKRename handles the simple case: newID doesn't exist yet, so all
// rows are renamed from oldID to newID. An EPSS score belongs to its CVE ID, so the
// record drops oldID's, and a score staged for either ID stays under that ID: Ingest
// step 9 applies newID's.
func migrateCVEPKRename(ctx context.Context, tx *sql.Tx, oldID, newID string) error {
	// Delete search index first — FK to cves without ON UPDATE CASCADE.
	if _, err := tx.ExecContext(ctx,
		"DELETE FROM cve_search_index WHERE cve_id = $1", oldID); err != nil {
		return fmt.Errorf("delete search index (%s→%s): %w", oldID, newID, err)
	}

	updates := []struct {
		desc string
		q    string
	}{
		{"update sources", "UPDATE cve_sources SET cve_id = $2 WHERE cve_id = $1"},
		{"update references", "UPDATE cve_references SET cve_id = $2 WHERE cve_id = $1"},
		{"update packages", "UPDATE cve_affected_packages SET cve_id = $2 WHERE cve_id = $1"},
		{"update CPEs", "UPDATE cve_affected_cpes SET cve_id = $2 WHERE cve_id = $1"},
		{"update CPE matches", "UPDATE cve_cpe_matches SET cve_id = $2 WHERE cve_id = $1"},
		{"update CNA affected", "UPDATE cve_cna_affected SET cve_id = $2 WHERE cve_id = $1"},
		{"update vendor enrichment", "UPDATE cve_vendor_enrichment SET cve_id = $2 WHERE cve_id = $1"},
		{"update raw payloads", "UPDATE cve_raw_payloads SET cve_id = $2 WHERE cve_id = $1"},
		{"update cves PK", "UPDATE cves SET cve_id = $2, epss_score = NULL, date_epss_updated = NULL WHERE cve_id = $1"},
	}
	for _, step := range updates {
		if _, err := tx.ExecContext(ctx, step.q, oldID, newID); err != nil {
			return fmt.Errorf("%s (%s→%s): %w", step.desc, oldID, newID, err)
		}
	}
	return nil
}

// migrateCVEPKMerge handles the collision case: newID already exists as an
// independently ingested CVE. Moves cve_sources from old to new (skipping
// duplicates), deletes all orphaned old rows, and lets Ingest re-resolve
// the canonical record from the combined sources.
func migrateCVEPKMerge(ctx context.Context, tx *sql.Tx, oldID, newID string) error {
	// Move non-conflicting cve_sources from old to new. Conflicting rows
	// (same source_name and source_id under both IDs) stay under old and get
	// deleted below — Ingest step 2 will upsert the current source under newID anyway.
	if _, err := tx.ExecContext(ctx, `
		UPDATE cve_sources s SET cve_id = $2
		WHERE s.cve_id = $1
		  AND NOT EXISTS (
		      SELECT 1 FROM cve_sources t
		      WHERE t.cve_id = $2 AND t.source_name = s.source_name AND t.source_id = s.source_id
		  )`,
		oldID, newID); err != nil {
		return fmt.Errorf("merge sources (%s→%s): %w", oldID, newID, err)
	}

	// Delete all remaining rows under the old ID. Child tables first, then
	// cves parent. Ingest steps 4-10 re-resolve everything from the combined
	// cve_sources under newID.
	deletes := []struct {
		desc string
		q    string
	}{
		{"delete old search index", "DELETE FROM cve_search_index WHERE cve_id = $1"},
		{"delete old sources", "DELETE FROM cve_sources WHERE cve_id = $1"},
		{"delete old references", "DELETE FROM cve_references WHERE cve_id = $1"},
		{"delete old packages", "DELETE FROM cve_affected_packages WHERE cve_id = $1"},
		{"delete old CPEs", "DELETE FROM cve_affected_cpes WHERE cve_id = $1"},
		{"delete old CPE matches", "DELETE FROM cve_cpe_matches WHERE cve_id = $1"},
		{"delete old CNA affected", "DELETE FROM cve_cna_affected WHERE cve_id = $1"},
		{"delete old vendor enrichment", "DELETE FROM cve_vendor_enrichment WHERE cve_id = $1"},
		{"delete old raw payloads", "DELETE FROM cve_raw_payloads WHERE cve_id = $1"},
		{"delete old EPSS staging", "DELETE FROM epss_staging WHERE cve_id = $1"},
		{"delete old cves row", "DELETE FROM cves WHERE cve_id = $1"},
	}
	for _, step := range deletes {
		if _, err := tx.ExecContext(ctx, step.q, oldID); err != nil {
			return fmt.Errorf("%s (%s→%s): %w", step.desc, oldID, newID, err)
		}
	}
	return nil
}
