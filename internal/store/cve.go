// ABOUTME: Store methods for CVE reads, search, and EPSS. Write path is in the merge pipeline.
// ABOUTME: ListCVEs and SearchCVEs handle pagination; GetCVEDetail fetches child tables sequentially.
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	sq "github.com/Masterminds/squirrel"

	"github.com/scarson/cvert-ops/internal/ecosystem"
	generated "github.com/scarson/cvert-ops/internal/store/generated"
)

// GetCVE returns the canonical CVE row for the given ID, or (nil, nil) if
// the CVE does not exist.
func (s *Store) GetCVE(ctx context.Context, cveID string) (*generated.CVE, error) {
	row, err := s.q.GetCVE(ctx, cveID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &row, nil
}

// CVEChangeHashes holds the two hashes whose change triggers realtime alert
// evaluation: material_hash and match_inputs_hash. A missing row or value is "".
type CVEChangeHashes struct {
	Material    string
	MatchInputs string
}

// GetCVEChangeHashes returns the material_hash and match_inputs_hash of a CVE,
// with empty strings when the CVE does not exist or a hash is NULL.
func (s *Store) GetCVEChangeHashes(ctx context.Context, cveID string) (CVEChangeHashes, error) {
	var material, matchInputs sql.NullString
	err := s.db.QueryRowContext(ctx,
		"SELECT material_hash, match_inputs_hash FROM cves WHERE cve_id = $1", cveID,
	).Scan(&material, &matchInputs)
	if errors.Is(err, sql.ErrNoRows) {
		return CVEChangeHashes{}, nil
	}
	if err != nil {
		return CVEChangeHashes{}, fmt.Errorf("get cve change hashes: %w", err)
	}
	return CVEChangeHashes{Material: material.String, MatchInputs: matchInputs.String}, nil
}

// GetCVEDetail fetches the canonical CVE row plus all child tables (references,
// affected packages, affected CPEs). Returns (nil, nil, nil, nil, nil) when
// the CVE does not exist; returns (nil, nil, nil, nil, err) on query failure.
func (s *Store) GetCVEDetail(ctx context.Context, cveID string) (
	cve *generated.CVE,
	refs []generated.CveReference,
	pkgs []generated.CveAffectedPackage,
	cpes []generated.CveAffectedCpe,
	err error,
) {
	cve, err = s.GetCVE(ctx, cveID)
	if err != nil || cve == nil {
		return nil, nil, nil, nil, err
	}
	refs, err = s.q.GetCVEReferences(ctx, cveID)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("get references: %w", err)
	}
	pkgs, err = s.q.GetCVEAffectedPackages(ctx, cveID)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("get affected packages: %w", err)
	}
	cpes, err = s.q.GetCVEAffectedCPEs(ctx, cveID)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("get affected CPEs: %w", err)
	}
	return cve, refs, pkgs, cpes, nil
}

// GetCVEAffectedPackageNames returns the ecosystem and name of each package that a CVE
// affects, once each, ordered by ecosystem and name.
func (s *Store) GetCVEAffectedPackageNames(ctx context.Context, cveID string) ([]generated.GetCVEAffectedPackageNamesRow, error) {
	names, err := s.q.GetCVEAffectedPackageNames(ctx, cveID)
	if err != nil {
		return nil, fmt.Errorf("get affected package names: %w", err)
	}
	return names, nil
}

// GetCVEVersionRanges returns what a CVE affects by version: its vulnerable NVD
// CPE matches, which skip "running on" platforms, and its CNA affected entries.
func (s *Store) GetCVEVersionRanges(ctx context.Context, cveID string) ([]generated.CveCpeMatch, []generated.CveCnaAffected, error) {
	matches, err := s.q.GetCVEVulnerableCPEMatches(ctx, cveID)
	if err != nil {
		return nil, nil, fmt.Errorf("get CPE matches: %w", err)
	}
	cnaAffected, err := s.q.GetCVECNAAffected(ctx, cveID)
	if err != nil {
		return nil, nil, fmt.Errorf("get CNA affected: %w", err)
	}
	return matches, cnaAffected, nil
}

// ListCVEs returns a page of CVE rows ordered by date_modified_canonical desc,
// cve_id. This is the base query for the no-filter paginated case; the API
// layer uses squirrel for dynamic filter queries.
func (s *Store) ListCVEs(ctx context.Context, limit, offset int32) ([]generated.CVE, error) {
	return s.q.ListCVEs(ctx, generated.ListCVEsParams{Limit: limit, Offset: offset})
}

// GetCVESources returns all source rows for the given CVE, ordered by
// source_name. Used by the GET /cves/{id}/sources endpoint.
func (s *Store) GetCVESources(ctx context.Context, cveID string) ([]generated.CveSource, error) {
	return s.q.GetAllCVESources(ctx, cveID)
}

// SearchParams holds the parsed filter and pagination parameters for
// SearchCVEs. Cursor fields are pre-parsed from the opaque base64 cursor.
type SearchParams struct {
	Q        string
	Severity []string
	CVSSMin  *float64
	CVSSMax  *float64
	DateFrom *time.Time
	DateTo   *time.Time
	// DateBefore keeps CVEs whose date_modified_canonical is strictly before this
	// instant: the exclusive form of DateTo, for a bound that ends a whole day.
	DateBefore   *time.Time
	CWEID        *string
	Ecosystem    *string
	PackageName  *string
	InCISAKEV    *bool
	ExploitAvail *bool
	EPSSMin      *float64
	EPSSMax      *float64

	// KEVRansomwareUse filters on cves.kev_ransomware_use; false includes CVEs not in KEV.
	KEVRansomwareUse *bool
	// KEVAddedSince keeps CVEs whose kev_date_added is at or after this instant.
	// CVEs with no kev_date_added never match.
	KEVAddedSince *time.Time

	// Parsed from cursor: position of last item on previous page.
	// When non-nil, results start after this item.
	CursorDate  *time.Time
	CursorCVEID string

	// Limit is the page size. The caller may request Limit+1 rows to detect
	// whether a next page exists, then truncate to Limit before returning.
	Limit int
}

// SearchCVEs executes a dynamic filtered query using squirrel. It returns
// up to Limit+1 rows (caller detects next page by checking len > Limit).
//
// All filters are optional; a zero-value SearchParams returns the first page
// of all CVEs ordered by date_modified_canonical DESC, cve_id DESC.
//
// Keyset pagination: CursorDate + CursorCVEID encode the last seen row's sort
// position. For the nullable EPSS/date_published columns a COALESCE sentinel
// is applied to prevent NULL rows from disappearing (pitfall §pagination).
func (s *Store) SearchCVEs(ctx context.Context, p SearchParams) ([]generated.CVE, error) {
	psql := sq.StatementBuilder.PlaceholderFormat(sq.Dollar)
	sb := psql.Select(cveColumns...).From("cves")

	// FTS search via cve_search_index.
	if p.Q != "" {
		sb = sb.
			Join("cve_search_index si ON cves.cve_id = si.cve_id").
			Where("si.fts_document @@ websearch_to_tsquery('english', ?)", p.Q)
	}

	// Severity filter — IN ($1, $2, ...) is safe since the API takes at most 50 severities.
	// Compared in lower case: feeds store it in either case, and clients may send either.
	if len(p.Severity) > 0 {
		lowered := make([]string, len(p.Severity))
		for i, severity := range p.Severity {
			lowered[i] = strings.ToLower(severity)
		}
		sb = sb.Where(sq.Eq{"lower(cves.severity)": lowered})
	}

	// CVSS score range.
	if p.CVSSMin != nil {
		// Prefer v4 score, fall back to v3. A CVE with neither score compares NULL and
		// is left out, as the parameter's documentation says.
		sb = sb.Where("COALESCE(cves.cvss_v4_score, cves.cvss_v3_score) >= ?", *p.CVSSMin)
	}
	if p.CVSSMax != nil {
		sb = sb.Where("COALESCE(cves.cvss_v4_score, cves.cvss_v3_score) <= ?", *p.CVSSMax)
	}

	// Date range on date_modified_canonical.
	if p.DateFrom != nil {
		sb = sb.Where("cves.date_modified_canonical >= ?", *p.DateFrom)
	}
	if p.DateTo != nil {
		sb = sb.Where("cves.date_modified_canonical <= ?", *p.DateTo)
	}
	if p.DateBefore != nil {
		sb = sb.Where("cves.date_modified_canonical < ?", *p.DateBefore)
	}

	// CWE ID — array containment: $1 = ANY(cves.cwe_ids).
	if p.CWEID != nil {
		sb = sb.Where("? = ANY(cves.cwe_ids)", *p.CWEID)
	}

	// Ecosystem / package filter via EXISTS subquery to avoid duplicate rows
	// when a CVE affects multiple packages in the same ecosystem.
	// A name without a release matches every release of that ecosystem, as alert rules do.
	if p.Ecosystem != nil {
		const ecosystemMatches = "(lower(p.ecosystem) = lower(?) OR starts_with(lower(p.ecosystem), lower(?) || ':'))"
		if p.PackageName != nil {
			sb = sb.Where(
				"EXISTS (SELECT 1 FROM cve_affected_packages p WHERE p.cve_id = cves.cve_id AND "+ecosystemMatches+
					" AND "+ecosystem.FoldedNameSQL("p.ecosystem", "p.package_name")+" = ?)",
				*p.Ecosystem, *p.Ecosystem, ecosystem.FoldPackageName(*p.Ecosystem, *p.PackageName),
			)
		} else {
			sb = sb.Where(
				"EXISTS (SELECT 1 FROM cve_affected_packages p WHERE p.cve_id = cves.cve_id AND "+ecosystemMatches+")",
				*p.Ecosystem, *p.Ecosystem,
			)
		}
	}

	// Boolean flags.
	if p.InCISAKEV != nil {
		sb = sb.Where(sq.Eq{"cves.in_cisa_kev": *p.InCISAKEV})
	}
	if p.ExploitAvail != nil {
		sb = sb.Where(sq.Eq{"cves.exploit_available": *p.ExploitAvail})
	}
	if p.KEVRansomwareUse != nil {
		sb = sb.Where(sq.Eq{"cves.kev_ransomware_use": *p.KEVRansomwareUse})
	}

	// KEV date added lower bound. A NULL kev_date_added fails the comparison, so
	// CVEs not in KEV drop out.
	if p.KEVAddedSince != nil {
		sb = sb.Where("cves.kev_date_added >= ?", *p.KEVAddedSince)
	}

	// EPSS score range. COALESCE guards against NULL rows being dropped (pitfall §pagination).
	if p.EPSSMin != nil {
		sb = sb.Where("COALESCE(cves.epss_score, -1) >= ?", *p.EPSSMin)
	}
	if p.EPSSMax != nil {
		sb = sb.Where("COALESCE(cves.epss_score, 2) <= ?", *p.EPSSMax)
	}

	// Keyset cursor: WHERE (date_modified_canonical, cve_id) < (last_date, last_id)
	// Both columns are DESC; row comparison handles the composite tiebreak correctly.
	// (A, B) < (C, D) ≡ A < C OR (A = C AND B < D).
	if p.CursorDate != nil && p.CursorCVEID != "" {
		sb = sb.Where("(cves.date_modified_canonical, cves.cve_id) < (?, ?)", *p.CursorDate, p.CursorCVEID)
	}

	sb = sb.
		OrderBy("cves.date_modified_canonical DESC, cves.cve_id DESC").
		Limit(uint64(p.Limit)) //nolint:gosec // G115: Limit is validated as 1-101 by huma before reaching here

	query, args, err := sb.ToSql()
	if err != nil {
		return nil, fmt.Errorf("store: build search query: %w", err)
	}

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("store: search cves: %w", err)
	}
	defer rows.Close() //nolint:errcheck

	var results []generated.CVE
	for rows.Next() {
		c, scanErr := scanCVERow(rows)
		if scanErr != nil {
			return nil, fmt.Errorf("store: scan cve row: %w", scanErr)
		}
		results = append(results, c)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: rows error: %w", err)
	}

	return results, nil
}

// GetCVESnapshot returns the subset of CVE fields needed for alert delivery payloads,
// or (nil, nil) if the CVE does not exist.
func (s *Store) GetCVESnapshot(ctx context.Context, cveID string) (*generated.GetCVESnapshotRow, error) {
	row, err := s.q.GetCVESnapshot(ctx, cveID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get cve snapshot: %w", err)
	}
	return &row, nil
}
