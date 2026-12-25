// ABOUTME: HTTP handlers for CVE listing, detail, and search endpoints.
// ABOUTME: Supports keyset pagination, faceted search, and full-text search via FTS index.
package api

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/scarson/cvert-ops/internal/ecosystem"
	"github.com/scarson/cvert-ops/internal/store"
	generated "github.com/scarson/cvert-ops/internal/store/generated"
)

// registerCVERoutes wires up the four CVE endpoints on the huma API.
// All endpoints require authentication. CVE data is global (not org-scoped).
//
//	GET /cves           — paginated search with full filter set
//	GET /cves/{cve_id}  — single CVE detail with child tables
//	GET /cves/{cve_id}/sources — per-source normalized payloads
//	GET /cves/{cve_id}/fix-status — fix status per distribution release
func registerCVERoutes(api huma.API, srv *Server) {
	authMW := huma.Middlewares{srv.requireAuthHuma(srv.corpusRateLimitMiddleware)}

	huma.Register(api, huma.Operation{
		OperationID: "list-cves",
		Method:      http.MethodGet,
		Path:        "/cves",
		Summary:     "Search CVEs",
		Description: "Paginated CVE search with full-text search, facet filters, and keyset pagination.",
		Tags:        []string{"CVEs"},
		Middlewares: authMW,
	}, listCVEsHandler(srv.store))

	huma.Register(api, huma.Operation{
		OperationID: "get-cve",
		Method:      http.MethodGet,
		Path:        "/cves/{cve_id}",
		Summary:     "Get CVE detail",
		Description: "Returns the canonical CVE row with affected packages, CPEs, and references.",
		Tags:        []string{"CVEs"},
		Middlewares: authMW,
	}, getCVEHandler(srv.store))

	huma.Register(api, huma.Operation{
		OperationID: "get-cve-sources",
		Method:      http.MethodGet,
		Path:        "/cves/{cve_id}/sources",
		Summary:     "Get CVE source payloads",
		Description: "Returns per-source normalized payloads for a CVE, for cross-source comparison.",
		Tags:        []string{"CVEs"},
		Middlewares: authMW,
	}, getCVESourcesHandler(srv.store))

	huma.Register(api, huma.Operation{
		OperationID: "get-cve-fix-status",
		Method:      http.MethodGet,
		Path:        "/cves/{cve_id}/fix-status",
		Summary:     "Get CVE fix status by distribution release",
		Description: "Returns, for each Linux distribution release with data about the CVE, whether it is fixed, with the fixed version per package and when the fix appeared. Data comes from OSV distribution advisories and per-CVE tracker records, and from the Red Hat Security Data API. A rejected or withdrawn CVE has no releases.",
		Tags:        []string{"CVEs"},
		Middlewares: authMW,
	}, getCVEFixStatusHandler(srv.store))
}

// ── Response types ────────────────────────────────────────────────────────────

// CVEItem is the list-view representation of a CVE (no child tables).
type CVEItem struct {
	CVEID              string   `json:"cve_id"`
	Status             *string  `json:"status,omitzero" nullable:"false"`
	DatePublished      *string  `json:"date_published,omitzero" nullable:"false" format:"date-time"` // RFC3339
	DateModified       string   `json:"date_modified" format:"date-time"`                            // RFC3339
	DateFirstSeen      string   `json:"date_first_seen" format:"date-time"`                          // RFC3339
	DescriptionPrimary *string  `json:"description_primary,omitzero" nullable:"false"`
	Severity           *string  `json:"severity,omitzero" nullable:"false"`
	CVSSv3Score        *float64 `json:"cvss_v3_score,omitempty"`
	CVSSv4Score        *float64 `json:"cvss_v4_score,omitempty"`
	CVSSScoreDiverges  bool     `json:"cvss_score_diverges"`
	CWEIDs             []string `json:"cwe_ids"`
	ExploitAvailable   bool     `json:"exploit_available"`
	InCISAKEV          bool     `json:"in_cisa_kev"`
	KEVRansomwareUse   bool     `json:"kev_ransomware_use" doc:"CISA KEV records known use of this vulnerability in ransomware campaigns. False when the CVE is not in KEV."`
	KEVDateAdded       *string  `json:"kev_date_added,omitzero" nullable:"false" format:"date" doc:"Date CISA added the CVE to the KEV catalog (YYYY-MM-DD). Absent when the CVE is not in KEV."`
	KEVDueDate         *string  `json:"kev_due_date,omitzero" nullable:"false" format:"date" doc:"Date by which CISA requires US federal agencies to remediate the CVE (YYYY-MM-DD). Absent when the CVE is not in KEV."`
	EPSSScore          *float64 `json:"epss_score,omitempty"`
}

// CVEDetail extends CVEItem with child-table data.
type CVEDetail struct {
	CVEItem
	CVSSv3Vector       *string                   `json:"cvss_v3_vector,omitzero" nullable:"false"`
	CVSSv4Vector       *string                   `json:"cvss_v4_vector,omitzero" nullable:"false"`
	AffectedPackages   []AffectedPackageResponse `json:"affected_packages"`
	AffectedCPEs       []AffectedCPEResponse     `json:"affected_cpes" doc:"Every CPE the sources name for this CVE, once each. Includes platforms NVD marks not vulnerable, such as the operating system an affected application runs on. For what is affected, read affected_cpe_matches. From Red Hat it holds the releases with a fix and those Red Hat gives as affected without one, and none it gives as not affected or under investigation."`
	AffectedCPEMatches []CPEMatchResponse        `json:"affected_cpe_matches" doc:"NVD's affected CPEs with their version ranges, one entry per range: NVD repeats a CPE with a different range per release branch. Empty until CVErt Ops ingests an NVD record with configurations for the CVE. A CPE that carries its version in the string has no range fields."`
	CNAAffected        []CNAAffectedResponse     `json:"cna_affected" doc:"Products and versions as the CVE Numbering Authority published them, which can be present before NVD analyses the CVE. Holds the distinct entries of both the CVE record and NVD's copy of it, so a product can appear twice when one copy lags the other. When neither names Microsoft, it also holds the products Microsoft's own advisory (MSRC) names as affected, with the upper bound of the affected versions where it gives one. Empty until CVErt Ops ingests a record carrying this data, so an empty list does not mean the CNA published none."`
	References         []ReferenceResponse       `json:"references"`
}

// AffectedPackageResponse is the API representation of a cve_affected_packages row.
type AffectedPackageResponse struct {
	Ecosystem    string  `json:"ecosystem"`
	PackageName  string  `json:"package_name"`
	Namespace    *string `json:"namespace,omitzero" nullable:"false"`
	RangeType    *string `json:"range_type,omitzero" nullable:"false"`
	Introduced   *string `json:"introduced,omitzero" nullable:"false"`
	Fixed        *string `json:"fixed,omitzero" nullable:"false"`
	LastAffected *string `json:"last_affected,omitzero" nullable:"false" doc:"Upper bound of the range, inclusive: the last version known to be affected. Absent when the range has none; a range usually has fixed or last_affected, not both."`
}

// AffectedCPEResponse is the API representation of a cve_affected_cpes row.
type AffectedCPEResponse struct {
	CPE           string `json:"cpe"`
	CPENormalized string `json:"cpe_normalized"`
}

// CPEMatchResponse is the API representation of a vulnerable cve_cpe_matches row.
type CPEMatchResponse struct {
	CPE                   string  `json:"cpe"`
	CPENormalized         string  `json:"cpe_normalized"`
	VersionStartIncluding *string `json:"version_start_including,omitzero" nullable:"false"`
	VersionStartExcluding *string `json:"version_start_excluding,omitzero" nullable:"false"`
	VersionEndIncluding   *string `json:"version_end_including,omitzero" nullable:"false"`
	VersionEndExcluding   *string `json:"version_end_excluding,omitzero" nullable:"false"`
}

// CNAAffectedResponse is the API representation of a cve_cna_affected row.
type CNAAffectedResponse struct {
	Vendor        *string              `json:"vendor,omitzero" nullable:"false"`
	Product       *string              `json:"product,omitzero" nullable:"false"`
	PackageName   *string              `json:"package_name,omitzero" nullable:"false"`
	CollectionURL *string              `json:"collection_url,omitzero" nullable:"false"`
	DefaultStatus *string              `json:"default_status,omitzero" nullable:"false" doc:"Status of versions the versions list does not mention: affected, unaffected or unknown."`
	Versions      []CNAVersionResponse `json:"versions"`
}

// CNAVersionResponse is one element of a CNA's versions list. Its JSON field names
// match feed.CNAVersion, the form stored in cve_cna_affected.versions.
type CNAVersionResponse struct {
	Version         string                     `json:"version,omitempty" doc:"Start of the range when less_than or less_than_or_equal is set, otherwise a single version. Free text unless version_type names a scheme."`
	LessThan        string                     `json:"less_than,omitempty"`
	LessThanOrEqual string                     `json:"less_than_or_equal,omitempty"`
	Status          string                     `json:"status,omitempty" doc:"affected, unaffected or unknown."`
	VersionType     string                     `json:"version_type,omitempty"`
	Changes         []CNAVersionChangeResponse `json:"changes,omitempty" doc:"Versions inside the range where status stops applying, such as a backported fix."`
}

// CNAVersionChangeResponse is one element of a CNA version's changes list.
type CNAVersionChangeResponse struct {
	At     string `json:"at,omitempty"`
	Status string `json:"status,omitempty"`
}

// ReferenceResponse is the API representation of a cve_references row.
type ReferenceResponse struct {
	URL  string   `json:"url"`
	Tags []string `json:"tags"`
}

// CVESourceResponse is the API representation of a cve_sources row.
type CVESourceResponse struct {
	SourceName         string          `json:"source_name"`
	SourceID           *string         `json:"source_id,omitzero" nullable:"false"`
	NormalizedJSON     json.RawMessage `json:"normalized_json"`
	SourceDateModified *string         `json:"source_date_modified,omitzero" nullable:"false" format:"date-time"` // RFC3339
	SourceURL          *string         `json:"source_url,omitzero" nullable:"false"`
	IngestedAt         string          `json:"ingested_at" format:"date-time"` // RFC3339
}

// cveListCursor is the internal JSON structure encoded in the opaque cursor string.
type cveListCursor struct {
	// SortDate is the date_modified_canonical of the last row, encoded as RFC3339.
	SortDate string `json:"d"`
	// CVEID is the cve_id of the last row.
	CVEID string `json:"id"`
}

// encodeCursor base64-encodes the cursor JSON (opaque to API clients).
func encodeCursor(last generated.CVE) string {
	c := cveListCursor{
		SortDate: last.DateModifiedCanonical.UTC().Format(time.RFC3339Nano),
		CVEID:    last.CveID,
	}
	b, _ := json.Marshal(c)
	return base64.RawURLEncoding.EncodeToString(b)
}

// decodeCursor base64-decodes the opaque cursor, returning a parsed cursor or nil.
// The JSON is decoded strictly (see decodePageCursor): an edited cursor with an
// unknown, case-variant or duplicate member is invalid.
func decodeCursor(s string) (*cveListCursor, error) {
	if s == "" {
		return nil, nil
	}
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("invalid cursor (base64): %w", err)
	}
	var c cveListCursor
	if err := jsonv2.Unmarshal(b, &c, jsonv2.RejectUnknownMembers(true)); err != nil {
		return nil, fmt.Errorf("invalid cursor (json): %w", err)
	}
	if problem := nullCharacterProblem(b); problem != nil {
		return nil, errors.New("invalid cursor: " + problem.Message)
	}
	if c.CVEID == "" {
		return nil, fmt.Errorf("invalid cursor: missing cve_id")
	}
	return &c, nil
}

// cveToItem converts a generated CVE row to a CVEItem for list responses.
func cveToItem(c generated.CVE) CVEItem {
	item := CVEItem{
		CVEID:             c.CveID,
		DateModified:      c.DateModifiedCanonical.UTC().Format(time.RFC3339),
		DateFirstSeen:     c.DateFirstSeen.UTC().Format(time.RFC3339),
		CVSSScoreDiverges: c.CvssScoreDiverges,
		CWEIDs:            c.CweIds,
		ExploitAvailable:  c.ExploitAvailable,
		InCISAKEV:         c.InCisaKev,
		KEVRansomwareUse:  c.KevRansomwareUse,
		KEVDateAdded:      calendarDate(c.KevDateAdded),
		KEVDueDate:        calendarDate(c.KevDueDate),
	}
	if c.Status.Valid {
		item.Status = &c.Status.String
	}
	if c.DatePublished.Valid {
		s := c.DatePublished.Time.UTC().Format(time.RFC3339)
		item.DatePublished = &s
	}
	if c.DescriptionPrimary.Valid {
		item.DescriptionPrimary = &c.DescriptionPrimary.String
	}
	if c.Severity.Valid {
		item.Severity = &c.Severity.String
	}
	if c.CvssV3Score.Valid {
		item.CVSSv3Score = &c.CvssV3Score.Float64
	}
	if c.CvssV4Score.Valid {
		item.CVSSv4Score = &c.CvssV4Score.Float64
	}
	if c.EpssScore.Valid {
		item.EPSSScore = &c.EpssScore.Float64
	}
	if item.CWEIDs == nil {
		item.CWEIDs = []string{} // never return null for arrays in JSON
	}
	return item
}

// ── GET /cves ─────────────────────────────────────────────────────────────────

// ListCVEsInput defines query parameters for the paginated CVE list.
//
// huma v2 does not support pointer types in query/path/header/form parameters
// (panics at route registration). Simple optional string params use empty string
// as "not set". Numeric and boolean optionals that require pointer semantics
// (0 and false are valid filter values) are declared as strings and parsed in
// the Resolve method.
type ListCVEsInput struct {
	Q           string   `query:"q" maxLength:"1000" doc:"Full-text search query (supports quoted phrases and negation), at most 1000 characters"`
	Severity    []string `query:"severity" maxItems:"50" doc:"Comma-separated severities to match, such as critical,high, at most 50. Each value is compared, without regard to case, with the severity stored for the CVE. Feeds normally send a CVSS rating: critical, high, medium, low or none. Values are not checked against a list, so a value no CVE holds matches nothing. unknown is matched as a literal value too: it matches only a CVE whose stored severity is the text unknown. A CVE with no severity matches no value, so this filter cannot select CVEs without one. Empty = no filter."`
	DateFrom    string   `query:"date_from" doc:"Keep CVEs whose date_modified is at or after this point. A date (YYYY-MM-DD) means 00:00:00 UTC on that day, so the whole day is included. An RFC 3339 timestamp with a UTC offset (2026-12-01T12:00:00Z or 2026-12-01T07:00:00-05:00, fractional seconds allowed) means that instant, included. A value that parses as neither a date nor an RFC 3339 timestamp is refused with 422 at query.date_from. Empty = no filter."`
	DateTo      string   `query:"date_to" doc:"Keep CVEs whose date_modified is at or before this point. A date (YYYY-MM-DD) covers that whole UTC day: CVEs modified before 00:00:00 UTC on the next day. An RFC 3339 timestamp with a UTC offset (2026-12-01T12:00:00Z or 2026-12-01T07:00:00-05:00, fractional seconds allowed) means that instant, included. A value that parses as neither a date nor an RFC 3339 timestamp is refused with 422 at query.date_to. Empty = no filter."`
	CWEID       string   `query:"cwe_id" doc:"Filter by CWE ID (e.g. CWE-79); empty = no filter"`
	Ecosystem   string   `query:"ecosystem" doc:"Filter by affected package ecosystem, using OSV's names; a name without a release matches every release; empty = no filter"`
	PackageName string   `query:"package_name" doc:"Filter by affected package name within ecosystem. ecosystem is required with it: package_name alone is refused with 422. Empty = no filter."`
	// Boolean filters: "true", "false", or "" (no filter).
	InCISAKEV    string `query:"in_cisa_kev" doc:"Filter by CISA KEV status: 'true', 'false', or empty for no filter"`
	ExploitAvail string `query:"exploit_available" doc:"Filter by exploit availability: 'true', 'false', or empty for no filter"`
	// KEV filters, parsed by Resolve.
	KEVRansomwareUse string `query:"kev_ransomware_use" doc:"Filter by known ransomware campaign use recorded in CISA KEV: 'true', 'false' (includes CVEs not in KEV), or empty for no filter"`
	KEVAddedSince    string `query:"kev_added_since" doc:"Filter CVEs added to CISA KEV on or after this date (YYYY-MM-DD, read as 00:00 UTC); excludes CVEs not in KEV; empty = no filter"`
	// Score filters, parsed by Resolve.
	CVSSMin string `query:"cvss_min" doc:"Keep CVEs whose CVSS base score is at least this number, from 0 to 10. The score compared is the CVSS v4 score where the CVE has one and the CVSS v3 score otherwise; a CVE with neither does not match. A hexadecimal value such as 0x1p-2 is refused. Empty = no filter."`
	CVSSMax string `query:"cvss_max" doc:"Keep CVEs whose CVSS base score is at most this number, from 0 to 10. The score compared is the CVSS v4 score where the CVE has one and the CVSS v3 score otherwise; a CVE with neither does not match. A hexadecimal value such as 0x1p-2 is refused. Empty = no filter."`
	EPSSMin string `query:"epss_min" doc:"Keep CVEs whose EPSS score is at least this number, a probability from 0 to 1 (0.05 means 5 percent; a percentage such as 5 is refused). A CVE with no EPSS score does not match. A hexadecimal value such as 0x1p-2 is refused. Empty = no filter."`
	EPSSMax string `query:"epss_max" doc:"Keep CVEs whose EPSS score is at most this number, a probability from 0 to 1 (0.05 means 5 percent; a percentage such as 5 is refused). A CVE with no EPSS score does not match. A hexadecimal value such as 0x1p-2 is refused. Empty = no filter."`
	Cursor  string `query:"cursor" doc:"Opaque pagination cursor returned in the previous response. A value the server cannot decode answers 400 with problem type urn:cvert:error:invalid_cursor; search again from the first page."`
	Limit   int    `query:"limit" minimum:"1" maximum:"100" default:"25" doc:"Page size (max 100)"`

	// Parsed from CVSSMin / CVSSMax / EPSSMin / EPSSMax by Resolve; nil when the
	// parameter is absent, so an explicit 0 stays a filter.
	cvssMin *float64
	cvssMax *float64
	epssMin *float64
	epssMax *float64

	// Parsed from InCISAKEV / ExploitAvail / KEVRansomwareUse / KEVAddedSince by Resolve.
	inCISAKEVBool        *bool
	exploitAvailBool     *bool
	kevRansomwareUseBool *bool
	kevAddedSinceTime    *time.Time

	// Parsed from DateFrom / DateTo by Resolve. A date_to date sets dateBefore, the next
	// day's midnight, so that the whole day is kept; a date_to timestamp sets dateTo.
	dateFrom   *time.Time
	dateTo     *time.Time
	dateBefore *time.Time
}

// Resolve implements huma.Resolver. It delegates to resolveOptionalFilters so
// the parsing logic can be tested independently of the full huma.Context interface.
func (i *ListCVEsInput) Resolve(_ huma.Context, _ *huma.PathBuffer) []error {
	return i.resolveOptionalFilters()
}

// resolveOptionalFilters parses the optional numeric, boolean and date query
// params huma bound as strings, and checks that package_name comes with
// ecosystem. Separated from Resolve to allow unit testing without a full
// huma.Context stub.
func (i *ListCVEsInput) resolveOptionalFilters() []error {
	var errs []error

	parseFloat := func(name, s string, lo, hi float64, dst **float64) {
		if s == "" {
			return
		}
		v, err := strconv.ParseFloat(s, 64)
		// ParseFloat accepts NaN, which fails both range comparisons, so it is
		// refused by name. It also accepts hexadecimal floats such as 0x1p-2, the only
		// form it reads that holds an x.
		if err != nil || math.IsNaN(v) || strings.ContainsAny(s, "xX") || v < lo || v > hi {
			errs = append(errs, &huma.ErrorDetail{
				Message:  fmt.Sprintf("%s must be a number between %g and %g", name, lo, hi),
				Location: "query." + name,
				Value:    s,
			})
			return
		}
		*dst = &v
	}

	parseFloat("cvss_min", i.CVSSMin, 0, 10, &i.cvssMin)
	parseFloat("cvss_max", i.CVSSMax, 0, 10, &i.cvssMax)
	parseFloat("epss_min", i.EPSSMin, 0, 1, &i.epssMin)
	parseFloat("epss_max", i.EPSSMax, 0, 1, &i.epssMax)

	parseBool := func(name, s string, dst **bool) {
		if s == "" {
			return
		}
		switch strings.ToLower(s) {
		case "true":
			b := true
			*dst = &b
		case "false":
			b := false
			*dst = &b
		default:
			errs = append(errs, &huma.ErrorDetail{
				Message:  name + " must be 'true' or 'false'",
				Location: "query." + name,
				Value:    s,
			})
		}
	}

	parseBool("in_cisa_kev", i.InCISAKEV, &i.inCISAKEVBool)
	parseBool("exploit_available", i.ExploitAvail, &i.exploitAvailBool)
	parseBool("kev_ransomware_use", i.KEVRansomwareUse, &i.kevRansomwareUseBool)

	if i.KEVAddedSince != "" {
		t, err := time.Parse(time.DateOnly, i.KEVAddedSince)
		if err != nil {
			errs = append(errs, &huma.ErrorDetail{
				Message:  "kev_added_since must be a date in the form YYYY-MM-DD",
				Location: "query.kev_added_since",
				Value:    i.KEVAddedSince,
			})
		} else {
			i.kevAddedSinceTime = &t
		}
	}

	parseDate := func(name, s string) *time.Time {
		t := parseQueryDate(s)
		if t == nil {
			errs = append(errs, &huma.ErrorDetail{
				Message:  name + " must be a date (YYYY-MM-DD) or an RFC 3339 timestamp with a UTC offset (2026-12-01T12:00:00Z)",
				Location: "query." + name,
				Value:    s,
			})
		}
		return t
	}
	if i.DateFrom != "" {
		i.dateFrom = parseDate("date_from", i.DateFrom)
	}
	if i.DateTo != "" {
		if t := parseDate("date_to", i.DateTo); t != nil {
			if isDateOnly(i.DateTo) {
				// A date covers its whole UTC day: keep CVEs modified before the
				// next day's midnight.
				nextDay := t.AddDate(0, 0, 1)
				i.dateBefore = &nextDay
			} else {
				i.dateTo = t
			}
		}
	}

	// The store applies a package name only within an ecosystem, so a name alone
	// would be answered without any package filter.
	if i.PackageName != "" && i.Ecosystem == "" {
		errs = append(errs, &huma.ErrorDetail{
			Message:  "ecosystem is required with package_name",
			Location: "query.package_name",
			Value:    i.PackageName,
		})
	}

	return errs
}

// ListCVEsOutput is the response body for GET /cves.
type ListCVEsOutput struct {
	Body *ListCVEsBody
}

// ListCVEsBody is the JSON body of the list response.
type ListCVEsBody struct {
	Items      []CVEItem `json:"items"`
	NextCursor string    `json:"next_cursor,omitempty"`
}

func listCVEsHandler(s *store.Store) func(context.Context, *ListCVEsInput) (*ListCVEsOutput, error) {
	return func(ctx context.Context, input *ListCVEsInput) (*ListCVEsOutput, error) {
		if s == nil {
			return nil, huma.Error503ServiceUnavailable("database unavailable")
		}
		// Parse optional cursor.
		// A bad cursor gets the fixed problem every list endpoint gives, with
		// no errors entries: the decode error would echo caller input.
		cur, err := decodeCursor(input.Cursor)
		if err != nil {
			return nil, typedProblem(http.StatusBadRequest, problemTypeInvalidCursor, "invalid cursor")
		}

		if input.Ecosystem != "" && !ecosystem.Valid(input.Ecosystem) {
			return nil, huma.Error422UnprocessableEntity("unknown ecosystem; valid names: " + strings.Join(ecosystem.Names(), ", "))
		}

		// Build store search params.
		p := store.SearchParams{
			Q:            input.Q,
			Severity:     input.Severity,
			CVSSMin:      input.cvssMin,
			CVSSMax:      input.cvssMax,
			CWEID:        nilIfEmpty(input.CWEID),
			Ecosystem:    nilIfEmpty(input.Ecosystem),
			PackageName:  nilIfEmpty(input.PackageName),
			InCISAKEV:    input.inCISAKEVBool,
			ExploitAvail: input.exploitAvailBool,
			EPSSMin:      input.epssMin,
			EPSSMax:      input.epssMax,
			Limit:        input.Limit + 1, // fetch one extra to detect next page

			KEVRansomwareUse: input.kevRansomwareUseBool,
			KEVAddedSince:    input.kevAddedSinceTime,

			DateFrom:   input.dateFrom,
			DateTo:     input.dateTo,
			DateBefore: input.dateBefore,
		}

		// Apply cursor position.
		if cur != nil {
			cursorDate, err := time.Parse(time.RFC3339Nano, cur.SortDate)
			if err != nil {
				cursorDate, err = time.Parse(time.RFC3339, cur.SortDate)
				if err != nil {
					return nil, typedProblem(http.StatusBadRequest, problemTypeInvalidCursor, "invalid cursor")
				}
			}
			p.CursorDate = &cursorDate
			p.CursorCVEID = cur.CVEID
		}

		rows, err := s.SearchCVEs(ctx, p)
		if err != nil {
			return nil, fmt.Errorf("list cves: %w", err)
		}

		// Detect next page by checking for the extra row.
		hasMore := len(rows) > input.Limit
		if hasMore {
			rows = rows[:input.Limit]
		}

		items := make([]CVEItem, len(rows))
		for i, r := range rows {
			items[i] = cveToItem(r)
		}

		var nextCursor string
		if hasMore && len(rows) > 0 {
			nextCursor = encodeCursor(rows[len(rows)-1])
		}

		return &ListCVEsOutput{Body: &ListCVEsBody{
			Items:      items,
			NextCursor: nextCursor,
		}}, nil
	}
}

// ── GET /cves/{cve_id} ────────────────────────────────────────────────────────

// GetCVEInput defines path parameters for the single-CVE endpoint.
type GetCVEInput struct {
	CVEID string `path:"cve_id" doc:"CVE identifier (e.g. CVE-2024-12345)"`
}

// GetCVEOutput is the response for GET /cves/{cve_id}.
type GetCVEOutput struct {
	Body *CVEDetail
}

func getCVEHandler(s *store.Store) func(context.Context, *GetCVEInput) (*GetCVEOutput, error) {
	return func(ctx context.Context, input *GetCVEInput) (*GetCVEOutput, error) {
		if s == nil {
			return nil, huma.Error503ServiceUnavailable("database unavailable")
		}
		cve, refs, pkgs, cpes, err := s.GetCVEDetail(ctx, input.CVEID)
		if err != nil {
			return nil, fmt.Errorf("get cve detail: %w", err)
		}
		if cve == nil {
			return nil, huma.Error404NotFound("CVE not found", nil)
		}
		matches, cnaRows, err := s.GetCVEVersionRanges(ctx, input.CVEID)
		if err != nil {
			return nil, fmt.Errorf("get cve version ranges: %w", err)
		}
		cnaAffected, err := cnaAffectedResponses(cnaRows)
		if err != nil {
			return nil, err
		}

		detail := &CVEDetail{
			CVEItem:            cveToItem(*cve),
			AffectedPackages:   make([]AffectedPackageResponse, 0, len(pkgs)),
			AffectedCPEs:       make([]AffectedCPEResponse, 0, len(cpes)),
			AffectedCPEMatches: cpeMatchResponses(matches),
			CNAAffected:        cnaAffected,
			References:         make([]ReferenceResponse, 0, len(refs)),
		}

		if cve.CvssV3Vector.Valid {
			detail.CVSSv3Vector = &cve.CvssV3Vector.String
		}
		if cve.CvssV4Vector.Valid {
			detail.CVSSv4Vector = &cve.CvssV4Vector.String
		}

		for _, p := range pkgs {
			r := AffectedPackageResponse{
				Ecosystem:   p.Ecosystem,
				PackageName: p.PackageName,
			}
			if p.Namespace.Valid {
				r.Namespace = &p.Namespace.String
			}
			if p.RangeType.Valid {
				r.RangeType = &p.RangeType.String
			}
			if p.Introduced.Valid {
				r.Introduced = &p.Introduced.String
			}
			if p.Fixed.Valid {
				r.Fixed = &p.Fixed.String
			}
			if p.LastAffected.Valid {
				r.LastAffected = &p.LastAffected.String
			}
			detail.AffectedPackages = append(detail.AffectedPackages, r)
		}

		for _, c := range cpes {
			detail.AffectedCPEs = append(detail.AffectedCPEs, AffectedCPEResponse{
				CPE:           c.Cpe,
				CPENormalized: c.CpeNormalized,
			})
		}

		for _, ref := range refs {
			tags := ref.Tags
			if tags == nil {
				tags = []string{}
			}
			detail.References = append(detail.References, ReferenceResponse{
				URL:  ref.Url,
				Tags: tags,
			})
		}

		return &GetCVEOutput{Body: detail}, nil
	}
}

// cpeMatchResponses converts cve_cpe_matches rows. The result is never nil, so the
// field serializes as [] rather than null.
func cpeMatchResponses(rows []generated.CveCpeMatch) []CPEMatchResponse {
	out := make([]CPEMatchResponse, 0, len(rows))
	for _, m := range rows {
		out = append(out, CPEMatchResponse{
			CPE:                   m.Cpe,
			CPENormalized:         m.CpeNormalized,
			VersionStartIncluding: nullableString(m.VersionStartIncluding),
			VersionStartExcluding: nullableString(m.VersionStartExcluding),
			VersionEndIncluding:   nullableString(m.VersionEndIncluding),
			VersionEndExcluding:   nullableString(m.VersionEndExcluding),
		})
	}
	return out
}

// cnaAffectedResponses converts cve_cna_affected rows. The result is never nil,
// so the field serializes as [] rather than null.
func cnaAffectedResponses(rows []generated.CveCnaAffected) ([]CNAAffectedResponse, error) {
	out := make([]CNAAffectedResponse, 0, len(rows))
	for _, a := range rows {
		versions := []CNAVersionResponse{}
		if err := json.Unmarshal(a.Versions, &versions); err != nil {
			return nil, fmt.Errorf("decode CNA versions for %s: %w", a.CveID, err)
		}
		out = append(out, CNAAffectedResponse{
			Vendor:        nullableString(a.Vendor),
			Product:       nullableString(a.Product),
			PackageName:   nullableString(a.PackageName),
			CollectionURL: nullableString(a.CollectionUrl),
			DefaultStatus: nullableString(a.DefaultStatus),
			Versions:      versions,
		})
	}
	return out, nil
}

// nullableString maps SQL NULL to an omitted JSON field.
func nullableString(s sql.NullString) *string {
	if !s.Valid {
		return nil
	}
	return &s.String
}

// calendarDate renders a calendar date stored as 00:00 UTC on that date as
// YYYY-MM-DD, and SQL NULL as an omitted JSON field. The UTC conversion keeps the
// date when the driver returns the instant in another zone.
func calendarDate(t sql.NullTime) *string {
	if !t.Valid {
		return nil
	}
	s := t.Time.UTC().Format(time.DateOnly)
	return &s
}

// ── GET /cves/{cve_id}/sources ────────────────────────────────────────────────

// GetCVESourcesInput defines path parameters for the sources endpoint.
type GetCVESourcesInput struct {
	CVEID string `path:"cve_id" doc:"CVE identifier"`
}

// GetCVESourcesOutput is the response for GET /cves/{cve_id}/sources.
type GetCVESourcesOutput struct {
	Body *GetCVESourcesBody
}

// GetCVESourcesBody wraps the list of source payloads.
type GetCVESourcesBody struct {
	Sources []CVESourceResponse `json:"sources"`
}

func getCVESourcesHandler(s *store.Store) func(context.Context, *GetCVESourcesInput) (*GetCVESourcesOutput, error) {
	return func(ctx context.Context, input *GetCVESourcesInput) (*GetCVESourcesOutput, error) {
		if s == nil {
			return nil, huma.Error503ServiceUnavailable("database unavailable")
		}
		// Verify the CVE exists first so we can return 404 vs empty list.
		cve, err := s.GetCVE(ctx, input.CVEID)
		if err != nil {
			return nil, fmt.Errorf("get cve: %w", err)
		}
		if cve == nil {
			return nil, huma.Error404NotFound("CVE not found", nil)
		}

		srcs, err := s.GetCVESources(ctx, input.CVEID)
		if err != nil {
			return nil, fmt.Errorf("get sources: %w", err)
		}

		out := make([]CVESourceResponse, 0, len(srcs))
		for _, src := range srcs {
			r := CVESourceResponse{
				SourceName:     src.SourceName,
				SourceID:       &src.SourceID,
				NormalizedJSON: src.NormalizedJson,
				IngestedAt:     src.IngestedAt.UTC().Format(time.RFC3339),
			}
			if src.SourceDateModified.Valid {
				s := src.SourceDateModified.Time.UTC().Format(time.RFC3339)
				r.SourceDateModified = &s
			}
			if src.SourceUrl.Valid {
				r.SourceURL = &src.SourceUrl.String
			}
			out = append(out, r)
		}

		return &GetCVESourcesOutput{Body: &GetCVESourcesBody{Sources: out}}, nil
	}
}

// ── Helpers ───────────────────────────────────────────────────────────────────

// nilIfEmpty converts a string to a *string, returning nil for empty strings.
// Used to bridge huma's required-non-pointer query params to store.SearchParams
// fields that use *string to distinguish "not set" from "set to empty".
func nilIfEmpty(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// parseQueryDate parses a user-supplied date filter value: an RFC 3339 timestamp, with
// or without fractional seconds, or a YYYY-MM-DD date. Returns nil on failure so the
// caller can refuse the value.
func parseQueryDate(s string) *time.Time {
	for _, layout := range []string{time.RFC3339, time.RFC3339Nano, time.DateOnly} {
		if t, err := time.Parse(layout, s); err == nil {
			return &t
		}
	}
	return nil
}

// isDateOnly reports whether s is a date filter value in the YYYY-MM-DD form,
// which parseQueryDate reads as 00:00 UTC on that day.
func isDateOnly(s string) bool {
	_, err := time.Parse(time.DateOnly, s)
	return err == nil
}
