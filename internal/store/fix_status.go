// ABOUTME: Reads the stored data a CVE's fix-status view is built from, in one read-only snapshot:
// ABOUTME: the CVE row, OSV rows and first-seen rows of the CVE and its tracker records, and the Red Hat enrichment.
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/scarson/cvert-ops/internal/check"
	"github.com/scarson/cvert-ops/internal/fixstatus"
	generated "github.com/scarson/cvert-ops/internal/store/generated"
)

// cve_sources and cve_vendor_enrichment source_name values of the feeds the
// fix-status view reads (merge.SourceOSV and merge.SourceRedHat).
const (
	fixStatusSourceOSV    = "osv"
	fixStatusSourceRedHat = "redhat"
)

// FixStatusInput returns the stored data of a CVE that fixstatus.Assemble builds
// its fix-status view from, or (nil, nil) when the CVE does not exist. Every row
// is read in one snapshot, so a concurrent merge cannot show half its change.
//
// The OSV and first-seen rows are those of the CVE and of its per-CVE tracker
// records (check.TrackerIDsFor), which are stored under their own IDs. Withdrawn
// OSV rows are included; Assemble leaves them out. The Red Hat enrichment is
// dropped when the CVE's Red Hat rows are all withdrawn
// (fixstatus.LiveRedHatEnrichment).
func (s *Store) FixStatusInput(ctx context.Context, cveID string) (*fixstatus.Input, error) {
	var in *fixstatus.Input
	err := s.withCorpusSnapshotTx(ctx, func(q *generated.Queries) error {
		cve, err := q.GetCVE(ctx, cveID)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("get cve: %w", err)
		}
		ids := append([]string{cveID}, check.TrackerIDsFor(cveID)...)

		sources, err := q.ListFixStatusSources(ctx, ids)
		if err != nil {
			return fmt.Errorf("list fix-status sources: %w", err)
		}
		osvRows := []fixstatus.SourceRow{}
		redHatRows := []fixstatus.SourceRow{}
		for _, src := range sources {
			row := fixstatus.SourceRow{SourceID: src.SourceID, NormalizedJSON: src.NormalizedJson}
			switch {
			case src.SourceName == fixStatusSourceOSV:
				osvRows = append(osvRows, row)
			case src.SourceName == fixStatusSourceRedHat && src.CveID == cveID:
				redHatRows = append(redHatRows, row)
			}
		}

		var enrichment []byte
		rh, err := q.GetVendorEnrichment(ctx, generated.GetVendorEnrichmentParams{CveID: cveID, SourceName: fixStatusSourceRedHat})
		switch {
		case errors.Is(err, sql.ErrNoRows):
		case err != nil:
			return fmt.Errorf("get Red Hat enrichment: %w", err)
		default:
			enrichment = rh.Enrichment
		}

		seen, err := q.ListFixStatusFirstSeen(ctx, ids)
		if err != nil {
			return fmt.Errorf("list fix first-seen rows: %w", err)
		}
		firstSeen := make([]fixstatus.FirstSeenRow, len(seen))
		for i, r := range seen {
			firstSeen[i] = fixstatus.FirstSeenRow{
				Ecosystem:    r.Ecosystem,
				PackageName:  r.PackageName,
				FixedVersion: r.FixedVersion,
				FirstSeenAt:  utcTime(r.FirstSeenAt),
			}
		}

		var status *string
		if cve.Status.Valid {
			status = &cve.Status.String
		}
		in = &fixstatus.Input{
			CVEID:            cve.CveID,
			CVEStatus:        status,
			Published:        utcTime(cve.DatePublished),
			OSVSources:       osvRows,
			RedHatEnrichment: fixstatus.LiveRedHatEnrichment(redHatRows, enrichment),
			FirstSeen:        firstSeen,
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return in, nil
}

// utcTime returns a nullable timestamp in UTC, or nil for NULL.
func utcTime(t sql.NullTime) *time.Time {
	if !t.Valid {
		return nil
	}
	utc := t.Time.UTC()
	return &utc
}
