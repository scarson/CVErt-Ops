// ABOUTME: Recomputes package statements from stored source rows in resumable slices.
// ABOUTME: Changes to a statement or its decision rule move the evaluator date under the merge lock.
package merge

import (
	"context"
	"fmt"
	"time"

	"github.com/scarson/cvert-ops/internal/dbutil"
	"github.com/scarson/cvert-ops/internal/ecosystem"
	generated "github.com/scarson/cvert-ops/internal/store/generated"
)

// AssessmentQueue is the maintenance queue scheduled by the upgrade migration.
const AssessmentQueue = "system_assess_versions"

// A revision identifies the patterns and rule for which a cursor is valid.
const assessmentRevision = 1

// AssessmentProgress records the last committed CVE in a revision's walk.
type AssessmentProgress struct {
	Revision int    `json:"revision"`
	After    string `json:"after,omitempty"`
}

// AssessVersions walks language packages in CVE order. A failed slice can be
// replayed because each committed CVE already has its intended marks.
func AssessVersions(ctx context.Context, s Store, progress AssessmentProgress, slice time.Duration) (AssessmentProgress, bool, error) {
	if progress.Revision != assessmentRevision {
		progress = AssessmentProgress{Revision: assessmentRevision}
	}
	start := time.Now()
	q := generated.New(s.DB())
	names := ecosystem.VersionedNames()
	for {
		ids, err := q.ListAssessmentCVEs(ctx, generated.ListAssessmentCVEsParams{AfterCveID: progress.After, Ecosystems: names})
		if err != nil {
			return progress, false, fmt.Errorf("list assessment CVEs: %w", err)
		}
		if len(ids) == 0 {
			return progress, true, nil
		}
		for _, id := range ids {
			if err := assessCVE(ctx, s, id); err != nil {
				return progress, false, fmt.Errorf("assess versions for %s: %w", id, err)
			}
			progress.After = id
			if time.Since(start) >= slice {
				return progress, false, nil
			}
		}
	}
}

func assessCVE(ctx context.Context, s Store, id string) error {
	// Bound even a blocked update to less than the evaluator's two-minute rescan.
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	tx, err := s.DB().BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	q := generated.New(tx)
	if err := q.LockCVEAdvisoryKeys(ctx, []int64{CVEAdvisoryKey(id)}); err != nil {
		return fmt.Errorf("merge lock: %w", err)
	}
	sources, err := q.GetAllCVESources(ctx, id)
	if err != nil {
		return fmt.Errorf("read sources: %w", err)
	}
	resolved, err := resolve(sources)
	if err != nil {
		return fmt.Errorf("resolve: %w", err)
	}
	pkgs, err := q.GetCVEAffectedPackages(ctx, id)
	if err != nil {
		return fmt.Errorf("read packages: %w", err)
	}
	changed := false
	for _, p := range pkgs {
		mark := dbutil.NullString(resolved.UnassessedVersions[ecosystem.PackageKeyFor(p.Ecosystem, p.PackageName)])
		if mark == p.UnassessedVersions {
			continue
		}
		if err := q.SetPackageStatement(ctx, generated.SetPackageStatementParams{ID: p.ID, UnassessedVersions: mark}); err != nil {
			return fmt.Errorf("update statement: %w", err)
		}
		changed = true
	}
	// Even with the same mark, a different decision rule can change a match.
	if changed || len(resolved.UnassessedVersions) > 0 {
		if err := q.RecordStatementChange(ctx, generated.RecordStatementChangeParams{CveID: id, MatchInputsHash: dbutil.NullString(resolved.matchInputsHash())}); err != nil {
			return fmt.Errorf("record statement change: %w", err)
		}
	}
	return tx.Commit()
}
