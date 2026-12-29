// ABOUTME: Supplies a version assessment case shared by the HTTP and evaluator tests.
// ABOUTME: A maintenance line and a current line have fixes, with releases between them.
package testutil

import (
	"time"

	"github.com/scarson/cvert-ops/internal/feed"
)

func DjangoAdvisory() feed.CanonicalPatch {
	return feed.CanonicalPatch{
		CVEID: "CVE-2025-13473", SourceID: "PYSEC-django", Status: "Published",
		DatePublished:      new(time.Date(2025, 12, 2, 0, 0, 0, 0, time.UTC)),
		DescriptionPrimary: new("Earlier, unsupported Django series were not evaluated."),
		AffectedPackages: []feed.AffectedPackage{
			{Ecosystem: "PyPI", PackageName: "django", RangeType: "ECOSYSTEM", Introduced: "4.2a1", Fixed: "4.2.28"},
			{Ecosystem: "PyPI", PackageName: "django", RangeType: "ECOSYSTEM", Introduced: "5.2a1", Fixed: "5.2.11"},
			{Ecosystem: "PyPI", PackageName: "django", RangeType: "ECOSYSTEM", Introduced: "6.0a1", Fixed: "6.0.2"},
			{Ecosystem: "PyPI", PackageName: "django", RangeType: "ECOSYSTEM", Introduced: "4.2", Fixed: "4.2.28"},
			{Ecosystem: "PyPI", PackageName: "django", RangeType: "ECOSYSTEM", Introduced: "6.0", Fixed: "6.0.2"},
			{Ecosystem: "PyPI", PackageName: "django", RangeType: "ECOSYSTEM", Introduced: "5.2", Fixed: "5.2.11"},
		},
	}
}

var DjangoVersions = []struct{ Version, Verdict, Reason string }{
	{"3.2.25", "cannot_evaluate", "version_not_assessed"},
	{"5.0.14", "cannot_evaluate", "version_not_assessed"},
	{"5.2.10", "affected", ""},
	{"5.2.11", "not_affected", ""},
}
