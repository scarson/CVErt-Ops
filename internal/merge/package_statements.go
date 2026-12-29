// ABOUTME: Scopes statements to the language packages each live advisory lists.
// ABOUTME: CVE descriptions need a single advisory that covers every such package.
package merge

import (
	"github.com/scarson/cvert-ops/internal/ecosystem"
	"github.com/scarson/cvert-ops/internal/feed"
)

// Every language package counts toward coverage. The value says whether
// that package can also receive a version assessment.
func languageKeys(pkgs []feed.AffectedPackage) map[string]bool {
	var keys map[string]bool
	for _, p := range pkgs {
		if ecosystem.IsLanguage(p.Ecosystem) {
			if keys == nil {
				keys = make(map[string]bool)
			}
			keys[ecosystem.PackageKeyFor(p.Ecosystem, p.PackageName)] = ecosystem.TakesItemVersion(p.Ecosystem)
		}
	}
	return keys
}

func packageStatements(rows []sourceRow, packages []feed.AffectedPackage) map[string]string {
	all := languageKeys(packages)
	if len(all) == 0 {
		return nil
	}
	var marks map[string]string
	apply := func(keys map[string]bool, kind string) {
		if kind == "" {
			return
		}
		if marks == nil {
			marks = make(map[string]string)
		}
		for key, versioned := range keys {
			if versioned && (marks[key] == "" || kind == otherVersions) {
				marks[key] = kind
			}
		}
	}

	covered := false
	for _, row := range rows {
		if row.patch.IsWithdrawn || (row.name != SourceGHSA && row.name != SourceOSV) {
			continue
		}
		keys := languageKeys(row.patch.AffectedPackages)
		if len(keys) == 0 {
			continue
		}
		// The union contains every live row's keys, so equal counts imply equal sets.
		covered = covered || len(keys) == len(all)
		apply(keys, versionStatement(derefString(row.patch.DescriptionPrimary)))
		apply(keys, versionStatement(row.patch.AdvisorySummary))
	}
	if covered {
		for _, row := range rows {
			if !row.patch.IsWithdrawn && isStatusAuthority(row.name) {
				apply(all, versionStatement(derefString(row.patch.DescriptionPrimary)))
			}
		}
	}
	return marks
}
