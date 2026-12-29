// ABOUTME: The canonical package ecosystem vocabulary, using OSV's names.
// ABOUTME: Validates names from API callers, maps GHSA's spellings, and folds package names for comparison.

// Package ecosystem is the single definition of package ecosystem names. The names
// are those in OSV's ecosystems.txt, because OSV rows are stored as OSV sends them.
package ecosystem

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// maxValueLen matches the CHECK constraint on watchlist_items.ecosystem.
const maxValueLen = 64

// names holds OSV's ecosystems.txt as of 2026-11-08, without "[EMPTY]" and "GIT",
// which are not values of package.ecosystem, and without those in notImported.
var names = []string{
	"AlmaLinux", "Alpaquita", "Alpine", "Android", "Azure Linux", "BellSoft Hardened Containers",
	"Bitnami", "CRAN", "CleanStart", "Debian", "Echo", "GHC", "GSD", "GitHub Actions",
	"Go", "Hackage", "Hex", "Julia", "Linux", "Mageia", "Maven", "NuGet", "OSS-Fuzz",
	"Packagist", "Pub", "PyPI", "Red Hat", "Red Hat Lightwell", "Rocky Linux", "Root", "RubyGems",
	"SUSE", "SwiftURL", "TuxCare", "UVI", "Ubuntu", "VSCode", "crates.io", "npm", "opam",
	"openEuler", "openSUSE",
}

// notImported holds the ecosystems whose OSV records the OSV feed leaves out:
// three container distributions that publish one record per package and
// vulnerability. On 2026-12-28 they had 2.2 million of the 3.2 million records
// in OSV's bucket, and none of those records was filed under an imported ecosystem.
// Most name their CVE only in OSV's upstream field, which the feed does not read, so
// each would be an entry of its own without the CVE's KEV and EPSS data.
//
// Valid refuses these names: an alert rule or a watchlist item with one would be
// stored, never match, and give no sign of it.
var notImported = []string{"Chainguard", "MinimOS", "Wolfi"}

// Imported reports whether the OSV feed imports the records of an ecosystem in
// OSV's ecosystems.txt. value may have a suffix after a colon.
func Imported(value string) bool {
	base, _, _ := strings.Cut(value, ":")
	return !slices.Contains(notImported, base)
}

// NotImported returns the names in OSV's ecosystems.txt whose records are not
// imported, sorted bytewise.
func NotImported() []string {
	return slices.Clone(notImported)
}

// Refusal says why Valid refuses value: its data is not imported, or it is not the
// name of an ecosystem, in which case the valid names follow.
func Refusal(value string) string {
	if !Imported(value) {
		base, _, _ := strings.Cut(value, ":")
		return "CVErt Ops does not import " + base + " data"
	}
	return "unknown ecosystem; valid names: " + strings.Join(Names(), ", ")
}

// takesSuffix holds the names OSV data uses with a suffix after the first colon,
// usually a release, such as Debian:13 or Ubuntu:26.04:LTS.
var takesSuffix = map[string]bool{
	"AlmaLinux": true, "Alpaquita": true, "Alpine": true, "Azure Linux": true,
	"BellSoft Hardened Containers": true, "Debian": true, "Echo": true, "Mageia": true,
	"Packagist": true, "Red Hat": true, "Red Hat Lightwell": true, "Rocky Linux": true,
	"Root": true, "SUSE": true, "TuxCare": true, "Ubuntu": true, "VSCode": true,
	"openEuler": true, "openSUSE": true,
}

// distros holds the base names whose packages are built by a distribution, where
// one version string has meaning only within one release.
var distros = map[string]bool{
	"AlmaLinux": true, "Alpaquita": true, "Alpine": true, "Azure Linux": true,
	"BellSoft Hardened Containers": true, "Chainguard": true, "Debian": true, "Echo": true,
	"Mageia": true, "MinimOS": true, "Red Hat": true, "Red Hat Lightwell": true,
	"Rocky Linux": true, "SUSE": true, "TuxCare": true, "Ubuntu": true, "Wolfi": true,
	"openEuler": true, "openSUSE": true,
}

// listsUnfixed holds the distros whose stored rows include ranges with no fix:
// on the full ingest of 2026-11-13, every other distro stored none. A distro
// added to distros is fixes-only until its data shows otherwise.
var listsUnfixed = map[string]bool{
	"Alpaquita": true, "BellSoft Hardened Containers": true, "Chainguard": true, "Debian": true,
	"Echo": true, "MinimOS": true, "Ubuntu": true, "Wolfi": true,
}

// ListsFixesOnly reports whether ecosystem is a distribution whose feed records
// only issued fixes, so a vulnerability it has not fixed has no row.
func ListsFixesOnly(ecosystem string) bool {
	base, _, _ := strings.Cut(ecosystem, ":")
	return distros[base] && !listsUnfixed[base]
}

// namesSourcePackages holds the distros whose OSV records name source packages.
// The evidence is the OSV golden archive (internal/feed/osv/testdata/golden/all.zip,
// captured from OSV's all.zip): every affected entry of Alpaquita (3 entries),
// Alpine (8), Debian (34) and Ubuntu (293, Pro and sub-streams included) has a
// purl with arch=source. The archive holds no OSV record of any other distro, so
// for those the kind is not known.
var namesSourcePackages = map[string]bool{
	"Alpaquita": true, "Alpine": true, "Debian": true, "Ubuntu": true,
}

// NamesSourcePackages reports whether ecosystem is a distribution whose OSV
// records are known to name source packages. False means the kind is not known,
// not that the records name binary packages.
func NamesSourcePackages(ecosystem string) bool {
	base, _, _ := strings.Cut(ecosystem, ":")
	return namesSourcePackages[base]
}

// fromGHSA maps the REST API's package.ecosystem values to canonical names.
var fromGHSA = map[string]string{
	"actions": "GitHub Actions", "composer": "Packagist", "erlang": "Hex", "go": "Go",
	"maven": "Maven", "npm": "npm", "nuget": "NuGet", "pip": "PyPI", "pub": "Pub",
	"rubygems": "RubyGems", "rust": "crates.io", "swift": "SwiftURL",
}

var semverEcosystems = map[string]bool{"npm": true, "Go": true, "crates.io": true, "Hex": true, "Pub": true}

var pypiSeparators = regexp.MustCompile(`[-_.]+`)

// Names returns the canonical base names, sorted bytewise.
func Names() []string {
	sorted := slices.Clone(names)
	slices.Sort(sorted)
	return sorted
}

// Valid reports whether value is a canonical base name, or one that takes a suffix
// followed by a colon and a suffix, with no white space around the suffix. Matching is
// exact, including case.
func Valid(value string) bool {
	if value == "" || utf8.RuneCountInString(value) > maxValueLen || strings.ContainsFunc(value, unicode.IsControl) {
		return false
	}
	base, suffix, hasSuffix := strings.Cut(value, ":")
	if !slices.Contains(names, base) {
		return false
	}
	return !hasSuffix || (takesSuffix[base] && suffix != "" && strings.TrimSpace(suffix) == suffix)
}

// FromGHSA returns the canonical name for a GHSA ecosystem. A name it does not
// know, such as "other", is returned unchanged.
func FromGHSA(name string) string {
	if canonical, ok := fromGHSA[name]; ok {
		return canonical
	}
	return name
}

// FoldPackageName returns the form of name used to compare packages: lower case,
// and for PyPI with runs of separators collapsed as PEP 503 specifies. Stored rows
// keep the upstream spelling; only comparisons use this form.
func FoldPackageName(ecosystem, name string) string {
	folded := strings.ToLower(name)
	if ecosystem == "PyPI" {
		return pypiSeparators.ReplaceAllString(folded, "-")
	}
	return folded
}

// FoldedNameSQL returns a SQL expression that applies FoldPackageName's rule to a
// name column, for queries that compare package names in the database. Indexes are
// built on its exact text.
func FoldedNameSQL(ecosystemColumn, nameColumn string) string {
	return fmt.Sprintf(`CASE WHEN %s THEN %s ELSE %s END`,
		CollapsesSeparatorsSQL(ecosystemColumn), FoldedValueSQL("PyPI", nameColumn), FoldedValueSQL("", nameColumn))
}

// CollapsesSeparatorsSQL returns the SQL condition under which FoldedNameSQL folds a name
// as FoldedValueSQL folds one of PyPI. Otherwise it folds the name as FoldedValueSQL folds
// one of any other ecosystem.
func CollapsesSeparatorsSQL(ecosystemColumn string) string {
	return ecosystemColumn + ` = 'PyPI'`
}

// FoldedValueSQL returns a SQL expression that folds expr as FoldedNameSQL folds a
// name of the given ecosystem. Values folded with it in the database compare equal
// to stored names whatever the database's case rules, which Go's need not match.
func FoldedValueSQL(ecosystem, expr string) string {
	if ecosystem == "PyPI" {
		return fmt.Sprintf(`regexp_replace(lower(%s), '[-_.]+', '-', 'g')`, expr)
	}
	return fmt.Sprintf(`lower(%s)`, expr)
}

// TakesSuffix reports whether base is a canonical base name that OSV data uses
// with a suffix after a colon, such as Debian in Debian:13. base is the part of
// a value before its first colon; a suffixed value itself reports false.
func TakesSuffix(base string) bool {
	return takesSuffix[base]
}

// IsDistro reports whether value names a distribution's packages.
func IsDistro(value string) bool {
	base, _, _ := strings.Cut(value, ":")
	return distros[base]
}

// NeedsRelease reports whether value is a distribution that takes a release and
// names none, so one exact version has no single meaning.
func NeedsRelease(value string) bool {
	return distros[value] && takesSuffix[value]
}

// OrdersBySemver reports whether an ecosystem's native version order is SemVer, so
// an OSV range typed SEMVER and one typed ECOSYSTEM mean the same thing there.
func OrdersBySemver(ecosystem string) bool {
	return semverEcosystems[ecosystem]
}

// ubuntuPlainStream matches an Ubuntu release's standard stream ("Ubuntu:22.04:LTS")
// or its plain Ubuntu Pro stream ("Ubuntu:Pro:22.04:LTS"), capturing the release.
var ubuntuPlainStream = regexp.MustCompile(`^Ubuntu:(?:Pro:)?([0-9]+\.[0-9]+(?::LTS)?)$`)

// IsSubStream reports whether ecosystem is an Ubuntu stream other than a
// release's standard or plain Pro stream: a Pro sub-stream such as
// "Ubuntu:Pro:FIPS-updates:22.04:LTS" or "Ubuntu:Pro:Realtime:24.04:LTS", or a
// stream such as "Ubuntu:Nvidia-BlueField:22.04:LTS". A sub-stream lists its own
// builds of some packages and not every advisory of its release for them, so no
// row in it proves a package clear. Any Ubuntu ecosystem that is not a plain
// stream counts, so a new stream is covered when it first appears.
func IsSubStream(ecosystem string) bool {
	return strings.HasPrefix(ecosystem, "Ubuntu:") && !ubuntuPlainStream.MatchString(ecosystem)
}

// rootVersion matches the version of a distribution's package that Root.io, part of
// Aikido, rebuilt: "1.22.1-9+deb12u10.aikido.13" or "1.22.1-9+deb12u2.root.io.1".
var rootVersion = regexp.MustCompile(`(?i)root\.io|aikido`)

// rootAlpineVersion matches the revisions Root.io gives its Alpine packages: Alpine's
// revision, 007 and Root.io's number, such as "8.9.0-r00073" and "1.35.0-r310071".
var rootAlpineVersion = regexp.MustCompile(`-r[0-9]+007[0-9]`)

// IsSeparateBuild reports whether version of a package in ecosystem is a build with
// fixes of its own, which the advisories of a distribution's release do not number:
// ecosystem is a sub-stream (IsSubStream), or the version names an Ubuntu FIPS build,
// such as "3.0.2-0ubuntu1.10+Fips1", or Root.io's rebuild of a distribution's package.
// Scanners give such a build the package URL of the distribution's own release.
func IsSeparateBuild(ecosystem, version string) bool {
	switch {
	case IsSubStream(ecosystem):
		return true
	case strings.HasPrefix(ecosystem, "Ubuntu:") && strings.Contains(strings.ToLower(version), "fips"):
		return true
	case strings.HasPrefix(ecosystem, "Alpine:") && rootAlpineVersion.MatchString(version):
		return true
	}
	return IsDistro(ecosystem) && rootVersion.MatchString(version)
}

const packagist = "Packagist"

// DrupalPackages is the ecosystem of Composer packages in Drupal's own repository,
// which holds Drupal's contributed modules and themes. OSV files their advisories
// here, with the names ("drupal/webform") that a Composer project installs.
const DrupalPackages = "Packagist:https://packages.drupal.org/8"

// ReleaseStreams returns the ecosystems whose package rows apply to a package in
// ecosystem: ecosystem itself first, and for an Ubuntu release's standard or plain
// Pro stream, the other of the two. Ubuntu publishes most fixes in one stream only:
// a universe package's fix is often in Pro alone, and a main package's standard
// fix is not repeated under Pro, so either stream alone misses advisories that
// apply to a machine in the other. Pro sub-streams (FIPS, Realtime) have their own
// builds and are returned alone.
//
// For Packagist and Drupal's own Composer repository it also returns the other of
// the two: a Composer project installs packages from both under names that do not say
// which, and OSV files a Drupal package's advisories under either.
func ReleaseStreams(ecosystem string) []string {
	switch ecosystem {
	case packagist:
		return []string{ecosystem, DrupalPackages}
	case DrupalPackages:
		return []string{ecosystem, packagist}
	}
	m := ubuntuPlainStream.FindStringSubmatch(ecosystem)
	if m == nil {
		return []string{ecosystem}
	}
	if strings.HasPrefix(ecosystem, "Ubuntu:Pro:") {
		return []string{ecosystem, "Ubuntu:" + m[1]}
	}
	return []string{ecosystem, "Ubuntu:Pro:" + m[1]}
}

// versioned holds the language ecosystems whose versions internal/version compares.
// TestTakesItemVersion in that package keeps the two in step.
var versioned = map[string]bool{
	"npm": true, "Go": true, "crates.io": true, "Hex": true, "Pub": true, "NuGet": true, "PyPI": true, "Maven": true,
	packagist: true, "RubyGems": true, DrupalPackages: true,
}

// VersionedNames lists the language ecosystems that support versioned items,
// including repository-specific names such as DrupalPackages.
func VersionedNames() []string {
	return slices.Sorted(maps.Keys(versioned))
}

// IsLanguage reports whether an ecosystem names language packages, including
// those with no version comparator. Packagist repositories can have a suffix.
func IsLanguage(value string) bool {
	base, _, _ := strings.Cut(value, ":")
	switch base {
	case "CRAN", "GHC", "Hackage", "Julia", "SwiftURL", "opam", packagist:
		return true
	default:
		return TakesItemVersion(value)
	}
}

// TakesItemVersion reports whether a watchlist item of the ecosystem can hold a version: the
// ecosystem is a language's, and its versions can be compared. Distribution packages are left
// out, because their items can name a distribution without a release.
func TakesItemVersion(ecosystem string) bool {
	return versioned[ecosystem]
}

// PurlTypeTakesItemVersion is TakesItemVersion for a package URL's type, such as npm or deb.
func PurlTypeTakesItemVersion(purlType string) bool {
	return TakesItemVersion(purlEcosystems[purlType])
}

// ReleaseStreamsSQL returns a SQL array of the ecosystems ReleaseStreams gives for the
// ecosystem in a column that names no distribution release.
func ReleaseStreamsSQL(ecosystemColumn string) string {
	streams := `ARRAY['` + packagist + `', '` + DrupalPackages + `']`
	return fmt.Sprintf(`CASE WHEN %s = ANY(%s) THEN %s ELSE ARRAY[%s] END`, ecosystemColumn, streams, streams, ecosystemColumn)
}
