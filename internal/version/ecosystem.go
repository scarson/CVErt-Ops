// ABOUTME: Checks package versions using the ordering native to each OSV ecosystem.
// ABOUTME: Gates syntax first, because the comparison library accepts malformed strings.
package version

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/google/osv-scalibr/semantic"

	"github.com/scarson/cvert-ops/internal/ecosystem"
)

const (
	semverIdentifiers = `[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*`
	semverSuffixes    = `(?:-` + semverIdentifiers + `)?(?:\+` + semverIdentifiers + `)?$`

	// gemCPU and gemOS are the processors and operating systems of a gem platform.
	// The operating systems are those RubyGems knows (Gem::Platform#initialize), with
	// the version or C library that can follow each, and "ruby", its name for a gem
	// with no compiled part.
	gemCPU = `(?:x86(?:_64)?|i[3-6]86|x64|amd64|ia64|arm(?:64|v[5-8][a-z]*)?|aarch64|` +
		`(?:ppc|powerpc)(?:64)?(?:le)?|s390x?|riscv(?:32|64)|sparc(?:64)?|mips(?:64)?(?:el)?|loongarch64|wasm32|universal)`
	gemOS = `(?:linux(?:-[0-9a-z]+)?|mingw-?ucrt|` +
		`(?:ruby|jruby|java|darwin|mingw|mswin|cygwin|freebsd|aix|dalvik|openbsd|solaris|dotnet|macruby|netbsdelf|wasi)` +
		`(?:-?[0-9]+(?:\.[0-9]+)*)?(?:[-_][0-9]+)?)`
	gemPreRelease     = `-(?:alpha|beta|preview|pre|rc|dev|[abc])[.-]?[0-9]*(?:\.[0-9A-Za-z]+)*`
	gemPlatformSuffix = `-(?:` + gemCPU + `-)?` + gemOS
)

// The patterns below are the only check on syntax. semantic.Parse succeeds for
// nearly any string in most ecosystems and then sorts it above or below every
// real version, so "banana" would compare as a version and could report "not
// affected". For PyPI the same applies to anything outside PEP 440, which it
// keeps as a "legacy" version below all others.
var (
	semverSyntax = regexp.MustCompile(`^v?[0-9]+(?:\.[0-9]+){0,2}` + semverSuffixes)
	nugetSyntax  = regexp.MustCompile(`^v?[0-9]+(?:\.[0-9]+){0,3}` + semverSuffixes)
	mavenSyntax  = regexp.MustCompile(`^[0-9][0-9A-Za-z._+-]*$`)
	gemSyntax    = regexp.MustCompile(`^[0-9]+(?:\.[0-9A-Za-z]+)*(?:-` + semverIdentifiers + `)?(?:` + gemPlatformSuffix + `)?$`)
	dpkgSyntax   = regexp.MustCompile(`^(?:[0-9]+:)?[0-9](?:[0-9A-Za-z.+~-]*[0-9A-Za-z.+~])?$`)
	rpmSyntax    = regexp.MustCompile(`^(?:[0-9]+:)?[0-9](?:[0-9A-Za-z._+~^-]*[0-9A-Za-z._+~^])?$`)
	apkSyntax    = regexp.MustCompile(`^[0-9]+(?:\.[0-9]+)*[a-z]?(?:_(?:alpha|beta|pre|rc|cvs|svn|git|hg|p)[0-9]*)*(?:-r[0-9]+)?$`)
	// From PEP 440 Appendix B, without the surrounding whitespace it tolerates.
	pep440Syntax = regexp.MustCompile(`(?i)^v?(?:[0-9]+!)?[0-9]+(?:\.[0-9]+)*` +
		`(?:[-_.]?(?:a|b|c|rc|alpha|beta|pre|preview)[-_.]?[0-9]*)?` +
		`(?:-[0-9]+|[-_.]?(?:post|rev|r)[-_.]?[0-9]*)?` +
		`(?:[-_.]?dev[-_.]?[0-9]*)?` +
		`(?:\+[a-z0-9]+(?:[-_.][a-z0-9]+)*)?$`)

	// composerSyntax is Composer's own grammar for a numbered version
	// (composer/semver, VersionParser::normalize), which refuses any other suffix.
	// It captures the numbers, the stability, the stability's number and "dev". It
	// leaves out two forms that Composer also reads: a date with hyphens, and a
	// development branch (1.0.x-dev), which has no release number to sort by.
	composerSyntax = regexp.MustCompile(`(?i)^v?([0-9]+(?:\.[0-9]+){0,3})` +
		`(?:[._-]?(stable|beta|b|rc|alpha|a|patch|pl|p)((?:[.-]?[0-9]+)*))?` +
		`(?:[.-]?(dev))?` +
		`(?:\+[0-9A-Za-z._+-]+)?$`)

	gemPlatform = regexp.MustCompile(gemPlatformSuffix + `$`)
	// gemReadable matches a gem version whose suffix is a pre-release, a platform that
	// can be dropped, or both. gemPlatformPart matches a suffix that names a processor
	// or an operating system.
	gemReadable     = regexp.MustCompile(`^[0-9A-Za-z.]+(?:` + gemPreRelease + `)?(?:` + gemPlatformSuffix + `)?$`)
	gemPlatformPart = regexp.MustCompile(`-(?:` + gemCPU + `|` + gemOS + `)(?:-|$)`)

	// gitCommit matches the commit hashes in OSV ranges of type GIT, which have
	// no version order. One can start with a digit and pass the patterns above.
	gitCommit = regexp.MustCompile(`^[0-9a-f]{40}(?:[0-9a-f]{24})?$`)
)

// ecosystemRule describes one ecosystem. A release suffix is the part of a
// distribution's name after the first colon, such as Ubuntu:26.04:LTS. ambiguous,
// where set, reports a version that matches syntax and has no one reading. canonical,
// where set, gives the spelling the library compares. rangeStart, where set, gives
// the lowest version of a range from its introduced bound. againstBound, where set,
// gives the part of a version that is compared with a bound.
type ecosystemRule struct {
	syntax             *regexp.Regexp
	ambiguous          func(v string) bool
	canonical          func(v string) string
	rangeStart         func(introduced string) string
	againstBound       func(version, bound string) string
	takesReleaseSuffix bool
}

// withoutGemPlatform drops the platform that Gemfile.lock and a gem's file name write
// after the version, as in 1.15.6-x86_64-linux: it names a build of the release. Only
// a platform RubyGems knows is dropped, because any other suffix, as in 1.0.0-rc1,
// makes a pre-release.
func withoutGemPlatform(v string) string {
	if at := gemPlatform.FindStringIndex(v); at != nil {
		return v[:at[0]]
	}
	return v
}

// ambiguousGemSuffix reports a suffix that is most likely a platform and that
// withoutGemPlatform does not read: one of several parts, as in 1.15.6-hppa-linux, or one
// that names a processor or an operating system, as in 1.15.6-x86. As a pre-release it
// would sort below the release it is a build of, and 1.0.0-snapshot-java, which has the
// same form, would sort at the release if the whole suffix were dropped.
func ambiguousGemSuffix(v string) bool {
	return !gemReadable.MatchString(v) && (strings.Count(v, "-") > 1 || gemPlatformPart.MatchString(v))
}

// withoutLocalLabel drops the local label of a PyPI version, such as +cu118, unless
// the bound has a label of its own. PEP 440: "If the specified version identifier is a
// public version identifier (no local version label), then the local version label of
// any candidate versions MUST be ignored when matching versions." The label names a
// build of the same release, so 2.5.1+cu118 is affected where 2.5.1 is.
func withoutLocalLabel(version, bound string) string {
	if strings.Contains(bound, "+") {
		return version
	}
	public, _, _ := strings.Cut(version, "+")
	return public
}

var composerRule = ecosystemRule{syntax: composerSyntax, canonical: canonicalComposer, rangeStart: composerRangeStart}

// canonicalComposer spells a version as Composer does before it compares two: four
// numbers, a stability in lower case, no "stable" and no build metadata. So 2.5 and
// 2.5.0 are one version, and 8.3.0-beta1 is below 8.3. v matches composerSyntax.
func canonicalComposer(v string) string {
	m := composerSyntax.FindStringSubmatch(v)
	numbers, stability, number, dev := m[1], strings.ToLower(m[2]), m[3], strings.ToLower(m[4])
	numbers += strings.Repeat(".0", 3-strings.Count(numbers, "."))
	if stability == "stable" {
		return numbers
	}
	if stability != "" {
		numbers += "-" + stability + strings.TrimLeft(number, ".-")
	}
	if dev != "" {
		numbers += "-" + dev
	}
	return numbers
}

// composerRangeStart returns the first version of a range. A bound of one or two
// numbers names a release line, and its pre-releases are in the range: OSV lists
// 8.0.0-beta10 as affected from 8.0. A bound of three or more numbers names one
// release, which its pre-releases are below.
func composerRangeStart(introduced string) string {
	m := composerSyntax.FindStringSubmatch(introduced)
	if m == nil || m[2] != "" || m[4] != "" || strings.Count(m[1], ".") >= 2 {
		return introduced
	}
	return m[1] + "-dev"
}

// ecosystems holds every supported ecosystem under its OSV name. Names are
// matched exactly, so GHSA's lower-case spellings such as "pip" are unknown
// until stored names are normalised. A Composer repository is listed with its
// suffix: another repository's versions need not follow Composer's rules.
var ecosystems = map[string]ecosystemRule{
	"npm":       {syntax: semverSyntax},
	"Go":        {syntax: semverSyntax},
	"crates.io": {syntax: semverSyntax},
	"Hex":       {syntax: semverSyntax},
	"Pub":       {syntax: semverSyntax},
	"NuGet":     {syntax: nugetSyntax},
	"PyPI":      {syntax: pep440Syntax, againstBound: withoutLocalLabel},
	"Maven":     {syntax: mavenSyntax},
	"Packagist": composerRule,
	"RubyGems":  {syntax: gemSyntax, ambiguous: ambiguousGemSuffix, canonical: withoutGemPlatform},
	"Debian":    {syntax: dpkgSyntax, takesReleaseSuffix: true},
	"Ubuntu":    {syntax: dpkgSyntax, takesReleaseSuffix: true},
	"Alpine":    {syntax: apkSyntax, takesReleaseSuffix: true},
	"Red Hat":   {syntax: rpmSyntax, takesReleaseSuffix: true},

	ecosystem.DrupalPackages: composerRule,
}

// Check reports whether version is inside r under the ordering of the named
// OSV ecosystem. The returned error is non-nil exactly when the status is
// CannotEvaluate, and it says why.
func Check(ecosystem, version string, r Range) (Status, error) {
	s, err := ecosystemScheme(ecosystem)
	if err != nil {
		return CannotEvaluate, err
	}
	return s.check(version, r)
}

// semverScheme orders versions as SemVer, with npm's syntax gate and ordering. It is
// for ranges typed SEMVER in an ecosystem whose native order is not SemVer.
var semverScheme = scheme{
	valid: func(v string) bool {
		return len(v) <= maxVersionLen && !gitCommit.MatchString(v) && semverSyntax.MatchString(v)
	},
	compare: func(a, b string) (int, error) {
		return compareInEcosystem("npm", a, b)
	},
}

// CheckSemver reports whether version is inside r under SemVer ordering,
// whatever the ecosystem. A suffix such as 1.2.3-1ubuntu1 reads as a SemVer
// prerelease. The returned error is non-nil exactly when the status is
// CannotEvaluate, and it says why.
func CheckSemver(version string, r Range) (Status, error) {
	return semverScheme.check(version, r)
}

// Order compares two versions: negative when a sorts below b, positive when
// above. It returns an error when either version cannot be read under the
// ordering, because any answer would then be a guess.
type Order func(a, b string) (int, error)

// SemverOrder is the Order of CheckSemver.
func SemverOrder(a, b string) (int, error) {
	return semverScheme.order(a, b)
}

// EcosystemOrder returns the native Order of the named OSV ecosystem, or nil
// when versions in it cannot be compared.
func EcosystemOrder(ecosystem string) Order {
	if !Supported(ecosystem) {
		return nil
	}
	return func(a, b string) (int, error) {
		return Compare(ecosystem, a, b)
	}
}

// BoundOrder returns the Order that Check places a version with: its first argument is
// the version and its second a bound of a range. It is EcosystemOrder except where the
// ecosystem compares a version with a bound by its own rule, as PyPI does with local
// labels. It returns nil when versions in the ecosystem cannot be compared.
func BoundOrder(ecosystem string) Order {
	s, err := ecosystemScheme(ecosystem)
	if err != nil {
		return nil
	}
	return s.boundOrder
}

// Supported reports whether versions in the named ecosystem can be compared.
func Supported(ecosystem string) bool {
	_, _, err := lookupEcosystem(ecosystem)
	return err == nil
}

// Compare orders two versions of the named ecosystem: negative when a sorts below
// b, positive when above. It returns an error when either cannot be compared reliably.
func Compare(ecosystem, a, b string) (int, error) {
	s, err := ecosystemScheme(ecosystem)
	if err != nil {
		return 0, err
	}
	return s.order(a, b)
}

// ecosystemScheme returns the validation and ordering of the named ecosystem.
func ecosystemScheme(ecosystem string) (scheme, error) {
	name, rule, err := lookupEcosystem(ecosystem)
	if err != nil {
		return scheme{}, err
	}
	return scheme{
		valid: func(v string) bool {
			return len(v) <= maxVersionLen && !gitCommit.MatchString(v) && rule.syntax.MatchString(v) &&
				(rule.ambiguous == nil || !rule.ambiguous(v))
		},
		compare: func(a, b string) (int, error) {
			if rule.canonical != nil {
				a, b = rule.canonical(a), rule.canonical(b)
			}
			return compareInEcosystem(name, a, b)
		},
		rangeStart:   rule.rangeStart,
		againstBound: rule.againstBound,
	}, nil
}

func lookupEcosystem(ecosystem string) (string, ecosystemRule, error) {
	name, suffix, hasSuffix := strings.Cut(ecosystem, ":")
	if rule, ok := ecosystems[ecosystem]; ok {
		return name, rule, nil
	}

	rule, ok := ecosystems[name]
	if !ok || (hasSuffix && (!rule.takesReleaseSuffix || suffix == "")) {
		return "", ecosystemRule{}, fmt.Errorf("%w: %q", ErrUnknownEcosystem, ecosystem)
	}
	return name, rule, nil
}

func compareInEcosystem(name, a, b string) (int, error) {
	av, err := semantic.Parse(a, name)
	if err != nil {
		return 0, fmt.Errorf("parse %q: %w", a, err)
	}
	bv, err := semantic.Parse(b, name)
	if err != nil {
		return 0, fmt.Errorf("parse %q: %w", b, err)
	}
	return av.Compare(bv)
}
