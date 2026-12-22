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
)

// The patterns below are the only check on syntax. semantic.Parse succeeds for
// nearly any string in most ecosystems and then sorts it above or below every
// real version, so "banana" would compare as a version and could report "not
// affected". For PyPI the same applies to anything outside PEP 440, which it
// keeps as a "legacy" version below all others.
var (
	semverSyntax   = regexp.MustCompile(`^v?[0-9]+(?:\.[0-9]+){0,2}` + semverSuffixes)
	nugetSyntax    = regexp.MustCompile(`^v?[0-9]+(?:\.[0-9]+){0,3}` + semverSuffixes)
	mavenSyntax    = regexp.MustCompile(`^[0-9][0-9A-Za-z._+-]*$`)
	composerSyntax = regexp.MustCompile(`^v?[0-9][0-9A-Za-z._+-]*$`)
	gemSyntax      = regexp.MustCompile(`^[0-9]+(?:\.[0-9A-Za-z]+)*(?:-` + semverIdentifiers + `)?$`)
	dpkgSyntax     = regexp.MustCompile(`^(?:[0-9]+:)?[0-9](?:[0-9A-Za-z.+~-]*[0-9A-Za-z.+~])?$`)
	rpmSyntax      = regexp.MustCompile(`^(?:[0-9]+:)?[0-9](?:[0-9A-Za-z._+~^-]*[0-9A-Za-z._+~^])?$`)
	apkSyntax      = regexp.MustCompile(`^[0-9]+(?:\.[0-9]+)*[a-z]?(?:_(?:alpha|beta|pre|rc|cvs|svn|git|hg|p)[0-9]*)*(?:-r[0-9]+)?$`)
	// From PEP 440 Appendix B, without the surrounding whitespace it tolerates.
	pep440Syntax = regexp.MustCompile(`(?i)^v?(?:[0-9]+!)?[0-9]+(?:\.[0-9]+)*` +
		`(?:[-_.]?(?:a|b|c|rc|alpha|beta|pre|preview)[-_.]?[0-9]*)?` +
		`(?:-[0-9]+|[-_.]?(?:post|rev|r)[-_.]?[0-9]*)?` +
		`(?:[-_.]?dev[-_.]?[0-9]*)?` +
		`(?:\+[a-z0-9]+(?:[-_.][a-z0-9]+)*)?$`)

	// composerWildcard matches a version with an "x" for a number: a development
	// branch (1.0.x-dev), or a Drupal module numbered after its core release
	// (8.x-5.25). The library would read the number before the x as the major version.
	composerWildcard = regexp.MustCompile(`(?i)\.x(?:[-._+]|$)`)
	// composerParts captures a version's release numbers and its suffix, without
	// build metadata.
	composerParts = regexp.MustCompile(`^(v?[0-9]+(?:\.[0-9]+)*)([^+]*)`)

	// gitCommit matches the commit hashes in OSV ranges of type GIT, which have
	// no version order. One can start with a digit and pass the patterns above.
	gitCommit = regexp.MustCompile(`^[0-9a-f]{40}(?:[0-9a-f]{24})?$`)
)

// ecosystemRule describes one ecosystem. A release suffix is the part of a
// distribution's name after the first colon, such as Ubuntu:26.04:LTS. refused,
// where set, matches versions that pass syntax but have no certain order.
// align, where set, gives the spellings under which two versions are compared.
type ecosystemRule struct {
	syntax             *regexp.Regexp
	refused            *regexp.Regexp
	align              func(a, b string) (alignedA, alignedB string)
	takesReleaseSuffix bool
}

var composerRule = ecosystemRule{syntax: composerSyntax, refused: composerWildcard, align: alignComposer}

// alignComposer gives two Composer versions the same count of release numbers, so
// that 2.5 and 2.5.0 are equal, and drops their build metadata, which has no order.
// A release and a suffixed version keep their counts, because a range from 8.0 is
// written to include 8.0.0-beta10, and the library orders them so.
func alignComposer(a, b string) (alignedA, alignedB string) {
	ma, mb := composerParts.FindStringSubmatch(a), composerParts.FindStringSubmatch(b)
	if ma == nil || mb == nil {
		return a, b
	}
	releaseA, releaseB := ma[1], mb[1]
	if (ma[2] == "") == (mb[2] == "") {
		missing := strings.Count(releaseA, ".") - strings.Count(releaseB, ".")
		releaseA += strings.Repeat(".0", max(0, -missing))
		releaseB += strings.Repeat(".0", max(0, missing))
	}
	return releaseA + ma[2], releaseB + mb[2]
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
	"PyPI":      {syntax: pep440Syntax},
	"Maven":     {syntax: mavenSyntax},
	"Packagist": composerRule,
	"RubyGems":  {syntax: gemSyntax},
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
				(rule.refused == nil || !rule.refused.MatchString(v))
		},
		compare: func(a, b string) (int, error) {
			if rule.align != nil {
				a, b = rule.align(a, b)
			}
			return compareInEcosystem(name, a, b)
		},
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
