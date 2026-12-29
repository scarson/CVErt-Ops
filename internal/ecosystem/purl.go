// ABOUTME: Maps package URLs to canonical ecosystems, package names and versions.
// ABOUTME: Requests and stored CNA package identities share this mapping, so one package has one identity.
package ecosystem

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	packageurl "github.com/package-url/packageurl-go"
)

// PurlError carries a stable code that the check endpoint returns as error.code.
type PurlError struct {
	Code string
}

func (e *PurlError) Error() string { return "purl: " + e.Code }

func purlError(code string) error { return &PurlError{Code: code} }

// PurlComponent is what a package URL identifies. Version is empty when the
// purl has none, as stored CNA package URLs do not.
type PurlComponent struct {
	Ecosystem string
	Name      string
	Version   string
}

var purlEcosystems = map[string]string{
	"npm": "npm", "pypi": "PyPI", "golang": "Go", "maven": "Maven", "cargo": "crates.io",
	"gem": "RubyGems", "nuget": "NuGet", "hex": "Hex", "pub": "Pub", "composer": "Packagist",
}

// distroCodenames holds releases that OSV's purls and the purl specification name
// by codename. An unlisted codename is refused, never guessed.
var distroCodenames = map[string]struct{ family, ecosystem string }{
	"bullseye": {"debian", "Debian:11"},
	"bookworm": {"debian", "Debian:12"},
	"trixie":   {"debian", "Debian:13"},
	"jammy":    {"ubuntu", "Ubuntu:22.04:LTS"},
	"noble":    {"ubuntu", "Ubuntu:24.04:LTS"},
	"plucky":   {"ubuntu", "Ubuntu:25.04"},
	"questing": {"ubuntu", "Ubuntu:25.10"},
	"resolute": {"ubuntu", "Ubuntu:26.04:LTS"},
}

// A major release number, and each of Alpine's numbers, is matched without leading
// zeros, so a value such as debian-013 is refused rather than mapped to an ecosystem
// no advisory uses. A Debian point release is dropped, so its form does not matter.
var (
	debDistro    = regexp.MustCompile(`^(ubuntu|debian)-(0|[1-9][0-9]*)(?:\.([0-9]+))?$`)
	alpineDistro = regexp.MustCompile(`^(?:alpine-)?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*))?$`)
	allDigits    = regexp.MustCompile(`^[0-9]+$`)
	// drupalRepository matches the repository_url of DrupalPackages, with or without
	// the scheme and the path that names the core API it serves.
	drupalRepository = regexp.MustCompile(`(?i)^(?:https://)?packages\.drupal\.org(?:/8)?/?$`)
	leadingEpoch     = regexp.MustCompile(`^([0-9]+):`)
)

// FromPurl resolves a package URL. A purl that could name a package the public
// registry does not hold is refused rather than mapped to the public name. The one
// other repository it knows is Drupal's, which has its own ecosystem.
func FromPurl(raw string) (PurlComponent, error) {
	p, err := packageurl.FromString(raw)
	if err != nil || p.Subpath != "" {
		return PurlComponent{}, purlError("invalid_purl")
	}
	qualifiers := p.Qualifiers.Map()
	repository, hasRepository := qualifiers["repository_url"]
	fromDrupal := p.Type == "composer" && drupalRepository.MatchString(repository)
	if hasRepository && !fromDrupal {
		return PurlComponent{}, purlError("unsupported_repository")
	}

	switch p.Type {
	case "deb":
		eco, err := debEcosystem(p.Namespace, qualifiers["distro"])
		if err != nil {
			return PurlComponent{}, err
		}
		version, err := applyEpoch(p.Version, qualifiers["epoch"])
		if err != nil {
			return PurlComponent{}, err
		}
		return validated(PurlComponent{Ecosystem: eco, Name: p.Name, Version: version})
	case "apk":
		eco, err := alpineEcosystem(p.Namespace, qualifiers["distro"])
		if err != nil {
			return PurlComponent{}, err
		}
		return validated(PurlComponent{Ecosystem: eco, Name: p.Name, Version: p.Version})
	}

	eco, ok := purlEcosystems[p.Type]
	if !ok {
		return PurlComponent{}, purlError("unsupported_purl_type")
	}
	name, err := joinPurlName(p.Type, p.Namespace, p.Name)
	if err != nil {
		return PurlComponent{}, err
	}
	if fromDrupal {
		eco = DrupalPackages
	}
	return validated(PurlComponent{Ecosystem: eco, Name: name, Version: p.Version})
}

// FromRequestPurl is FromPurl for a package URL that a caller sends. It refuses download_url
// and vcs_url too: FromPurl also maps stored CNA package URLs, which keep their key with these
// qualifiers because CNA data can only condemn a version, while a request answered for the
// public package could get a wrong "not affected" for a private fork.
func FromRequestPurl(raw string) (PurlComponent, error) {
	p, err := packageurl.FromString(raw)
	if err != nil {
		return PurlComponent{}, purlError("invalid_purl")
	}
	qualifiers := p.Qualifiers.Map()
	for _, key := range []string{"download_url", "vcs_url"} {
		if _, ok := qualifiers[key]; ok {
			return PurlComponent{}, purlError("unsupported_repository")
		}
	}
	return FromPurl(raw)
}

// validated refuses control characters and invalid UTF-8, which percent-decoding can
// produce. PostgreSQL rejects NUL and invalid UTF-8 in text and in jsonb, so a stored
// one would fail the whole CVE's merge and a requested one the whole request. It also
// refuses U+FFFD, because packageurl-go's lower-casing of some types' names turns
// invalid bytes into it, and no registry name contains it.
func validated(c PurlComponent) (PurlComponent, error) {
	s := c.Name + c.Version
	if strings.ContainsFunc(s, unicode.IsControl) || !utf8.ValidString(s) || strings.ContainsRune(s, utf8.RuneError) {
		return PurlComponent{}, purlError("invalid_purl")
	}
	return c, nil
}

func joinPurlName(purlType, namespace, name string) (string, error) {
	switch purlType {
	case "npm", "golang":
		if namespace == "" {
			return name, nil
		}
		return namespace + "/" + name, nil
	case "maven":
		if namespace == "" {
			return "", purlError("invalid_purl")
		}
		return namespace + ":" + name, nil
	case "composer":
		if namespace == "" {
			return "", purlError("invalid_purl")
		}
		return namespace + "/" + name, nil
	}
	if namespace != "" {
		return "", purlError("unsupported_purl_namespace")
	}
	return name, nil
}

func debEcosystem(namespace, distro string) (string, error) {
	if namespace != "debian" && namespace != "ubuntu" {
		return "", purlError("unsupported_purl_namespace")
	}
	if distro == "" {
		return "", purlError("distro_required")
	}
	if named, ok := distroCodenames[distro]; ok {
		if named.family != namespace {
			return "", purlError("conflicting_distro")
		}
		return named.ecosystem, nil
	}
	if strings.HasPrefix(distro, "alpine-") {
		return "", purlError("conflicting_distro")
	}
	m := debDistro.FindStringSubmatch(distro)
	if m == nil {
		return "", purlError("distro_not_recognised")
	}
	family, major, minor := m[1], m[2], m[3]
	if family != namespace {
		return "", purlError("conflicting_distro")
	}
	if family == "debian" {
		return "Debian:" + major, nil
	}
	// Ubuntu releases are named by year and two-digit month.
	if len(minor) != 2 {
		return "", purlError("distro_not_recognised")
	}
	eco := "Ubuntu:" + major + "." + minor
	if year, err := strconv.Atoi(major); err == nil && year%2 == 0 && minor == "04" {
		eco += ":LTS"
	}
	return eco, nil
}

func alpineEcosystem(namespace, distro string) (string, error) {
	if namespace != "alpine" {
		return "", purlError("unsupported_purl_namespace")
	}
	if distro == "" {
		return "", purlError("distro_required")
	}
	if _, named := distroCodenames[distro]; named || debDistro.MatchString(distro) {
		return "", purlError("conflicting_distro")
	}
	m := alpineDistro.FindStringSubmatch(distro)
	if m == nil {
		return "", purlError("distro_not_recognised")
	}
	return "Alpine:v" + m[1] + "." + m[2], nil
}

func applyEpoch(version, epoch string) (string, error) {
	if epoch == "" {
		return version, nil
	}
	if !allDigits.MatchString(epoch) {
		return "", purlError("invalid_purl")
	}
	if m := leadingEpoch.FindStringSubmatch(version); m != nil {
		if strings.TrimLeft(m[1], "0") != strings.TrimLeft(epoch, "0") {
			return "", purlError("conflicting_version")
		}
		return version, nil
	}
	if version == "" {
		return "", nil
	}
	return epoch + ":" + version, nil
}

// maxPackageKeyBytes keeps a stored key under the btree row limit. Upstream URLs
// have no length bound, and a key over the limit would fail the merge of the whole
// CVE. Only stored keys are indexed: a key a request forms is only compared, so its
// length does not matter here.
const maxPackageKeyBytes = 2600

// PackageKey returns the stored identity of a CNA package URL, or "" when the URL
// is refused, is too long to index, or names a distro package, whose CNA data
// describes upstream.
func PackageKey(raw string) string {
	c, err := FromPurl(raw)
	if err != nil || IsDistro(c.Ecosystem) {
		return ""
	}
	key := PackageKeyFor(c.Ecosystem, c.Name)
	if len(key) > maxPackageKeyBytes {
		return ""
	}
	return key
}

// PackageKeyFor returns the identity a package item looks up. A Drupal package has
// one identity whether or not its CNA's URL or the item names Drupal's repository.
func PackageKeyFor(ecosystem, name string) string {
	if ecosystem == DrupalPackages {
		ecosystem = packagist
	}
	return ecosystem + "/" + FoldPackageName(ecosystem, name)
}

// PackageKeyForSQL returns a SQL expression for PackageKeyFor of an ecosystem and a name
// column.
func PackageKeyForSQL(ecosystemColumn, nameColumn string) string {
	return fmt.Sprintf(`(CASE WHEN %s = '%s' THEN '%s' ELSE %s END || '/' || %s)`,
		ecosystemColumn, DrupalPackages, packagist, ecosystemColumn, FoldedNameSQL(ecosystemColumn, nameColumn))
}
