// ABOUTME: Tests the canonical ecosystem vocabulary, GHSA name mapping and package name folding.
// ABOUTME: Includes the real OSV distro strings observed in OSV data on 2026-11-08.
package ecosystem

import (
	"slices"
	"strings"
	"testing"
)

func TestValid(t *testing.T) {
	t.Parallel()
	valid := []string{
		"npm", "PyPI", "Maven", "Go", "crates.io", "RubyGems", "NuGet", "Hex", "Pub", "Packagist",
		"SwiftURL", "GitHub Actions", "Debian", "Ubuntu", "Alpine", "Red Hat", "Rocky Linux",
		"Debian:13", "Debian:5.0", "Ubuntu:26.04:LTS", "Ubuntu:Pro:FIPS-updates:22.04:LTS",
		"Ubuntu:Pro", "Alpine:v3.24", "Red Hat:enterprise_linux:8::appstream",
		"Packagist:https://packages.drupal.org/8", "SUSE:Linux Enterprise Live Patching 12 SP3",
		"BellSoft Hardened Containers:stream",
	}
	for _, v := range valid {
		if !Valid(v) {
			t.Errorf("Valid(%q) = false, want true", v)
		}
	}
	invalid := []string{
		"", "pypi", "PIP", "pip", "cargo", "go", "maven", "NPM", "nuget", "rubygems", "hex", "pub",
		"packagist", "swift", "cocoapods", "rust", "composer", "erlang", "actions", "other",
		"Debian:", ":13", "npm:foo", "PyPI:3.11", "Debain:13", "GIT", "[EMPTY]",
		"Debian:13 ", "Debian: 13", "Debian:13\u00a0", "Debian:1\x00", "Debian:" + strings.Repeat("9", 58),
	}
	for _, v := range invalid {
		if Valid(v) {
			t.Errorf("Valid(%q) = true, want false", v)
		}
	}
}

// A name whose records no feed imports must not be accepted: a rule or watchlist
// item with it would never match, and nothing would say so.
func TestImported(t *testing.T) {
	t.Parallel()
	for _, v := range []string{"Chainguard", "MinimOS", "Wolfi"} {
		if Imported(v) {
			t.Errorf("Imported(%q) = true, want false", v)
		}
		if Valid(v) {
			t.Errorf("Valid(%q) = true, want false: no feed imports it", v)
		}
	}
	// "[EMPTY]" and "GIT" hold advisories without a package ecosystem.
	for _, v := range append(Names(), "[EMPTY]", "GIT", "An ecosystem OSV adds") {
		if !Imported(v) {
			t.Errorf("Imported(%q) = false, want true", v)
		}
	}
}

// The refusal of a name that OSV has but no feed imports says so. "Unknown", with a
// list to choose from, would read as a spelling mistake.
func TestRefusal(t *testing.T) {
	t.Parallel()
	for value, want := range map[string]string{
		"Wolfi":       "CVErt Ops does not import Wolfi data",
		"MinimOS:1.0": "CVErt Ops does not import MinimOS data",
	} {
		if got := Refusal(value); got != want {
			t.Errorf("Refusal(%q) = %q, want %q", value, got, want)
		}
	}
	for _, value := range []string{"NPM", "wolfi", "Debain:13", ""} {
		if got := Refusal(value); !strings.HasPrefix(got, "unknown ecosystem; valid names: AlmaLinux, ") {
			t.Errorf("Refusal(%q) = %q, want the valid names", value, got)
		}
	}
}

func TestNamesIsSortedCopy(t *testing.T) {
	t.Parallel()
	got := Names()
	if !slices.IsSorted(got) {
		t.Errorf("Names() not sorted: %v", got)
	}
	if !slices.Contains(got, "PyPI") || slices.Contains(got, "pypi") {
		t.Errorf("Names() = %v, want PyPI and not pypi", got)
	}
	got[0] = "mutated"
	if Names()[0] == "mutated" {
		t.Error("Names() returned shared storage")
	}
}

func TestFromGHSA(t *testing.T) {
	t.Parallel()
	tests := map[string]string{
		"npm": "npm", "pip": "PyPI", "maven": "Maven", "go": "Go", "rust": "crates.io",
		"rubygems": "RubyGems", "nuget": "NuGet", "composer": "Packagist", "erlang": "Hex",
		"pub": "Pub", "swift": "SwiftURL", "actions": "GitHub Actions", "other": "other",
		"something-new": "something-new",
	}
	for in, want := range tests {
		if got := FromGHSA(in); got != want {
			t.Errorf("FromGHSA(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestFoldPackageName(t *testing.T) {
	t.Parallel()
	tests := []struct{ eco, name, want string }{
		{"PyPI", "Django", "django"},
		{"PyPI", "Foo_Bar.baz", "foo-bar-baz"},
		{"PyPI", "foo--__..bar", "foo-bar"},
		{"npm", "Foo_Bar.baz", "foo_bar.baz"},
		{"NuGet", "TinyMCE", "tinymce"},
		{"Maven", "org.Example:Thing", "org.example:thing"},
		{"Debian:13", "OpenSSL", "openssl"},
	}
	for _, tt := range tests {
		if got := FoldPackageName(tt.eco, tt.name); got != tt.want {
			t.Errorf("FoldPackageName(%q, %q) = %q, want %q", tt.eco, tt.name, got, tt.want)
		}
	}
}

func TestFoldedNameSQL(t *testing.T) {
	t.Parallel()
	got := FoldedNameSQL("cap.ecosystem", "wi.package_name")
	for _, want := range []string{"cap.ecosystem = 'PyPI'", "regexp_replace(lower(wi.package_name), '[-_.]+', '-', 'g')", "ELSE lower(wi.package_name)"} {
		if !strings.Contains(got, want) {
			t.Errorf("FoldedNameSQL = %q, missing %q", got, want)
		}
	}
}

func TestOrdersBySemver(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"npm", "Go", "crates.io", "Hex", "Pub"} {
		if !OrdersBySemver(name) {
			t.Errorf("OrdersBySemver(%q) = false", name)
		}
	}
	for _, name := range []string{"PyPI", "Maven", "NuGet", "RubyGems", "Packagist", "Debian:13", ""} {
		if OrdersBySemver(name) {
			t.Errorf("OrdersBySemver(%q) = true", name)
		}
	}
}

func TestTakesSuffix(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"Debian", "Ubuntu", "Packagist", "Red Hat", "Red Hat Lightwell", "Alpine"} {
		if !TakesSuffix(name) {
			t.Errorf("TakesSuffix(%q) = false, want true", name)
		}
	}
	// A suffixed value is not a base name; callers pass the part before the first colon.
	for _, name := range []string{"npm", "PyPI", "Go", "Maven", "debian", "Debian:13", ""} {
		if TakesSuffix(name) {
			t.Errorf("TakesSuffix(%q) = true, want false", name)
		}
	}
}

func TestIsSeparateBuild(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		ecosystem, version string
		want               bool
	}{
		{"Ubuntu:18.04:LTS", "1.1.1-1ubuntu2.fips.2.1~18.04.23.3", true},
		{"Ubuntu:Pro:22.04:LTS", "3.0.2-0ubuntu1.10+Fips1", true},
		{"Ubuntu:22.04:LTS", "5.15.0-143.153+fips1", true},
		{"Ubuntu:Pro:Realtime:24.04:LTS", "1.0-1", true},
		{"Ubuntu:22.04:LTS", "3.0.2-0ubuntu1.18", false},
		{"Ubuntu:Pro:18.04:LTS", "1.1.1-1ubuntu2.1~18.04.23+esm4", false},
		{"Debian:12", "1.0+fips1-1", false},
		{"Debian:12", "1.22.1-9+deb12u2.root.io.1", true},
		{"Debian:12", "1.22.1-9+deb12u10.aikido.13", true},
		{"Ubuntu:20.04:LTS", "1.1.1f-1ubuntu2.24.aikido.1", true},
		{"Alpine:v3.19", "3.1.4-r10071", true},
		{"Alpine:v3.20", "8.9.0-r00073", true},
		{"Alpine:v3.20", "3.0.19-r000710", true},
		{"Alpine:v3.17", "1.35.0-r310071", true},
		{"Alpine:v3.20", "3.0.19-r7", false},
		{"Alpine:v3.20", "3.0.19-r1007", false},
		{"Debian:12", "1.0-r10071", false},
		{"Debian:12", "1.22.1-9+deb12u2", false},
		{"Root:Debian:12", "1.22.1-9+deb12u10.aikido.13", false},
		{"PyPI", "1.26.20+aikido.5", false},
		{"npm", "1.0.0-fips", false},
	} {
		if got := IsSeparateBuild(tc.ecosystem, tc.version); got != tc.want {
			t.Errorf("IsSeparateBuild(%q, %q) = %v, want %v", tc.ecosystem, tc.version, got, tc.want)
		}
	}
}

func TestIsSubStream(t *testing.T) {
	t.Parallel()
	for _, eco := range []string{
		"Ubuntu:Pro:FIPS:20.04:LTS", "Ubuntu:Pro:FIPS-updates:22.04:LTS", "Ubuntu:Pro:FIPS-preview:22.04:LTS",
		"Ubuntu:Pro:Realtime:24.04:LTS", "Ubuntu:Nvidia-BlueField:22.04:LTS", "Ubuntu:SomeNewStream:26.04:LTS",
	} {
		if !IsSubStream(eco) {
			t.Errorf("IsSubStream(%q) = false, want true", eco)
		}
	}
	for _, eco := range []string{
		"Ubuntu:22.04:LTS", "Ubuntu:Pro:22.04:LTS", "Ubuntu:25.10", "Ubuntu:Pro:25.10", "Ubuntu", "Debian:13", "npm",
	} {
		if IsSubStream(eco) {
			t.Errorf("IsSubStream(%q) = true, want false", eco)
		}
	}
}

func TestListsFixesOnly(t *testing.T) {
	t.Parallel()
	// Distros whose stored rows include unfixed ranges, measured on the full
	// ingest on 2026-11-13, and their streams.
	for _, eco := range []string{
		"Alpaquita:stream", "BellSoft Hardened Containers:stream", "Chainguard", "Debian:13", "Echo:1",
		"MinimOS", "Ubuntu:26.04:LTS", "Ubuntu:Pro:FIPS-updates:22.04:LTS", "Wolfi",
		// Not a distro: the rule is about distro feeds.
		"npm", "PyPI", "Go",
	} {
		if ListsFixesOnly(eco) {
			t.Errorf("ListsFixesOnly(%q) = true, want false", eco)
		}
	}
	// Distros with no unfixed row on the full ingest, and so every distro not
	// known to list unfixed vulnerabilities.
	for _, eco := range []string{
		"AlmaLinux:9", "Alpine:v3.22", "Azure Linux:3", "Mageia:9", "Red Hat:enterprise_linux:9::baseos",
		"Red Hat:enterprise_linux:10.2", "Red Hat Lightwell:1", "Rocky Linux:9", "SUSE:Linux Enterprise Server 15 SP7",
		"TuxCare:7", "openEuler:24.03-LTS", "openSUSE:Leap 15.6",
	} {
		if !ListsFixesOnly(eco) {
			t.Errorf("ListsFixesOnly(%q) = false, want true", eco)
		}
	}
	// A misspelt entry would leave its distro fixes-only without notice.
	for base := range listsUnfixed {
		if !IsDistro(base) {
			t.Errorf("listsUnfixed holds %q, which is not a distro base name", base)
		}
	}
}

func TestNamesSourcePackages(t *testing.T) {
	t.Parallel()
	// Distros whose OSV records in the golden archive give every package a purl
	// with arch=source, and their releases and streams.
	for _, eco := range []string{
		"Alpaquita:stream", "Alpine:v3.22", "Debian:13", "Ubuntu:24.04:LTS", "Ubuntu:Pro:FIPS-updates:22.04:LTS",
	} {
		if !NamesSourcePackages(eco) {
			t.Errorf("NamesSourcePackages(%q) = false, want true", eco)
		}
	}
	// Distros with no OSV records in the archive, so no evidence either way, and
	// ecosystems that are not distros.
	for _, eco := range []string{
		"AlmaLinux:9", "Red Hat:enterprise_linux:9::baseos", "Rocky Linux:9", "SUSE:Linux Enterprise Server 15 SP7",
		"Wolfi", "Chainguard", "Root:Debian:12", "npm", "PyPI", "",
	} {
		if NamesSourcePackages(eco) {
			t.Errorf("NamesSourcePackages(%q) = true, want false", eco)
		}
	}
	for base := range namesSourcePackages {
		if !IsDistro(base) {
			t.Errorf("namesSourcePackages holds %q, which is not a distro base name", base)
		}
	}
}

func TestReleaseStreams(t *testing.T) {
	t.Parallel()
	tests := []struct {
		ecosystem string
		want      []string
	}{
		{"Ubuntu:22.04:LTS", []string{"Ubuntu:22.04:LTS", "Ubuntu:Pro:22.04:LTS"}},
		{"Ubuntu:Pro:22.04:LTS", []string{"Ubuntu:Pro:22.04:LTS", "Ubuntu:22.04:LTS"}},
		{"Ubuntu:25.10", []string{"Ubuntu:25.10", "Ubuntu:Pro:25.10"}},
		{"Ubuntu:Pro:25.10", []string{"Ubuntu:Pro:25.10", "Ubuntu:25.10"}},
		// Sub-streams have their own builds and are read alone.
		{"Ubuntu:Pro:FIPS-updates:22.04:LTS", []string{"Ubuntu:Pro:FIPS-updates:22.04:LTS"}},
		{"Ubuntu:Pro:Realtime:24.04:LTS", []string{"Ubuntu:Pro:Realtime:24.04:LTS"}},
		{"Ubuntu", []string{"Ubuntu"}},
		{"Debian:13", []string{"Debian:13"}},
		{"npm", []string{"npm"}},
		// A Composer project installs Drupal modules beside Packagist packages.
		{"Packagist", []string{"Packagist", DrupalPackages}},
		{DrupalPackages, []string{DrupalPackages, "Packagist"}},
		{"Packagist:https://packages.example.com", []string{"Packagist:https://packages.example.com"}},
	}
	for _, tt := range tests {
		got := ReleaseStreams(tt.ecosystem)
		if !slices.Equal(got, tt.want) {
			t.Errorf("ReleaseStreams(%q) = %q, want %q", tt.ecosystem, got, tt.want)
		}
	}
}
