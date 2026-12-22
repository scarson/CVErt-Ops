// ABOUTME: Tests RubyGems versions that carry a gem platform, such as 1.15.6-x86_64-linux, as Gemfile.lock writes them.
// ABOUTME: A platform names a build of the release; a pre-release suffix keeps its place below the release.
package version

import (
	"errors"
	"testing"
)

func TestCheck_GemPlatforms(t *testing.T) {
	t.Parallel()
	// Each reads as a platform with a known operating system in Gem::Platform.new.
	platforms := []string{
		"ruby", "java", "jruby", "universal-java-11",
		"x86_64-linux", "x86_64-linux-gnu", "x86_64-linux-musl", "x86-linux", "x86-linux-musl", "i686-linux",
		"aarch64-linux", "aarch64-linux-gnu", "aarch64-linux-musl", "arm64-linux",
		"arm-linux", "arm-linux-gnu", "arm-linux-gnueabihf", "arm-linux-musleabihf", "armv6-linux-musl", "armv7l-linux",
		"ppc64le-linux", "powerpc64le-linux", "s390x-linux", "riscv64-linux", "mips64el-linux", "loongarch64-linux",
		"arm64-darwin", "arm64-darwin-23", "x86_64-darwin", "x86_64-darwin-22", "universal-darwin", "x86-darwin-8",
		"x64-mingw-ucrt", "aarch64-mingw-ucrt", "x64-mingw32", "x86-mingw32", "x64-mingw",
		"mswin32", "x86-mswin32-60", "x86-mswin32_60", "x64-mswin64-140", "x86-cygwin",
		"x86_64-freebsd", "amd64-freebsd-13", "x86_64-openbsd7.4", "x86-netbsdelf", "x86-solaris-2.11", "sparc-solaris2.8",
		"powerpc-aix-7", "universal-dotnet4.0", "dalvik", "wasm32-wasi",
		"arm64-darwin-22.1", "amd64-freebsd13.2", "powerpc-aix7.2.0.0", "x86-netbsdelf-9", "x64-mingw64",
	}
	bounds := []struct {
		name, release string
		r             Range
		want          Status
	}{
		{"affected release", "1.15.0", Range{Introduced: "1.15.0", Fixed: "1.15.6"}, Affected},
		{"fixed release", "1.15.6", Range{Introduced: "0", Fixed: "1.15.6"}, NotAffected},
		{"last affected release", "1.15.6", Range{Introduced: "0", LastAffected: "1.15.6"}, Affected},
		{"pre-release of the fix", "1.15.6.rc1", Range{Introduced: "0", Fixed: "1.15.6"}, Affected},
		{"pre-release of the first affected", "1.15.0.beta1", Range{Introduced: "1.15.0"}, NotAffected},
	}
	for _, platform := range platforms {
		t.Run(platform, func(t *testing.T) {
			t.Parallel()
			for _, b := range bounds {
				v := b.release + "-" + platform
				if got, err := Check("RubyGems", v, b.r); got != b.want {
					t.Errorf("%s: Check(RubyGems, %q, %+v) = %v (%v), want %v", b.name, v, b.r, got, err, b.want)
				}
			}
		})
	}

	// A bound can carry a platform too.
	if got, err := Check("RubyGems", "1.15.6", Range{Introduced: "0", Fixed: "1.15.6-java"}); got != NotAffected {
		t.Errorf("fixed bound with a platform: %v (%v), want not affected", got, err)
	}
}

func TestCompare_GemPreReleasesKeepTheirOrder(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		a, b string
		want int
	}{
		{"1.0.0.beta1", "1.0.0", -1},
		{"1.0.0-rc1", "1.0.0", -1},
		{"1.0.0-beta.1", "1.0.0", -1},
		{"1.0.0-alpha", "1.0.0", -1},
		{"1.0.0-rc1", "1.0.0-beta1", 1},
		{"1.0.0.beta2", "1.0.0.beta1", 1},
		{"1.0.0-rc1-java", "1.0.0-rc1", 0},
		{"1.0.0-rc1-x86_64-linux", "1.0.0", -1},
		{"1.0.0-beta.1-arm64-darwin-23", "1.0.0-beta.1", 0},
		{"1.0.0-preview-java", "1.0.0", -1},
		{"1.0.0-beta-2", "1.0.0-beta-1", 1},
		{"1.0.0-javascript", "1.0.0", -1}, // begins like a platform and is none
		{"1.0.0-prelinux", "1.0.0", -1},
	} {
		if got, err := Compare("RubyGems", tt.a, tt.b); err != nil || sign(got) != tt.want {
			t.Errorf("Compare(RubyGems, %q, %q) = (%d, %v), want sign %d", tt.a, tt.b, got, err, tt.want)
		}
	}
}

// TestCheck_UnreadableGemPlatform: a suffix of several parts, or one that names a processor
// or an operating system, and that is not read here is not a pre-release either. Reading it as one would put
// it below the release, and dropping it could drop a pre-release name.
func TestCheck_UnreadableGemPlatform(t *testing.T) {
	t.Parallel()
	suffixes := []string{
		"hppa-linux", "armhf-linux-gnueabihf", "arm64e-darwin-23", "sh4-java", // a processor not known here
		"arm64-android", "x86-netbsd", "aarch64-mingwarm64-ucrt", "x86", "rc1-arm64-android", // an operating system not known here
		"snapshot-java", // not known to be a processor or a pre-release
		"x86_64-plan9", "my_cpu-linux",
		"armhf-netbsd-9", "hppa-wasip1", "arm64e-mingwarm64-ucrt", // neither half known here
	}
	for _, suffix := range suffixes {
		v := "1.15.6-" + suffix
		for _, r := range []Range{{Introduced: "1.15.6"}, {Introduced: "0", Fixed: "1.15.6"}, {Introduced: "0", LastAffected: "1.15.6"}} {
			if got, err := Check("RubyGems", v, r); got != CannotEvaluate || !errors.Is(err, ErrInvalidVersion) {
				t.Errorf("Check(RubyGems, %q, %+v) = %v (%v), want cannot evaluate and an invalid version", v, r, got, err)
			}
		}
	}
	if got, err := Check("RubyGems", "1.15.6_1", Range{Introduced: "0", Fixed: "2.0"}); got != CannotEvaluate || !errors.Is(err, ErrInvalidVersion) {
		t.Errorf("Check(RubyGems, 1.15.6_1) = %v (%v), want cannot evaluate and an invalid version", got, err)
	}
}
