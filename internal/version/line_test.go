// ABOUTME: Checks release line identity across language ecosystems.
// ABOUTME: Covers epochs, short versions and suffixes that do not name a line.
package version

import "testing"

func TestReleaseLine(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct{ ecosystem, version, want string }{
		{"PyPI", "v02!003.04rc1+build.7", "2!3.4"},
		{"PyPI", "0!2.0.post1", "2.0"},
		{"PyPI", "2", "2.0"},
		{"Maven", "2.Final", "2.0"},
		{"Maven", "9.0.70-M1", "9.0"},
		{"Go", "v0.0.0-20261229000000-abcdef123456", "0.0"},
		{"npm", "v1.2.3-beta.5+abc", "1.2"},
		{"NuGet", "1.22.3.4", "1.22"},
		{"Packagist", "V8.03-beta1", "8.3"},
		{"RubyGems", "1.15.6-x86_64-linux", "1.15"},
		{"Pub", "dev-1.2", ""},
		{"Hex", "", ""},
		{"crates.io", "v", ""},
	} {
		if got := ReleaseLine(tt.version); got != tt.want {
			t.Errorf("%s %q: got %q, want %q", tt.ecosystem, tt.version, got, tt.want)
		}
	}
}
