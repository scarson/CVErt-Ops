// ABOUTME: Tests advisory statements about versions outside the assessed ranges.
// ABOUTME: Distinguishes unsupported versions from a statement about other releases.
package merge

import (
	"strings"
	"testing"
)

func TestVersionStatement(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct{ text, want string }{
		{"Earlier, unsupported Django series (such as 4.2.x) were not evaluated.", "unsupported"},
		{"Older, EOL versions may also be affected.", "unsupported"},
		{"Versions that are out of support have not been investigated.", "unsupported"},
		{"Earlier releases were not checked.", "other"},
		{"Other versions may also be affected.", "other"},
		{"Earlier TruffleRuby versions were not tested.", ""},
		{"MRI Ruby 3.2 reached its end of life on 2026-03-31. Earlier TruffleRuby versions were not tested.", ""},
		{"Earlier TruffleRuby versions were not tested. Other releases may also be affected.", "other"},
		{"There are NO other versions of wasmtime that are affected.", ""},
		{"Earlier versions are safe. Client-side settings are not checked before sending.", ""},
		{"Older releases store a cookie. It is not checked.", ""},
		{"Earlier releases were not checked. Older EOL versions may also be affected.", "other"},
		{"Older EOL versions may also be affected. Other versions might be vulnerable.", "other"},
		{"Older versions may be affected. Support has reached end-of-life.", "other"},
		{"Older " + strings.Repeat("x", 180) + " releases were not evaluated.", ""},
		{strings.Repeat("x", 1<<17) + " Other versions may be affected.", ""},
	} {
		if got := versionStatement(tt.text); got != tt.want {
			t.Errorf("%.95s: got %q, want %q", tt.text, got, tt.want)
		}
	}
}
