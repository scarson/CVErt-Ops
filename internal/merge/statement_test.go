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
		{"Earlier, unsupported Django series (e.g. 3.2.x) were not evaluated.", "unsupported"},
		{"Older versions, i.e. below 2.0, may also be affected.", "other"},
		{"Older, EOL versions may also be affected.", "unsupported"},
		{"Other, older, EOL versions \nmay also be affected.", "unsupported"},
		{"Prior releases may be affected.", "other"},
		{"Other versions prior to 1.8 may also be affected.", "other"},
		{"Versions starting with 2.5.0-rc1 and above, prior to 2.5.8, and version 2.6.0-rc4, are vulnerable.", ""},
		{"Versions 6.1.x prior to 6.1.7 and versions 6.2.x prior to 6.2.2, an application is vulnerable.", ""},
		{"Starting in version 13.0.0 and prior to version 13.1.1, the module is vulnerable.", ""},
		{"Starting in version 13.0.0 and prior to versions 13.5.8, 14.2.21, and 15.1.2, Next.js is vulnerable.", ""},
		{"Struts 6.8.0 and earlier are not affected, and no release on the 7.x maintenance line is affected.", ""},
		{"Earlier versions are not affected, but version 3.0 is vulnerable.", ""},
		{"Version 3.0 is not affected, but other releases may be vulnerable.", "other"},
		{"Versions that are out of support have not been investigated.", "unsupported"},
		{"Earlier releases were not checked.", "other"},
		{"Other versions may also be affected.", "other"},
		{"Older versions such as 1.8 may also be affected.", "other"},
		{"Versions before 1.9 are unsupported and were never tested.", "unsupported"},
		{"Earlier releases were\nnot checked.", "other"},
		{"Other versions may\r\n  also be affected.", "other"},
		{"No\nother versions are affected.", ""},
		{"Earlier releases were safe.\nSettings were not checked.", ""},
		{"Earlier releases\n\nSettings were not checked.", ""},
		{"Earlier TruffleRuby versions were not tested.", ""},
		{"Earlier TruffleRuby versions were\nnot tested.", ""},
		{"Earlier  TruffleRuby versions were not tested.", ""},
		{"Older versions that are out of\nsupport were not tested.", "unsupported"},
		{"Versions that are out of\nsupport were not investigated.", "unsupported"},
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
