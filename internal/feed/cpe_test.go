// ABOUTME: Unit tests for NewAffectedCPE: CPE 2.2 URIs become CPE 2.3 formatted strings, formatted strings stay as sent.
// ABOUTME: Cases marked NISTIR 7695 are the specification's own examples (sections 6.1.3.3 and 6.2.2.3).
package feed

import (
	"strings"
	"testing"
)

func TestNewAffectedCPE_URI(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		uri  string
		want string
	}{
		// NISTIR 7695 section 6.1.3.3.
		{"spec example 1", "cpe:/a:microsoft:internet_explorer:8.0.6001:beta",
			`cpe:2.3:a:microsoft:internet_explorer:8.0.6001:beta:*:*:*:*:*:*`},
		{"spec example 2, encoded punctuation is quoted", "cpe:/a:microsoft:internet_explorer:8.%2a:sp%3f",
			`cpe:2.3:a:microsoft:internet_explorer:8.\*:sp\?:*:*:*:*:*:*`},
		{"spec example 3, wildcards are not quoted", "cpe:/a:microsoft:internet_explorer:8.%02:sp%01",
			`cpe:2.3:a:microsoft:internet_explorer:8.*:sp?:*:*:*:*:*:*`},
		{"spec example 4, packed edition", "cpe:/a:hp:insight_diagnostics:7.4.0.1570::~~online~win2003~x64~",
			`cpe:2.3:a:hp:insight_diagnostics:7.4.0.1570:*:*:*:online:win2003:x64:*`},
		{"spec example 5, hyphen is NA", "cpe:/a:hp:openview_network_manager:7.51:-:~~~linux~~",
			`cpe:2.3:a:hp:openview_network_manager:7.51:-:*:*:*:linux:*:*`},
		{"spec example 7, tildes", "cpe:/a:foo~bar:big%7emoney_2010",
			`cpe:2.3:a:foo\~bar:big\~money_2010:*:*:*:*:*:*:*:*`},
		{"spec binding example 5, backslash", "cpe:/a:foo%5cbar:big%24money_2010:::~~special~ipod_touch~80gb~",
			`cpe:2.3:a:foo\\bar:big\$money_2010:*:*:*:*:special:ipod_touch:80gb:*`},

		{"every packed value and the language", "cpe:/a:v:p:1:u:~ed~sw~tsw~thw~oth:en-us",
			`cpe:2.3:a:v:p:1:u:ed:en-us:sw:tsw:thw:oth`},
		{"packed hyphens are NA", "cpe:/a:v:p:1::~-~-~-~-~-", `cpe:2.3:a:v:p:1:*:-:*:-:-:-:-`},
		{"tilde inside the last packed value", "cpe:/a:v:p:1::~~~~~a~b", `cpe:2.3:a:v:p:1:*:*:*:*:*:*:a\~b`},
		{"tilde inside an edition that is not packed", "cpe:/a:v:p:1::a~b", `cpe:2.3:a:v:p:1:*:a\~b:*:*:*:*:*`},
		{"edition as Red Hat writes a repository", "cpe:/a:redhat:enterprise_linux:9::appstream",
			`cpe:2.3:a:redhat:enterprise_linux:9:*:appstream:*:*:*:*:*`},
		{"operating system", "cpe:/o:redhat:enterprise_linux:9", `cpe:2.3:o:redhat:enterprise_linux:9:*:*:*:*:*:*:*`},
		{"hardware", "cpe:/h:hp:proliant", `cpe:2.3:h:hp:proliant:*:*:*:*:*:*:*:*`},
		{"upper case", "CPE:/A:Red%2BHat:Enterprise_Linux:9%2B", `cpe:2.3:a:red\+hat:enterprise_linux:9\+:*:*:*:*:*:*:*`},
		{"trailing empty components", "cpe:/a:v:p::::", `cpe:2.3:a:v:p:*:*:*:*:*:*:*:*`},
		{"part alone", "cpe:/a", `cpe:2.3:a:*:*:*:*:*:*:*:*:*:*`},
		{"no part", "cpe:/:v:p", `cpe:2.3:*:v:p:*:*:*:*:*:*:*:*`},
		{"hyphens, dots and underscores are not quoted", "cpe:/a:a-b:c_d.e:1.2-3", `cpe:2.3:a:a-b:c_d.e:1.2-3:*:*:*:*:*:*:*`},
		{"every encoded character",
			"cpe:/a:v:%21%22%23%24%25%26%27%28%29%2a%2b%2c%2f%3a%3b%3c%3d%3e%3f%40%5b%5c%5d%5e%60%7b%7c%7d%7e",
			`cpe:2.3:a:v:` + `\!\"\#\$\%\&\'\(\)\*\+\,\/\:\;\<\=\>\?\@\[\\\]\^` + "\\`" + `\{\|\}\~` + `:*:*:*:*:*:*:*:*`},
		{"wildcards at both ends", "cpe:/a:v:%02word%02:%01%018%01", `cpe:2.3:a:v:*word*:??8?:*:*:*:*:*:*:*`},
		{"NUL bytes", "cpe:/a:v\x00:p:1", `cpe:2.3:a:v:p:1:*:*:*:*:*:*:*`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, ok := NewAffectedCPE(tc.uri)
			if !ok {
				t.Fatalf("NewAffectedCPE(%q) refused it", tc.uri)
			}
			if got.CPE != tc.want || got.CPENormalized != tc.want {
				t.Errorf("NewAffectedCPE(%q) = %q, normalized %q, want %q for both", tc.uri, got.CPE, got.CPENormalized, tc.want)
			}
		})
	}
}

func TestNewAffectedCPE_FormattedString(t *testing.T) {
	t.Parallel()
	const sent = `cpe:2.3:a:Vendor:G\+\+:1.0:*:*:*:*:*:*:*`
	for _, prefix := range []string{"", "\x00"} {
		got, ok := NewAffectedCPE(prefix + sent)
		if !ok || got.CPE != sent || got.CPENormalized != strings.ToLower(sent) {
			t.Errorf("NewAffectedCPE(%q) = %+v, %v, want the string as sent and in lower case", prefix+sent, got, ok)
		}
	}
}

func TestNewAffectedCPE_Refused(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		sent string
	}{
		{"empty", ""},
		{"NUL bytes only", "\x00"},
		{"not a CPE", "Red Hat Enterprise Linux 9"},
		{"no slash", "cpe:a:redhat:enterprise_linux:9"},
		{"spec example 6, illegal percent form", "cpe:/a:foo%5cbar:big%24money_2010%07:::~~special~ipod_touch~80gb~"},
		{"spec example 8, wildcard inside a value", "cpe:/a:foo:bar:12.%02.1234"},
		{"question marks inside a value", "cpe:/a:foo:bar:1%01%012"},
		{"wildcard with nothing beside it", "cpe:/a:foo:%02"},
		{"question mark and asterisk at one end", "cpe:/a:foo:%01%02bar"},
		{"percent sign alone", "cpe:/a:foo:100%"},
		{"percent form of a letter", "cpe:/a:foo:%41"},
		{"unencoded punctuation", "cpe:/a:gnu:g++"},
		{"unencoded asterisk", "cpe:/a:foo:bar:*"},
		{"backslash", `cpe:/a:foo:b\:ar`},
		{"space", "cpe:/a:foo:b ar"},
		{"letter outside ASCII", "cpe:/a:foo:caf\u00e9"},
		{"letter whose lower case is ASCII", "cpe:/a:foo:\u212aernel"},
		{"unknown part", "cpe:/x:foo:bar"},
		{"NA part", "cpe:/-:foo:bar"},
		{"eight components", "cpe:/a:v:p:1:u:e:en:extra"},
		{"too few packed values", "cpe:/a:v:p:1::~a~b"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got, ok := NewAffectedCPE(tc.sent); ok {
				t.Errorf("NewAffectedCPE(%q) = %+v, want it refused", tc.sent, got)
			}
		})
	}
}
