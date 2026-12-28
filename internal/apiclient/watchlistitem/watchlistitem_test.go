// ABOUTME: Tests of the shared watchlist item validation: each refusal's field and reason, the item sent for each
// ABOUTME: accepted one (exact text, an upper-case CVE ID, no empty namespace), and the UUID forms accepted.
package watchlistitem

import (
	"reflect"
	"strings"
	"testing"

	"github.com/scarson/cvert-ops/internal/apiclient/gen"
)

func ptr(s string) *string { return &s }

func TestValidate(t *testing.T) {
	t.Parallel()
	pkg := gen.CreateWatchlistItemBodyItemTypePackage
	cpe := gen.CreateWatchlistItemBodyItemTypeCpe
	cve := gen.CreateWatchlistItemBodyItemTypeCve

	refused := []struct {
		name   string
		item   gen.CreateWatchlistItemBody
		field  string
		reason Reason
	}{
		{"an unknown type", gen.CreateWatchlistItemBody{ItemType: "repository"}, "item_type", ReasonUnknownType},
		{"a CVE item with an empty package name", gen.CreateWatchlistItemBody{ItemType: cve, CveId: ptr("CVE-2024-3094"), PackageName: ptr("")},
			"package_name", ReasonForeignField},
		{"a package with a CPE", gen.CreateWatchlistItemBody{ItemType: pkg, Ecosystem: ptr("npm"), PackageName: ptr("a"), CpeNormalized: ptr("")},
			"cpe_normalized", ReasonForeignField},
		{"a CPE item with a version", gen.CreateWatchlistItemBody{ItemType: cpe, CpeNormalized: ptr("cpe:2.3:a:x"), Version: ptr("1.0")}, "version", ReasonForeignField},
		{"a CVE item with a purl", gen.CreateWatchlistItemBody{ItemType: cve, CveId: ptr("CVE-2024-3094"), Purl: ptr("pkg:npm/a@1.0.0")}, "purl", ReasonForeignField},
		{"a version of a distribution's package", gen.CreateWatchlistItemBody{ItemType: pkg, Ecosystem: ptr("Debian:12"), PackageName: ptr("openssl"), Version: ptr("3.0.11-1")}, "version", ReasonVersionUnsupported},
		{"an empty version", gen.CreateWatchlistItemBody{ItemType: pkg, Ecosystem: ptr("npm"), PackageName: ptr("a"), Version: ptr("")}, "version", ReasonInvalidText},
		{"a version with a space after it", gen.CreateWatchlistItemBody{ItemType: pkg, Ecosystem: ptr("npm"), PackageName: ptr("a"), Version: ptr("1.0 ")}, "version", ReasonSurroundingSpace},
		{"a version beside a purl", gen.CreateWatchlistItemBody{ItemType: pkg, Purl: ptr("pkg:npm/a@1.0.0"), Version: ptr("1.0.0")}, "version", ReasonBesidePurl},
		{"a purl without a version", gen.CreateWatchlistItemBody{ItemType: pkg, Purl: ptr("pkg:npm/a")}, "purl", ReasonInvalidPurl},
		{"a purl of a distribution", gen.CreateWatchlistItemBody{ItemType: pkg, Purl: ptr("pkg:deb/debian/openssl@3.0.11-1?distro=debian-12")}, "purl", ReasonVersionUnsupported},
		{"a CPE item with a CVE ID", gen.CreateWatchlistItemBody{ItemType: cpe, CpeNormalized: ptr("cpe:2.3:a:x"), CveId: ptr("CVE-2024-3094")},
			"cve_id", ReasonForeignField},
		{"a package without its name", gen.CreateWatchlistItemBody{ItemType: pkg, Ecosystem: ptr("npm")}, "package_name", ReasonMissingField},
		{"a package without its ecosystem", gen.CreateWatchlistItemBody{ItemType: pkg, PackageName: ptr("a")}, "ecosystem", ReasonMissingField},
		{"a CPE item without its CPE", gen.CreateWatchlistItemBody{ItemType: cpe}, "cpe_normalized", ReasonMissingField},
		{"a CVE item without its ID", gen.CreateWatchlistItemBody{ItemType: cve}, "cve_id", ReasonMissingField},
		{"an ecosystem in the wrong case", gen.CreateWatchlistItemBody{ItemType: pkg, Ecosystem: ptr("NPM"), PackageName: ptr("a")}, "ecosystem", ReasonInvalidEcosystem},
		{"an ecosystem that is not imported", gen.CreateWatchlistItemBody{ItemType: pkg, Ecosystem: ptr("Wolfi"), PackageName: ptr("a")}, "ecosystem", ReasonEcosystemNotImported},
		{"an ecosystem that is not valid UTF-8", gen.CreateWatchlistItemBody{ItemType: pkg, Ecosystem: ptr("npm\xff"), PackageName: ptr("a")}, "ecosystem", ReasonInvalidEcosystem},
		{"a blank package name", gen.CreateWatchlistItemBody{ItemType: pkg, Ecosystem: ptr("npm"), PackageName: ptr("  ")}, "package_name", ReasonInvalidText},
		{"a package name with a NUL", gen.CreateWatchlistItemBody{ItemType: pkg, Ecosystem: ptr("npm"), PackageName: ptr("a\x00b")}, "package_name", ReasonInvalidText},
		{"a package name over 255 characters", gen.CreateWatchlistItemBody{ItemType: pkg, Ecosystem: ptr("npm"), PackageName: ptr(strings.Repeat("é", 256))},
			"package_name", ReasonInvalidText},
		{"a package name that is not valid UTF-8", gen.CreateWatchlistItemBody{ItemType: pkg, Ecosystem: ptr("npm"), PackageName: ptr("a\xffb")}, "package_name", ReasonInvalidText},
		{"a blank namespace", gen.CreateWatchlistItemBody{ItemType: pkg, Ecosystem: ptr("npm"), PackageName: ptr("a"), Namespace: ptr(" ")}, "namespace", ReasonInvalidText},
		{"a package name with a space after it", gen.CreateWatchlistItemBody{ItemType: pkg, Ecosystem: ptr("npm"), PackageName: ptr("a ")}, "package_name", ReasonSurroundingSpace},
		{"a namespace with a tab before it", gen.CreateWatchlistItemBody{ItemType: pkg, Ecosystem: ptr("npm"), PackageName: ptr("a"), Namespace: ptr("\t@b")}, "namespace", ReasonSurroundingSpace},
		{"a CPE with a no-break space after it", gen.CreateWatchlistItemBody{ItemType: cpe, CpeNormalized: ptr("cpe:2.3:a:x\u00a0")}, "cpe_normalized", ReasonSurroundingSpace},
		{"an ecosystem with a space after it", gen.CreateWatchlistItemBody{ItemType: pkg, Ecosystem: ptr("npm "), PackageName: ptr("a")}, "ecosystem", ReasonInvalidEcosystem},
		{"a CVE ID with a space after it", gen.CreateWatchlistItemBody{ItemType: cve, CveId: ptr("CVE-2024-3094 ")}, "cve_id", ReasonInvalidCVEID},
		{"a CPE without the prefix", gen.CreateWatchlistItemBody{ItemType: cpe, CpeNormalized: ptr("cpe:/a:x")}, "cpe_normalized", ReasonCPEPrefix},
		{"a CPE over 512 characters", gen.CreateWatchlistItemBody{ItemType: cpe, CpeNormalized: ptr("cpe:2.3:" + strings.Repeat("a", 505))}, "cpe_normalized", ReasonInvalidText},
		{"a CVE ID in another form", gen.CreateWatchlistItemBody{ItemType: cve, CveId: ptr("CVE-24-1")}, "cve_id", ReasonInvalidCVEID},
		{"a CVE ID over 32 characters", gen.CreateWatchlistItemBody{ItemType: cve, CveId: ptr("CVE-2024-" + strings.Repeat("1", 24))}, "cve_id", ReasonInvalidCVEID},
	}
	for _, tc := range refused {
		out, r := Validate(tc.item)
		if r == nil || r.Field != tc.field || r.Reason != tc.reason {
			t.Errorf("%s: refusal %+v, want field %s, reason %s", tc.name, r, tc.field, tc.reason)
		}
		if !reflect.DeepEqual(out, gen.CreateWatchlistItemBody{}) {
			t.Errorf("%s: a refused item gave %+v to send", tc.name, out)
		}
	}

	accepted := []struct {
		name string
		item gen.CreateWatchlistItemBody
		want gen.CreateWatchlistItemBody
	}{
		{"a CVE ID in lower case", gen.CreateWatchlistItemBody{ItemType: cve, CveId: ptr("cve-2024-3094")},
			gen.CreateWatchlistItemBody{ItemType: cve, CveId: ptr("CVE-2024-3094")}},
		{"a package name kept exactly, a space inside it included", gen.CreateWatchlistItemBody{ItemType: pkg, Ecosystem: ptr("Debian:13"), PackageName: ptr("Some Lib"), Namespace: ptr("")},
			gen.CreateWatchlistItemBody{ItemType: pkg, Ecosystem: ptr("Debian:13"), PackageName: ptr("Some Lib")}},
		{"a package with a namespace", gen.CreateWatchlistItemBody{ItemType: pkg, Ecosystem: ptr("npm"), PackageName: ptr("name"), Namespace: ptr("@scope")},
			gen.CreateWatchlistItemBody{ItemType: pkg, Ecosystem: ptr("npm"), PackageName: ptr("name"), Namespace: ptr("@scope")}},
		{"a package with a version", gen.CreateWatchlistItemBody{ItemType: pkg, Ecosystem: ptr("npm"), PackageName: ptr("a"), Version: ptr("1.0.0")},
			gen.CreateWatchlistItemBody{ItemType: pkg, Ecosystem: ptr("npm"), PackageName: ptr("a"), Version: ptr("1.0.0")}},
		{"a purl", gen.CreateWatchlistItemBody{ItemType: pkg, Purl: ptr("pkg:npm/%40scope/a@1.0.0")},
			gen.CreateWatchlistItemBody{ItemType: pkg, Purl: ptr("pkg:npm/%40scope/a@1.0.0")}},
		{"a CPE in mixed case", gen.CreateWatchlistItemBody{ItemType: cpe, CpeNormalized: ptr(`CPE:2.3:a:Vendor:Product\+`)},
			gen.CreateWatchlistItemBody{ItemType: cpe, CpeNormalized: ptr(`cpe:2.3:a:vendor:product\+`)}},
	}
	for _, tc := range accepted {
		out, r := Validate(tc.item)
		if r != nil || !reflect.DeepEqual(out, tc.want) {
			t.Errorf("%s: got %+v, refusal %+v; want %+v", tc.name, out, r, tc.want)
		}
	}
}

func TestParseUUID(t *testing.T) {
	t.Parallel()
	const id = "6f1c2c43-6a4b-4f43-9a55-0d3f2b0c9e11"
	for _, form := range []string{id, "urn:uuid:" + id, "{" + id + "}", strings.ReplaceAll(id, "-", "")} {
		if got, err := ParseUUID(form); err != nil || got.String() != id {
			t.Errorf("ParseUUID(%q) = %v, %v; want %s", form, got, err, id)
		}
	}
	for _, bad := range []string{"", "x" + id + "x", id[:35], "6f1c2c43-6a4b-4f43-9a55-0d3f2b0c9e1g"} {
		if _, err := ParseUUID(bad); err == nil {
			t.Errorf("ParseUUID(%q) accepted it", bad)
		}
	}
}
