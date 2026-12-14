// ABOUTME: Unit tests for the refusal of watchlist item fields that apply to another item type.
// ABOUTME: Covers the single add's location and the whole-list replace's per-item location, without a database.
package api

import "testing"

// TestParseWatchlistItem_RefusesFieldsOfAnotherType checks that an item carrying a field
// of another item type is refused at that field, for each item type, at the location the
// single add (body) and the whole-list replace (body.items[i]) use.
func TestParseWatchlistItem_RefusesFieldsOfAnotherType(t *testing.T) {
	t.Parallel()
	str := func(s string) *string { return &s }
	const cpe = "cpe:2.3:a:vendor:product"

	cases := []struct {
		name      string
		item      createWatchlistItemBody
		wantField string
	}{
		{"cve with package_name", createWatchlistItemBody{ItemType: "cve", CveID: str("CVE-2024-3094"), PackageName: str("xz")}, "package_name"},
		{"cve with ecosystem", createWatchlistItemBody{ItemType: "cve", CveID: str("CVE-2024-3094"), Ecosystem: str("npm")}, "ecosystem"},
		{"cve with namespace", createWatchlistItemBody{ItemType: "cve", CveID: str("CVE-2024-3094"), Namespace: str("ns")}, "namespace"},
		{"cve with cpe_normalized", createWatchlistItemBody{ItemType: "cve", CveID: str("CVE-2024-3094"), CpeNormalized: str(cpe)}, "cpe_normalized"},
		{"package with cve_id", createWatchlistItemBody{ItemType: "package", Ecosystem: str("npm"), PackageName: str("a"), CveID: str("CVE-2024-3094")}, "cve_id"},
		{"package with cpe_normalized", createWatchlistItemBody{ItemType: "package", Ecosystem: str("npm"), PackageName: str("a"), CpeNormalized: str(cpe)}, "cpe_normalized"},
		{"package with an empty cve_id", createWatchlistItemBody{ItemType: "package", Ecosystem: str("npm"), PackageName: str("a"), CveID: str("")}, "cve_id"},
		{"cpe with package_name", createWatchlistItemBody{ItemType: "cpe", CpeNormalized: str(cpe), PackageName: str("a")}, "package_name"},
		{"cpe with cve_id", createWatchlistItemBody{ItemType: "cpe", CpeNormalized: str(cpe), CveID: str("CVE-2024-3094")}, "cve_id"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			for _, loc := range []string{"body", "body.items[3]"} {
				_, detail := parseWatchlistItem(tc.item, loc)
				if detail == nil {
					t.Errorf("%s: parseWatchlistItem accepted the item", loc)
					continue
				}
				if want := loc + "." + tc.wantField; detail.Location != want {
					t.Errorf("%s: location = %q, want %q (message %q)", loc, detail.Location, want, detail.Message)
				}
			}
		})
	}

	// Each type's own fields stay accepted.
	for name, item := range map[string]createWatchlistItemBody{
		"package with namespace": {ItemType: "package", Ecosystem: str("Maven"), PackageName: str("log4j-core"), Namespace: str("org.apache.logging.log4j")},
		"cpe":                    {ItemType: "cpe", CpeNormalized: str(cpe)},
		"cve":                    {ItemType: "cve", CveID: str("CVE-2024-3094")},
	} {
		if _, detail := parseWatchlistItem(item, "body"); detail != nil {
			t.Errorf("%s: refused at %s: %s", name, detail.Location, detail.Message)
		}
	}
}
