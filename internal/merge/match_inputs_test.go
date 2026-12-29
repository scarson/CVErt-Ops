// ABOUTME: Unit tests for ComputeMatchInputsHash over CNA names, vulnerable CPE match keys and KEV dates.
// ABOUTME: Covers ordering, duplicates, ASCII-only case folding, the vulnerable flag, and inputs that must not count.
package merge

import (
	"testing"
	"time"

	"github.com/scarson/cvert-ops/internal/feed"
)

const (
	nodeCPE    = "cpe:2.3:a:nodejs:node.js:*:*:*:*:*:*:*:*"
	opensslCPE = "cpe:2.3:a:openssl:openssl:3.0.0:*:*:*:*:*:*:*"
)

func matchInputsHash(cna []feed.CNAAffected, cpe []feed.CPEMatch, kevDateAdded, kevDueDate *time.Time) string {
	return ComputeMatchInputsHash(MatchInputFields{CNAAffected: cna, CPEMatches: cpe, KEVDateAdded: kevDateAdded, KEVDueDate: kevDueDate})
}

func TestComputeMatchInputsHash_CaseOnlyCNACopiesHashAlike(t *testing.T) {
	t.Parallel()
	// MITRE carries the CNA's spelling, and NVD's relay of the same record can
	// differ only in ASCII case. lower() folds both alike, so the match is the same.
	mitre := []feed.CNAAffected{{Vendor: "Node.js", Product: "Node.js"}}
	nvd := []feed.CNAAffected{{Vendor: "node.js", Product: "node.js"}}
	if a, b := matchInputsHash(mitre, nil, nil, nil), matchInputsHash(nvd, nil, nil, nil); a != b {
		t.Errorf("Node.js and node.js copies hash differently: %s vs %s", a, b)
	}
}

func TestComputeMatchInputsHash_KelvinSignDiffersFromK(t *testing.T) {
	t.Parallel()
	// strings.ToLower maps KELVIN SIGN (U+212A) to "k". PostgreSQL's lower() may
	// not, so a change from one to the other can change a SQL match and must
	// change the hash.
	kelvin := []feed.CNAAffected{{Vendor: "v", Product: string(rune(0x212A)) + "node"}}
	ascii := []feed.CNAAffected{{Vendor: "v", Product: "knode"}}
	if a, b := matchInputsHash(kelvin, nil, nil, nil), matchInputsHash(ascii, nil, nil, nil); a == b {
		t.Errorf("KELVIN SIGN + node and knode hash alike (%s), want different hashes", a)
	}
}

func TestComputeMatchInputsHash_OrderAndDuplicatesDoNotCount(t *testing.T) {
	t.Parallel()
	cna := []feed.CNAAffected{
		{Vendor: "nodejs", Product: "node"},
		{Vendor: "openssl", Product: "openssl"},
	}
	cpe := []feed.CPEMatch{
		{CPENormalized: nodeCPE, Vulnerable: true},
		{CPENormalized: opensslCPE, Vulnerable: true},
	}
	base := matchInputsHash(cna, cpe, nil, nil)

	reordered := matchInputsHash(
		[]feed.CNAAffected{cna[1], cna[0]},
		[]feed.CPEMatch{cpe[1], cpe[0]},
		nil, nil,
	)
	if reordered != base {
		t.Errorf("reordered inputs hash %s, want %s", reordered, base)
	}

	// The same pair in another case, and a second range of one CPE product,
	// add no distinct entry.
	duplicated := matchInputsHash(
		append(cna, feed.CNAAffected{Vendor: "NodeJS", Product: "Node"}),
		append(cpe, feed.CPEMatch{CPENormalized: "cpe:2.3:a:nodejs:node.js:20.1.0:*:*:*:*:*:*:*", Vulnerable: true}),
		nil, nil,
	)
	if duplicated != base {
		t.Errorf("duplicated inputs hash %s, want %s", duplicated, base)
	}
}

func TestComputeMatchInputsHash_VulnerableFlag(t *testing.T) {
	t.Parallel()
	vulnerable := matchInputsHash(nil, []feed.CPEMatch{{CPENormalized: nodeCPE, Vulnerable: true}}, nil, nil)
	notVulnerable := matchInputsHash(nil, []feed.CPEMatch{{CPENormalized: nodeCPE, Vulnerable: false}}, nil, nil)
	empty := matchInputsHash(nil, nil, nil, nil)

	if vulnerable == notVulnerable {
		t.Error("flipping vulnerable did not change the hash")
	}
	if notVulnerable != empty {
		t.Errorf("a non-vulnerable match changed the hash: %s, want the empty hash %s", notVulnerable, empty)
	}
	// A non-vulnerable match beside a vulnerable one adds nothing either.
	both := matchInputsHash(nil, []feed.CPEMatch{
		{CPENormalized: nodeCPE, Vulnerable: true},
		{CPENormalized: opensslCPE, Vulnerable: false},
	}, nil, nil)
	if both != vulnerable {
		t.Errorf("a non-vulnerable match beside a vulnerable one changed the hash: %s, want %s", both, vulnerable)
	}
}

func TestComputeMatchInputsHash_CNARowsCount(t *testing.T) {
	t.Parallel()
	one := []feed.CNAAffected{{Vendor: "nodejs", Product: "node"}}
	two := append([]feed.CNAAffected{{Vendor: "openssl", Product: "openssl"}}, one...)
	if matchInputsHash(one, nil, nil, nil) == matchInputsHash(two, nil, nil, nil) {
		t.Error("adding a CNA row did not change the hash")
	}

	// A CNA product correction from n/a to a name changes the hash.
	na := []feed.CNAAffected{{Vendor: "nodejs", Product: "n/a"}}
	if matchInputsHash(na, nil, nil, nil) == matchInputsHash(one, nil, nil, nil) {
		t.Error("changing the CNA product did not change the hash")
	}

	// Vendor and product stay paired: swapping them across rows is a change.
	paired := []feed.CNAAffected{{Vendor: "a", Product: "b"}, {Vendor: "c", Product: "d"}}
	swapped := []feed.CNAAffected{{Vendor: "a", Product: "d"}, {Vendor: "c", Product: "b"}}
	if matchInputsHash(paired, nil, nil, nil) == matchInputsHash(swapped, nil, nil, nil) {
		t.Error("re-pairing vendors and products did not change the hash")
	}

	// A missing vendor is "", which is not the same as a product-only row
	// holding the vendor's name.
	noVendor := []feed.CNAAffected{{Product: "node"}}
	noProduct := []feed.CNAAffected{{Vendor: "node"}}
	if matchInputsHash(noVendor, nil, nil, nil) == matchInputsHash(noProduct, nil, nil, nil) {
		t.Error("a row with no vendor and a row with no product hash alike")
	}
}

func TestComputeMatchInputsHash_OtherFieldsDoNotCount(t *testing.T) {
	t.Parallel()
	cna := []feed.CNAAffected{{Vendor: "nodejs", Product: "node"}}
	cpe := []feed.CPEMatch{{CPENormalized: nodeCPE, Vulnerable: true}}
	base := matchInputsHash(cna, cpe, nil, nil)

	cnaVersions := []feed.CNAAffected{{
		Vendor: "nodejs", Product: "node", PackageName: "node", CollectionURL: "https://example.test",
		DefaultStatus: "affected",
		Versions:      []feed.CNAVersion{{Version: "20.0.0", LessThan: "20.1.0", Status: "affected"}},
	}}
	cpeVersions := []feed.CPEMatch{{
		CPE: "cpe:2.3:a:NodeJS:Node.js:*:*:*:*:*:*:*:*", CPENormalized: nodeCPE,
		VersionStartIncluding: "20.0.0", VersionEndExcluding: "20.1.0", Vulnerable: true,
	}}
	if got := matchInputsHash(cnaVersions, cpeVersions, nil, nil); got != base {
		t.Errorf("versions and other fields changed the hash: %s, want %s", got, base)
	}
}

// TestComputeMatchInputsHash_CNAPackages: a package key and the versions beside it decide
// whether a watchlist item with a version matches.
func TestComputeMatchInputsHash_CNAPackages(t *testing.T) {
	t.Parallel()
	row := func(key, fixed string) feed.CNAAffected {
		return feed.CNAAffected{Vendor: "nodejs", Product: "node", PackageKey: key,
			Versions: []feed.CNAVersion{{Version: "0", LessThan: fixed, Status: "affected", VersionType: "semver"}}}
	}
	hashes := map[string]string{}
	for name, rows := range map[string][]feed.CNAAffected{
		"no key":        {row("", "2.0.0")},
		"key":           {row("npm/node", "2.0.0")},
		"another key":   {row("npm/node-gyp", "2.0.0")},
		"other version": {row("npm/node", "3.0.0")},
		"two keys":      {row("npm/node", "2.0.0"), row("npm/node-gyp", "2.0.0")},
		"two rows":      {row("npm/node", "2.0.0"), row("npm/node", "2.0.0")}, // the check counts the ranges of both
	} {
		hash := matchInputsHash(rows, nil, nil, nil)
		for other, h := range hashes {
			if h == hash {
				t.Errorf("%s and %s hash alike", name, other)
			}
		}
		hashes[name] = hash
	}
	reordered := []feed.CNAAffected{row("npm/node-gyp", "2.0.0"), row("npm/node", "2.0.0")}
	if got := matchInputsHash(reordered, nil, nil, nil); got != hashes["two keys"] {
		t.Errorf("the order changed the hash: %s, want %s", got, hashes["two keys"])
	}
}

func TestComputeMatchInputsHash_PinnedValue(t *testing.T) {
	t.Parallel()
	// match_inputs_hash is stored on every CVE row; a change in how it is
	// computed would re-check every CVE against alert rules. The input covers
	// case folding, duplicates, characters JSON escapes, non-ASCII text, and a
	// CPE match that is not vulnerable.
	cna := []feed.CNAAffected{
		{Vendor: "OpenSSL", Product: "OpenSSL"},
		{Vendor: "Node.js", Product: "Node.js"},
		{Vendor: "node.js", Product: "node.js"},
		{Vendor: "", Product: "<lib>&\"x\""},
		{Vendor: "v\xc3\xa9ndor", Product: "\xe6\x97\xa5\xe6\x9c\xac"},
	}
	cpe := []feed.CPEMatch{
		{CPENormalized: opensslCPE, Vulnerable: true},
		{CPENormalized: nodeCPE, Vulnerable: true},
		{CPENormalized: "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*", Vulnerable: false},
	}
	const want = "ae153fc4b96062d18b5dba61a6ad74e09d6df4ed2b4fad1b4b1d35e01183e237"
	if got := matchInputsHash(cna, cpe, nil, nil); got != want {
		t.Errorf("ComputeMatchInputsHash = %s, want %s", got, want)
	}
}

func TestComputeMatchInputsHash_EmptyIsStable(t *testing.T) {
	t.Parallel()
	nilHash := matchInputsHash(nil, nil, nil, nil)
	emptyHash := matchInputsHash([]feed.CNAAffected{}, []feed.CPEMatch{}, nil, nil)
	if nilHash != emptyHash {
		t.Errorf("nil and empty inputs hash %s and %s, want one hash", nilHash, emptyHash)
	}
	// A CVE with none of the inputs stores this hash; a change to it would
	// re-check all of them.
	const want = "4db6e08cc758864005767f1e9e0325fec8e18bbe49e641730ab25c840ff75906"
	if nilHash != want {
		t.Errorf("empty inputs hash %s, want %s", nilHash, want)
	}
}

func TestComputeMatchInputsHash_KEVDates(t *testing.T) {
	t.Parallel()
	added := time.Date(2021, time.December, 10, 0, 0, 0, 0, time.UTC)
	due := time.Date(2021, time.December, 24, 0, 0, 0, 0, time.UTC)
	later := due.AddDate(0, 0, 7)
	base := matchInputsHash(nil, nil, &added, &due)

	if base == matchInputsHash(nil, nil, nil, nil) {
		t.Error("KEV dates did not change the hash")
	}
	if base == matchInputsHash(nil, nil, &added, &later) {
		t.Error("a due date correction did not change the hash")
	}
	if base == matchInputsHash(nil, nil, &later, &due) {
		t.Error("a date added correction did not change the hash")
	}
	if matchInputsHash(nil, nil, &added, nil) == matchInputsHash(nil, nil, nil, &added) {
		t.Error("the same date as date added and as due date hash alike")
	}

	// The hash holds the UTC calendar date, so the same instant read in another
	// zone, as a database driver may return it, does not move it.
	sameInstant := added.In(time.FixedZone("UTC-6", -6*60*60))
	if got := matchInputsHash(nil, nil, &sameInstant, &due); got != base {
		t.Errorf("a date added in another zone hashed %s, want %s", got, base)
	}

	// Pins the serialisation: {"cna":[],"cpe":[],"kev_date_added":"2021-12-10","kev_due_date":"2021-12-24"}.
	const want = "9f3b3464614430fb00e3975de9576f254728df219b9022c37231df59c29cfc2d"
	if base != want {
		t.Errorf("ComputeMatchInputsHash with KEV dates = %s, want %s", base, want)
	}
}

func TestComputeMatchInputsHash_DescriptionAndDatePublished(t *testing.T) {
	t.Parallel()
	text, edited := "A flaw in Example Gateway.", "A flaw in Example Router."
	published := time.Date(2026, time.March, 5, 10, 30, 0, 0, time.UTC)
	earlier := published.Add(-time.Hour)
	base := ComputeMatchInputsHash(MatchInputFields{Description: &text, DatePublished: &published})

	for name, f := range map[string]MatchInputFields{
		"edited description":     {Description: &edited, DatePublished: &published},
		"no description":         {DatePublished: &published},
		"earlier published date": {Description: &text, DatePublished: &earlier},
		"no published date":      {Description: &text},
	} {
		if ComputeMatchInputsHash(f) == base {
			t.Errorf("%s did not change the hash", name)
		}
	}

	sameInstant := published.In(time.FixedZone("UTC-6", -6*60*60))
	if got := ComputeMatchInputsHash(MatchInputFields{Description: &text, DatePublished: &sameInstant}); got != base {
		t.Errorf("a published date in another zone hashed %s, want %s", got, base)
	}
}

func TestComputeMatchInputsHash_PackageNames(t *testing.T) {
	t.Parallel()
	hash := func(names ...string) string { return ComputeMatchInputsHash(MatchInputFields{PackageNames: names}) }
	base := hash("requests", "zope.interface")
	if got := hash("Zope.Interface", "requests", "zope.interface"); got != base {
		t.Error("order, a repeated name or ASCII letter case moved the hash")
	}
	if hash("requests", "zope-interface") == base {
		t.Error("another spelling of a name left the hash as it was; substring conditions tell them apart")
	}
	if hash() != ComputeMatchInputsHash(MatchInputFields{}) || hash() == base {
		t.Error("a CVE without packages must hash as one with no package names given")
	}
}

func TestComputeMatchInputsHash_Assessment(t *testing.T) {
	t.Parallel()
	// {"assessment_rule":1,"cna":[],"cpe":[],"unassessed_versions":{"PyPI/django":"unsupported"}}
	const want = "28b5aa6c1fcf57d3ca47c3168157251d7fe144e248ff43e21b76bd89b9c7e9c3"
	fields := MatchInputFields{UnassessedVersions: map[string]string{"PyPI/django": "unsupported"}}
	if got := ComputeMatchInputsHash(fields); got != want {
		t.Errorf("assessment inputs hash %s, want %s", got, want)
	}
	fields.UnassessedVersions["PyPI/django"] = "other"
	if ComputeMatchInputsHash(fields) == want {
		t.Error("scope did not change the match inputs")
	}
	clear(fields.UnassessedVersions)
	if ComputeMatchInputsHash(fields) != ComputeMatchInputsHash(MatchInputFields{}) {
		t.Error("empty statement map moved the hash")
	}
}
