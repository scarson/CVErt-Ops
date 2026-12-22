package merge

import (
	"testing"
)

// ── ComputeMaterialHash ───────────────────────────────────────────────────────

func TestComputeMaterialHashDeterminism(t *testing.T) {
	t.Parallel()

	f := MaterialFields{
		Status:    "published",
		Severity:  "HIGH",
		CWEIDs:    []string{"CWE-79", "CWE-89"},
		InCISAKEV: true,
	}
	h1 := ComputeMaterialHash(f)
	h2 := ComputeMaterialHash(f)
	if h1 == "" {
		t.Fatal("hash is empty")
	}
	if h1 != h2 {
		t.Errorf("hash not deterministic: %q != %q", h1, h2)
	}
}

func TestComputeMaterialHashFieldSensitivity(t *testing.T) {
	t.Parallel()

	base := MaterialFields{Status: "published", Severity: "HIGH"}
	changed := MaterialFields{Status: "published", Severity: "CRITICAL"}
	if ComputeMaterialHash(base) == ComputeMaterialHash(changed) {
		t.Error("severity change should produce a different hash")
	}
}

func TestComputeMaterialHashInCISAKEVSensitivity(t *testing.T) {
	t.Parallel()

	f1 := MaterialFields{InCISAKEV: false}
	f2 := MaterialFields{InCISAKEV: true}
	if ComputeMaterialHash(f1) == ComputeMaterialHash(f2) {
		t.Error("in_cisa_kev change should produce a different hash")
	}
}

func TestComputeMaterialHashKEVRansomwareUse(t *testing.T) {
	t.Parallel()

	// A CVE in KEV without known ransomware use keeps this hash: false adds
	// nothing to the hash input. Pinned from the hash input
	// {"affected_cpes":[],"affected_packages":[],"cvss_v3_vector":"","cvss_v4_vector":"",
	// "cwe_ids":[],"exploit_available":false,"in_cisa_kev":true,"severity":"","status":"active"}.
	const noRansomware = "2f940bfef96b7d882c8b8c0a53409399a454013524eb4cb5c86448ef93e025ac"
	f := MaterialFields{Status: "published", InCISAKEV: true}
	if got := ComputeMaterialHash(f); got != noRansomware {
		t.Errorf("hash without ransomware use = %s, want %s", got, noRansomware)
	}

	f.KEVRansomwareUse = true
	if ComputeMaterialHash(f) == noRansomware {
		t.Error("kev_ransomware_use true should produce a different hash")
	}
}

func TestComputeMaterialHashCWEOrder(t *testing.T) {
	t.Parallel()

	// CWE IDs in different order should hash identically (sorted before hashing).
	f1 := MaterialFields{CWEIDs: []string{"CWE-89", "CWE-79"}}
	f2 := MaterialFields{CWEIDs: []string{"CWE-79", "CWE-89"}}
	if ComputeMaterialHash(f1) != ComputeMaterialHash(f2) {
		t.Error("CWE IDs in different order should produce the same hash")
	}
}

func TestComputeMaterialHashNilSlicesEqualEmpty(t *testing.T) {
	t.Parallel()

	// nil slices must not serialise as JSON null (would differ from []).
	fNil := MaterialFields{}
	fEmpty := MaterialFields{
		CWEIDs:       []string{},
		AffectedCPEs: []string{},
		AffectedPkgs: []affectedPkgKey{},
	}
	if ComputeMaterialHash(fNil) != ComputeMaterialHash(fEmpty) {
		t.Error("nil slices should hash identically to empty slices")
	}
}

func TestComputeMaterialHashPkgOrder(t *testing.T) {
	t.Parallel()

	// Affected packages in different insertion order should hash identically.
	f1 := MaterialFields{
		AffectedPkgs: []affectedPkgKey{
			{Ecosystem: "npm", PackageName: "lodash", Introduced: "4.0.0"},
			{Ecosystem: "npm", PackageName: "axios", Introduced: "0.1.0"},
		},
	}
	f2 := MaterialFields{
		AffectedPkgs: []affectedPkgKey{
			{Ecosystem: "npm", PackageName: "axios", Introduced: "0.1.0"},
			{Ecosystem: "npm", PackageName: "lodash", Introduced: "4.0.0"},
		},
	}
	if ComputeMaterialHash(f1) != ComputeMaterialHash(f2) {
		t.Error("affected packages in different order should produce the same hash")
	}
}

func TestComputeMaterialHashCPEOrder(t *testing.T) {
	t.Parallel()

	f1 := MaterialFields{AffectedCPEs: []string{"cpe:2.3:a:foo:bar:1.0:*", "cpe:2.3:a:foo:baz:2.0:*"}}
	f2 := MaterialFields{AffectedCPEs: []string{"cpe:2.3:a:foo:baz:2.0:*", "cpe:2.3:a:foo:bar:1.0:*"}}
	if ComputeMaterialHash(f1) != ComputeMaterialHash(f2) {
		t.Error("CPEs in different order should produce the same hash")
	}
}

func TestComputeMaterialHashCVSSVectorNormalized(t *testing.T) {
	t.Parallel()

	// The same CVSS v3 metrics in different order should produce the same hash.
	score := 9.8
	f1 := MaterialFields{CVSSv3Score: &score, CVSSv3Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}
	f2 := MaterialFields{CVSSv3Score: &score, CVSSv3Vector: "CVSS:3.1/C:H/I:H/A:H/AV:N/AC:L/PR:N/UI:N/S:U"}
	if ComputeMaterialHash(f1) != ComputeMaterialHash(f2) {
		t.Error("CVSS vectors with same metrics in different order should produce the same hash")
	}
}

// ── normalizeCVSSVector ───────────────────────────────────────────────────────

func TestNormalizeCVSSVectorEmpty(t *testing.T) {
	t.Parallel()
	if got := normalizeCVSSVector(""); got != "" {
		t.Errorf("normalizeCVSSVector(\"\") = %q, want %q", got, "")
	}
}

func TestNormalizeCVSSVectorReordersMetrics(t *testing.T) {
	t.Parallel()

	v1 := "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
	v2 := "CVSS:3.1/C:H/I:H/A:H/AV:N/AC:L/PR:N/UI:N/S:U"
	n1 := normalizeCVSSVector(v1)
	n2 := normalizeCVSSVector(v2)
	if n1 != n2 {
		t.Errorf("same metrics in different order should normalize identically:\n  got  %q\n  got  %q", n1, n2)
	}
}

func TestNormalizeCVSSVectorPreservesPrefix(t *testing.T) {
	t.Parallel()

	v := "CVSS:3.1/AV:N/AC:L"
	got := normalizeCVSSVector(v)
	if len(got) < 7 || got[:7] != "CVSS:3." {
		t.Errorf("normalizeCVSSVector(%q) = %q: should preserve CVSS version prefix", v, got)
	}
}

func TestNormalizeCVSSVectorSingleSegmentUnchanged(t *testing.T) {
	t.Parallel()

	// A string with no '/' at all: len(parts) < 2, returned unchanged.
	v := "NOPREFIX"
	if got := normalizeCVSSVector(v); got != v {
		t.Errorf("normalizeCVSSVector(%q) = %q, want %q", v, got, v)
	}
}

func TestNormalizeCVSSVectorIdempotent(t *testing.T) {
	t.Parallel()

	v := "CVSS:3.1/A:H/AC:L/AV:N/C:H/I:H/PR:N/S:U/UI:N"
	if normalizeCVSSVector(v) != normalizeCVSSVector(normalizeCVSSVector(v)) {
		t.Error("normalizeCVSSVector should be idempotent")
	}
}

// ── CVSSv4 vector normalization ──────────────────────────────────────────────

func TestComputeMaterialHashCVSSv4VectorNormalized(t *testing.T) {
	t.Parallel()

	// Same CVSS v4 metrics in different order should produce the same hash.
	score := 9.3
	f1 := MaterialFields{
		CVSSv4Score:  &score,
		CVSSv4Vector: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
	}
	f2 := MaterialFields{
		CVSSv4Score:  &score,
		CVSSv4Vector: "CVSS:4.0/VC:H/VI:H/VA:H/AV:N/AC:L/AT:N/PR:N/UI:N/SC:N/SI:N/SA:N",
	}
	if ComputeMaterialHash(f1) != ComputeMaterialHash(f2) {
		t.Error("CVSS v4 vectors with same metrics in different order should produce the same hash")
	}
}

// ── Status field sensitivity ─────────────────────────────────────────────────

func TestComputeMaterialHashStatusSensitivity(t *testing.T) {
	t.Parallel()

	f1 := MaterialFields{Status: "published"}
	f2 := MaterialFields{Status: "rejected"}
	if ComputeMaterialHash(f1) == ComputeMaterialHash(f2) {
		t.Error("different Status values should produce different hashes")
	}
}

// ── CVSSv3Score nil vs 0.0 ───────────────────────────────────────────────────

func TestComputeMaterialHashCVSSv3ScoreNilVsZero(t *testing.T) {
	t.Parallel()

	fNil := MaterialFields{Status: "published"}
	fZero := MaterialFields{Status: "published", CVSSv3Score: func() *float64 { v := 0.0; return &v }()}
	if ComputeMaterialHash(fNil) == ComputeMaterialHash(fZero) {
		t.Error("nil CVSSv3Score vs zero CVSSv3Score should produce different hashes")
	}
}

// ── CVSSv4Score nil vs 0.0 ───────────────────────────────────────────────────

func TestComputeMaterialHashCVSSv4ScoreNilVsZero(t *testing.T) {
	t.Parallel()

	fNil := MaterialFields{Status: "published"}
	fZero := MaterialFields{Status: "published", CVSSv4Score: func() *float64 { v := 0.0; return &v }()}
	if ComputeMaterialHash(fNil) == ComputeMaterialHash(fZero) {
		t.Error("nil CVSSv4Score vs zero CVSSv4Score should produce different hashes")
	}
}

// ── ExploitAvailable sensitivity ─────────────────────────────────────────────

func TestComputeMaterialHashExploitAvailableSensitivity(t *testing.T) {
	t.Parallel()

	f1 := MaterialFields{ExploitAvail: false}
	f2 := MaterialFields{ExploitAvail: true}
	if ComputeMaterialHash(f1) == ComputeMaterialHash(f2) {
		t.Error("different ExploitAvailable values should produce different hashes")
	}
}

// ── AffectedPkgs content sensitivity ─────────────────────────────────────────

func TestComputeMaterialHashAffectedPkgsContentSensitivity(t *testing.T) {
	t.Parallel()

	f1 := MaterialFields{
		AffectedPkgs: []affectedPkgKey{
			{Ecosystem: "npm", PackageName: "lodash", Introduced: "4.0.0", Fixed: "4.17.21"},
		},
	}
	f2 := MaterialFields{
		AffectedPkgs: []affectedPkgKey{
			{Ecosystem: "npm", PackageName: "lodash", Introduced: "4.0.0", Fixed: "4.18.0"},
		},
	}
	if ComputeMaterialHash(f1) == ComputeMaterialHash(f2) {
		t.Error("different AffectedPkgs content (Fixed version) should produce different hashes")
	}
}

// ── AffectedPkgs sort tiebreak ───────────────────────────────────────────────

func TestComputeMaterialHashAffectedPkgsSortTiebreak(t *testing.T) {
	t.Parallel()

	// Same ecosystem, different package names — sorted by PackageName.
	// Same ecosystem + package, different introduced — sorted by Introduced.
	f1 := MaterialFields{
		AffectedPkgs: []affectedPkgKey{
			{Ecosystem: "npm", PackageName: "axios", Introduced: "0.2.0"},
			{Ecosystem: "npm", PackageName: "axios", Introduced: "0.1.0"},
			{Ecosystem: "npm", PackageName: "lodash", Introduced: "1.0.0"},
		},
	}
	// Reversed insertion order — should hash identically after sort.
	f2 := MaterialFields{
		AffectedPkgs: []affectedPkgKey{
			{Ecosystem: "npm", PackageName: "lodash", Introduced: "1.0.0"},
			{Ecosystem: "npm", PackageName: "axios", Introduced: "0.1.0"},
			{Ecosystem: "npm", PackageName: "axios", Introduced: "0.2.0"},
		},
	}
	if ComputeMaterialHash(f1) != ComputeMaterialHash(f2) {
		t.Error("AffectedPkgs with same content in different order should produce the same hash (sort by ecosystem, package_name, introduced)")
	}
}

func TestComputeMaterialHash_TiedIntroducedIsOrderIndependent(t *testing.T) {
	t.Parallel()
	a := affectedPkgKey{Ecosystem: "npm", PackageName: "x", Introduced: "0", Fixed: "1.2.3"}
	b := affectedPkgKey{Ecosystem: "npm", PackageName: "x", Introduced: "0", Fixed: "2.0.1"}
	h1 := ComputeMaterialHash(MaterialFields{AffectedPkgs: []affectedPkgKey{a, b}})
	h2 := ComputeMaterialHash(MaterialFields{AffectedPkgs: []affectedPkgKey{b, a}})
	if h1 != h2 {
		t.Errorf("hash depends on input order: %s vs %s", h1, h2)
	}
}

func TestComputeMaterialHash_LastAffectedIsAnInput(t *testing.T) {
	t.Parallel()
	a := affectedPkgKey{Ecosystem: "npm", PackageName: "x", Introduced: "1.0", LastAffected: "1.5"}
	b := affectedPkgKey{Ecosystem: "npm", PackageName: "x", Introduced: "1.0", LastAffected: "2.0"}
	if ComputeMaterialHash(MaterialFields{AffectedPkgs: []affectedPkgKey{a}}) ==
		ComputeMaterialHash(MaterialFields{AffectedPkgs: []affectedPkgKey{b}}) {
		t.Error("a last_affected change did not change the hash")
	}
}

func TestComputeMaterialHash_RangeClassIsAnInput(t *testing.T) {
	t.Parallel()
	git := affectedPkgKey{Ecosystem: "npm", PackageName: "x", Introduced: "0", RangeClass: "GIT"}
	plain := affectedPkgKey{Ecosystem: "npm", PackageName: "x", Introduced: "0"}
	if ComputeMaterialHash(MaterialFields{AffectedPkgs: []affectedPkgKey{git}}) ==
		ComputeMaterialHash(MaterialFields{AffectedPkgs: []affectedPkgKey{plain}}) {
		t.Error("a range class change did not change the hash")
	}
}

// TestComputeMaterialHashStatusIsActiveOrRetracted: only whether the CVE is in force
// is material, in any letter case; a CVE with no status is in force.
func TestComputeMaterialHashStatusIsActiveOrRetracted(t *testing.T) {
	t.Parallel()
	hash := func(status string) string {
		return ComputeMaterialHash(MaterialFields{Status: status, Severity: "HIGH"})
	}
	active, retracted := hash(""), hash("rejected")
	if active == retracted {
		t.Fatal("a rejected CVE has the hash of one in force")
	}
	for _, status := range []string{"PUBLISHED", "Received", "Awaiting Analysis", "Undergoing Analysis", "Analyzed", "Modified", "Deferred"} {
		if hash(status) != active {
			t.Errorf("status %q moved the hash of a CVE in force", status)
		}
	}
	for _, status := range []string{"Rejected", "REJECTED", "withdrawn", "Withdrawn"} {
		if hash(status) != retracted {
			t.Errorf("status %q does not hash as retracted", status)
		}
	}
}

func TestComputeMaterialHashSeverityLetterCase(t *testing.T) {
	t.Parallel()
	if ComputeMaterialHash(MaterialFields{Severity: "high"}) != ComputeMaterialHash(MaterialFields{Severity: "HIGH"}) {
		t.Error("the letter case of a severity moved the hash")
	}
}

// TestComputeMaterialHashNotDefinedMetrics: in CVSS v3 and v4 a metric given as X (Not
// Defined) means the same as leaving it out. NVD lists every optional metric of a v4
// vector, and advisories list none.
func TestComputeMaterialHashNotDefinedMetrics(t *testing.T) {
	t.Parallel()
	const v3, v4 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
	base := ComputeMaterialHash(MaterialFields{CVSSv3Vector: v3, CVSSv4Vector: v4})
	spelledOut := MaterialFields{CVSSv3Vector: v3 + "/E:X/RL:X/RC:X", CVSSv4Vector: v4 + "/E:X/CR:X/IR:X/AR:X/MAV:X/S:X/AU:X/R:X/V:X/RE:X/U:X"}
	if ComputeMaterialHash(spelledOut) != base {
		t.Error("metrics that are Not Defined moved the hash")
	}
	if ComputeMaterialHash(MaterialFields{CVSSv3Vector: v3, CVSSv4Vector: v4 + "/E:A"}) == base {
		t.Error("a defined exploit maturity did not move the hash")
	}
}
