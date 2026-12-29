// ABOUTME: Checks which versions a statement leaves unassessed for a package.
// ABOUTME: Exercises the shared advisory verdict and the status of items checked against it.
package check

import "testing"

func TestUnassessedDjangoVersions(t *testing.T) {
	t.Parallel()
	const id = "CVE-2025-13473"
	for _, tc := range []struct {
		version, status string
	}{
		{"3.2.25", StatusUnresolved},
		{"5.0.14", StatusUnresolved},
		{"5.2.11", StatusNotAffected},
		{"5.2.10", StatusAffected},
	} {
		t.Run(tc.version, func(t *testing.T) {
			items := parseItems(RawItem{Ecosystem: "PyPI", Name: "Django", Version: tc.version})
			rows := rowsFor(t, items).packages("PyPI", "Django",
				PackageRow{CVEID: id, Introduced: "4.2", Fixed: "4.2.28", UnassessedVersions: "unsupported"},
				PackageRow{CVEID: id, Introduced: "4.2a1", Fixed: "4.2.28", UnassessedVersions: "unsupported"},
				PackageRow{CVEID: id, Introduced: "5.2", Fixed: "5.2.11", UnassessedVersions: "unsupported"},
				PackageRow{CVEID: id, Introduced: "5.2a1", Fixed: "5.2.11", UnassessedVersions: "unsupported"},
				PackageRow{CVEID: id, Introduced: "6.0a1", Fixed: "6.0.2", UnassessedVersions: "unsupported"},
				PackageRow{CVEID: id, Introduced: "6.0", Fixed: "6.0.2", UnassessedVersions: "unsupported"})
			got := run(t, items, rows).Results[0]
			if got.Status != tc.status {
				t.Fatalf("status = %s, want %s", got.Status, tc.status)
			}
			if tc.status == StatusUnresolved && (got.Counts.CannotEvaluateByReason["version_not_assessed"] != 1 ||
				advisoryReasons(got)[id] != "cannot_evaluate/version_not_assessed") {
				t.Errorf("counts = %+v, advisories = %v, want one unassessed advisory", got.Counts, advisoryReasons(got))
			}
		})
	}
}

func TestUnassessedCNAFix(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, statement, candidate, want string
	}{
		{"unassessed", "other", "2.0.0", ""},
		{"without a statement", "", "2.0.0", "2.0.0"},
		{"assessed line", "other", "3.0.0", "3.0.0"},
		{"above every range", "other", "4.0.0", "4.0.0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			items := parseItems(RawItem{Ecosystem: "npm", Name: "widget", Version: "1.0.0"})
			rows := rowsFor(t, items).
				packages("npm", "widget", PackageRow{CVEID: cveA, Introduced: "3.0.1", Fixed: "3.0.8", UnassessedVersions: tc.statement}).
				cnaPackage("npm/widget", cnaAt(cveA, "", "", CNAVersion{Version: "1.0.0", LessThan: tc.candidate, Status: "affected", VersionType: "semver"}))
			got := run(t, items, rows).Results[0]
			if got.Status != StatusAffected || len(got.Advisories) != 1 {
				t.Fatalf("want one affected advisory, got %+v", got)
			}
			adv := got.Advisories[0]
			if tc.want == "" {
				if adv.FixedVersion != nil || adv.FixMajor != nil || adv.FixEcosystem != nil {
					t.Errorf("Evaluate offered a fix for an unassessed line: %+v", adv)
				}
			} else if adv.FixedVersion == nil || *adv.FixedVersion != tc.want {
				t.Errorf("Evaluate fix = %v, want %s", deref(adv.FixedVersion), tc.want)
			}
			matches, err := ItemsByAdvisory(t.Context(), items, rows.data, 1)
			if err != nil {
				t.Fatal(err)
			}
			want := ItemMatch{Verdict: VerdictAffected, FixedVersion: tc.want}
			if first := matches[cveA].First; len(first) != 1 || first[0] != want {
				t.Errorf("ItemsByAdvisory = %+v, want %+v", first, want)
			}
		})
	}
}

func TestUnassessedVersionLines(t *testing.T) {
	t.Parallel()
	const unassessed Reason = "version_not_assessed"
	upper := PackageRow{Introduced: "10.1.0", Fixed: "10.1.8"}
	lower := PackageRow{Introduced: "9.0.70", Fixed: "9.0.80"}
	cna := func(from, to string) []CNARow {
		return []CNARow{{Versions: []CNAVersion{{Version: from, LessThan: to, Status: "affected", VersionType: "maven"}}}}
	}
	for _, tc := range []struct {
		name, version, statement string
		rows                     []PackageRow
		cna                      []CNARow
		verdict                  Verdict
		reason                   Reason
	}{
		{"no statement", "9.0.63", "", []PackageRow{upper}, nil, NotAffected, ""},
		{"one starting line", "9.0.63", "unsupported", []PackageRow{upper}, nil, NotAffected, ""},
		{"other versions need one line", "9.0.63", "other", []PackageRow{upper}, nil, CannotEvaluate, unassessed},
		{"Tomcat below first bound on assessed line", "9.0.63", "unsupported", []PackageRow{lower, upper}, nil, NotAffected, ""},
		{"Tomcat between ranges", "10.0.27", "unsupported", []PackageRow{upper, lower}, nil, CannotEvaluate, unassessed},
		{"above all ranges", "11.0.0", "unsupported", []PackageRow{upper, lower}, nil, NotAffected, ""},
		{"same starting line twice", "8.0.1", "unsupported", []PackageRow{lower, {Introduced: "9.0.91", Fixed: "9.1.0"}}, nil, NotAffected, ""},
		{"fixed mentions line", "10.0.27", "other", []PackageRow{upper, {Introduced: "9.0.70", Fixed: "10.0.0"}}, nil, NotAffected, ""},
		{"last affected mentions line", "10.0.27", "other", []PackageRow{upper, {Introduced: "9.0.70", LastAffected: "10.0.0"}}, nil, NotAffected, ""},
		{"zero and git give no second start", "10.0.27", "unsupported", []PackageRow{upper, {Introduced: "0", Fixed: "9.0.0"}, {RangeType: "GIT", Introduced: commitA}}, nil, NotAffected, ""},
		{"git does not mention a line", "9.0.63", "other", []PackageRow{upper, {RangeType: "GIT", Introduced: "9.0"}}, nil, CannotEvaluate, unassessed},
		{"from zero covers lower versions", "9.0.63", "other", []PackageRow{upper, {Introduced: "0", Fixed: "10.0.0"}}, nil, Affected, ""},
		{"CNA start does not count", "8.0.0", "unsupported", []PackageRow{upper}, cna("9.0.0", "9.0.1"), NotAffected, ""},
		{"CNA cannot assess the line", "9.0.63", "other", []PackageRow{upper}, cna("9.0.70", "9.0.80"), CannotEvaluate, unassessed},
		{"CNA affected wins", "9.0.73", "other", []PackageRow{upper}, cna("9.0.70", "9.0.80"), Affected, ""},
		{"CNA indeterminate wins", "9.0.73", "other", []PackageRow{upper}, cna("9.0.70", "<9.0.80"), CannotEvaluate, ReasonCNAIndeterminate},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for i := range tc.rows {
				tc.rows[i].UnassessedVersions = tc.statement
			}
			item := Item{Package: &PackageRef{Ecosystem: "Maven", Name: "org.apache.tomcat:tomcat-catalina"}, Version: tc.version}
			m := newWorkMeter(t.Context())
			got := decideAdvisory(m, item, cveA, &advisoryRows{packages: tc.rows, cna: tc.cna}, DefaultLimits)
			if err := m.Err(); err != nil {
				t.Fatal(err)
			}
			if got.Verdict != tc.verdict || got.Reason != tc.reason {
				t.Errorf("verdict %v (%s), want %v (%s)", got.Verdict, got.Reason, tc.verdict, tc.reason)
			}
		})
	}
}
