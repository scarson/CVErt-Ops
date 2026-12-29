// ABOUTME: Tests of check --input trivy: the source package each distribution package is checked as, what is left out
// ABOUTME: and counted, the gate on such a report, and reports that cannot be checked as a whole.
package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/scarson/cvert-ops/internal/apiclient/gen"
	"github.com/scarson/cvert-ops/internal/ecosystem"
)

// osPackage is an entry of an operating system target as Trivy writes it. The values in the tests
// are those of Trivy's expected outputs for debian:buster and alpine:3.10 (the repository and commit
// of testdata/README.md), under pkg/fanal/test/integration/testdata/goldens/packages.
func osPackage(id, purl, source string) string {
	return fmt.Sprintf(`{"ID":%q,"Name":%q,"Identifier":{"PURL":%q},%s}`, id, strings.Split(id, "@")[0], purl, source)
}

func trivyTarget(class string, packages ...string) string {
	return fmt.Sprintf(`{"Target":"t","Class":%q,"Packages":[%s]}`, class, strings.Join(packages, ","))
}

func trivyReportOf(targets ...string) string {
	return `{"SchemaVersion":2,"Results":[` + strings.Join(targets, ",") + `]}`
}

// checkTrivy runs check --input trivy and returns the result, the items sent and the decoded output.
func checkTrivy(t *testing.T, report string, args ...string) (cliResult, []gen.CheckItem, checkOutputJSON) {
	t.Helper()
	var sent []gen.CheckItem
	srv := checkServer(t, func(w http.ResponseWriter, req gen.CheckRequest) {
		sent = append(sent, req.Items...)
		answering(byPurl)(w, req)
	})
	res := runCLI(t, srv.URL, report, append([]string{"check", "--input", "trivy"}, args...)...)
	if n := len(srv.recorded()); sent == nil && n != 0 {
		t.Errorf("%d requests before the refusal, want none", n)
	}
	var out checkOutputJSON
	if res.stdout != "" {
		if err := json.Unmarshal([]byte(res.stdout), &out); err != nil {
			t.Fatalf("stdout is not check output: %v\n%s", err, res.stdout)
		}
	}
	return res, sent, out
}

func TestCheckTrivy_ChecksTheSourcePackage(t *testing.T) {
	const deb, apk = "?arch=amd64&distro=debian-10.2", "?arch=x86_64&distro=3.10.2"
	for _, tc := range []struct {
		name, entry, want string
	}{
		{"another name", osPackage("libc-bin@2.28-10", "pkg:deb/debian/libc-bin@2.28-10"+deb, `"SrcName":"glibc","SrcVersion":"2.28","SrcRelease":"10"`), "Debian:10 glibc 2.28-10"},
		{"an epoch of the binary package alone", osPackage("bsdutils@1:2.33.1-0.1", "pkg:deb/debian/bsdutils@2.33.1-0.1"+deb+"&epoch=1", `"Epoch":1,"SrcName":"util-linux","SrcVersion":"2.33.1","SrcRelease":"0.1"`), "Debian:10 util-linux 2.33.1-0.1"},
		{"an epoch of the source package", osPackage("libaudit1@1:2.8.4-3", "pkg:deb/debian/libaudit1@2.8.4-3"+deb+"&epoch=1", `"Epoch":1,"SrcName":"audit","SrcVersion":"2.8.4","SrcRelease":"3","SrcEpoch":1`), "Debian:10 audit 1:2.8.4-3"},
		{"a rebuilt binary package", osPackage("libselinux1@2.8-1+b1", "pkg:deb/debian/libselinux1@2.8-1%2Bb1"+deb, `"Release":"1+b1","SrcName":"libselinux","SrcVersion":"2.8","SrcRelease":"1"`), "Debian:10 libselinux 2.8-1"},
		{"no revision", osPackage("libapt-pkg5.0@1.8.2", "pkg:deb/debian/libapt-pkg5.0@1.8.2"+deb, `"SrcName":"apt","SrcVersion":"1.8.2"`), "Debian:10 apt 1.8.2"},
		{"characters a package URL encodes", osPackage("gpgv@2.2.12-1+deb10u1", "pkg:deb/debian/gpgv@2.2.12-1%2Bdeb10u1"+deb, `"SrcName":"gnupg2","SrcVersion":"2.2.12","SrcRelease":"1+deb10u1"`), "Debian:10 gnupg2 2.2.12-1+deb10u1"},
		{"Ubuntu", osPackage("libc6@2.35-0ubuntu3.4", "pkg:deb/ubuntu/libc6@2.35-0ubuntu3.4?arch=amd64&distro=ubuntu-22.04", `"SrcName":"glibc","SrcVersion":"2.35","SrcRelease":"0ubuntu3.4"`), "Ubuntu:22.04:LTS glibc 2.35-0ubuntu3.4"},
		{"Alpine", osPackage("libssl1.1@1.1.1c-r0", "pkg:apk/alpine/libssl1.1@1.1.1c-r0"+apk, `"SrcName":"openssl","SrcVersion":"1.1.1c-r0"`), "Alpine:v3.10 openssl 1.1.1c-r0"},
		{"no source given", osPackage("odd@1.0-r0", "pkg:apk/alpine/odd@1.0-r0"+apk, `"Arch":"x86_64"`), "Alpine:v3.10 odd 1.0-r0"},
		{"a language package", osPackage("lodash@4.17.20", "pkg:npm/lodash@4.17.20", `"Version":"4.17.20"`), "npm lodash 4.17.20"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res, sent, _ := checkTrivy(t, trivyReportOf(trivyTarget("os-pkgs", tc.entry)))
			if res.code != exitOK || len(sent) != 1 {
				t.Fatalf("exit %d, sent %+v, stderr %q", res.code, sent, res.stderr)
			}
			c, err := ecosystem.FromRequestPurl(deref(sent[0].Purl))
			if got := c.Ecosystem + " " + c.Name + " " + c.Version; err != nil || got != tc.want {
				t.Errorf("sent %s: %s (%v), want %s", deref(sent[0].Purl), got, err, tc.want)
			}
			if res.stderr != "" {
				t.Errorf("stderr %q", res.stderr)
			}
		})
	}
}

// The server refuses such a package URL, and its answer has to reach the output: a URL
// made valid from the source package could clear a package the report does not describe.
func TestCheckTrivy_SendsARefusedPackageURLAsItIs(t *testing.T) {
	const source = `"Version":"2.39.5","Release":"0+deb12u3.root.io.9","Epoch":1,"SrcName":"git","SrcVersion":"2.39.5","SrcRelease":"0+deb12u3","SrcEpoch":1`
	for _, purl := range []string{
		"pkg:deb/debian/git@1:2.39.5-0%2Bdeb12u3.root.io.9?distro=debian-12&epoch=0",
		"pkg:deb/debian/git@2.39.5-0%2Bdeb12u3.root.io.9",
	} {
		_, sent, _ := checkTrivy(t, trivyReportOf(trivyTarget("os-pkgs", osPackage("git@2.39.5", purl, source))))
		if len(sent) != 1 || deref(sent[0].Purl) != purl {
			t.Errorf("sent %+v, want %s alone", sent, purl)
		}
	}
}

func TestCheckTrivy_CountsTheInput(t *testing.T) {
	const q = "?arch=amd64&distro=debian-10.2"
	long := strings.Repeat("i", 129)
	report := trivyReportOf(
		trivyTarget("os-pkgs",
			osPackage("libc-bin@2.28-10", "pkg:deb/debian/libc-bin@2.28-10"+q, `"SrcName":"glibc","SrcVersion":"2.28","SrcRelease":"10"`),
			osPackage("libc-l10n@2.28-10", "pkg:deb/debian/libc-l10n@2.28-10?arch=all&distro=debian-10.2", `"SrcName":"glibc","SrcVersion":"2.28","SrcRelease":"10"`),
			osPackage("nginx@1.25.3-1~buster", "pkg:deb/debian/nginx@1.25.3-1~buster"+q, `"SrcName":"nginx","SrcVersion":"1.25.3","SrcRelease":"1~buster","Repository":{"Class":"third-party"}`),
			osPackage("odd@1", "pkg:rpm/redhat/odd@1", `"SrcName":"odd-src","SrcVersion":"1"`)),
		trivyTarget("lang-pkgs",
			`{"Name":"vendored","Version":"1"}`,
			osPackage(long, "pkg:npm/a@1", `"Version":"1"`),
			`{"ID":"b\u0007","Name":"b","Version":"1","Identifier":{"PURL":"pkg:npm/b@1"}}`),
		`{"Target":"Dockerfile","Class":"config"}`)
	res, sent, out := checkTrivy(t, report)
	var got []string
	for _, item := range sent {
		id := "-"
		if item.Id != nil {
			id = *item.Id
		}
		got = append(got, id+" "+deref(item.Purl))
	}
	want := []string{"libc-bin@2.28-10 pkg:deb/debian/glibc@2.28-10?distro=debian-10.2", "odd@1 pkg:rpm/redhat/odd@1", "- pkg:npm/a@1", "- pkg:npm/b@1"}
	if res.code != exitOK || !slices.Equal(got, want) {
		t.Errorf("exit %d, sent %q, want %q; stderr %q", res.code, got, want, res.stderr)
	}
	if c := out.InputCoverage; c.EntriesSeen != 7 || c.Usable != 5 || c.Skipped != 2 || c.Submitted != 4 || c.Answered != 4 || c.FullInventory == nil || !*c.FullInventory {
		t.Errorf("input_coverage %+v", c)
	}
	for _, note := range []string{
		`1 package is left out, because it is not the distribution's standard build, whose advisories do not cover it: "nginx"`,
		`1 package is left out, because the input gives no package URL: "vendored"`,
	} {
		if !strings.Contains(res.stderr, note) {
			t.Errorf("stderr lacks %q:\n%s", note, res.stderr)
		}
	}
}

// Trivy marks these packages, or the whole system, as built by someone other than the distribution.
func TestCheckTrivy_LeavesOutOtherBuilders(t *testing.T) {
	system := osPackage("openjpeg@2.5.2-1build0+rf.0", "pkg:deb/ubuntu/openjpeg@2.5.2-1build0%2Brf.0?distro=ubuntu-22.04", `"SrcName":"openjpeg","SrcVersion":"2.5.2","SrcRelease":"1build0+rf.0"`)
	language := osPackage("lodash@4.17.20", "pkg:npm/lodash@4.17.20", `"Version":"4.17.20","Repository":{"Class":"third-party"}`)
	results := trivyTarget("os-pkgs", system) + "," + trivyTarget("lang-pkgs", language, osPackage("lodash@4.17.21", "pkg:npm/lodash@4.17.21", `"Version":"4.17.21"`))
	res, sent, out := checkTrivy(t, `{"SchemaVersion":2,"Metadata":{"OS":{"Family":"ubuntu","Name":"22.04","Supplier":"rapidfort"}},"Results":[`+results+`]}`)
	if res.code != exitOK || len(sent) != 2 || deref(sent[0].Purl) != "pkg:npm/lodash@4.17.20" || deref(sent[1].Purl) != "pkg:npm/lodash@4.17.21" {
		t.Errorf("exit %d, sent %+v; want both language packages alone", res.code, sent)
	}
	if out.InputCoverage.Skipped != 1 || !strings.Contains(res.stderr, `whose advisories do not cover it: "openjpeg"`) {
		t.Errorf("coverage %+v, stderr %q", out.InputCoverage, res.stderr)
	}
}

// Root.io and Seal Security mark their builds in each package's own version or name, and Ubuntu its FIPS builds.
func TestCheckTrivy_LeavesOutVendorBuilds(t *testing.T) {
	const deb, apk = "?distro=ubuntu-20.04", "?distro=3.19.1"
	entries := []string{
		osPackage("nginx@1.22.1-9+deb12u2.root.io.0", "pkg:deb/ubuntu/nginx@1.22.1-9%2Bdeb12u2.root.io.0"+deb, `"Version":"1.22.1","Release":"9+deb12u2.root.io.0","SrcName":"nginx","SrcVersion":"1.22.1","SrcRelease":"9+deb12u2.root.io.0"`),
		osPackage("libssl3@3.1.4-r10071", "pkg:apk/alpine/libssl3@3.1.4-r10071"+apk, `"Version":"3.1.4-r10071","SrcName":"openssl","SrcVersion":"3.1.4-r10071"`),
		osPackage("seal-wget@1.21-1", "pkg:deb/ubuntu/seal-wget@1.21-1"+deb, `"Version":"1.21","Release":"1","SrcName":"wget","SrcVersion":"1.21","SrcRelease":"1"`),
		osPackage("libssl1.1@1.1.1-1ubuntu2.fips.2.1~18.04.23.3", "pkg:deb/ubuntu/libssl1.1@1.1.1-1ubuntu2.fips.2.1~18.04.23.3?distro=ubuntu-18.04", `"Version":"1.1.1","Release":"1ubuntu2.fips.2.1~18.04.23.3","SrcName":"openssl","SrcVersion":"1.1.1","SrcRelease":"1ubuntu2.fips.2.1~18.04.23.3"`),
		osPackage("linux-image-fips@5.15.0-143.153+fips1", "pkg:deb/ubuntu/linux-image-fips@5.15.0-143.153%2Bfips1?distro=ubuntu-22.04", `"Version":"5.15.0","Release":"143.153+fips1","SrcName":"linux-fips","SrcVersion":"5.15.0","SrcRelease":"143.153+fips1"`),
		osPackage("linux-headers-4.15.0-1145-fips@4.15.0-1145.157", "pkg:deb/ubuntu/linux-headers-4.15.0-1145-fips@4.15.0-1145.157?distro=ubuntu-18.04", `"Version":"4.15.0","Release":"1145.157","SrcName":"linux-fips","SrcVersion":"4.15.0","SrcRelease":"1145.157"`),
		osPackage("curl@7.88.1-10+deb12u5.aikido.2", "pkg:deb/debian/curl@7.88.1-10%2Bdeb12u5.aikido.2?distro=debian-12", `"Version":"7.88.1","Release":"10+deb12u5.aikido.2","SrcName":"curl","SrcVersion":"7.88.1","SrcRelease":"10+deb12u5.aikido.2"`),
		osPackage("wget@1.21.3-1", "pkg:deb/debian/wget@1.21.3-1.aikido.2?distro=debian-12", `"Version":"1.21.3","SrcName":"wget","SrcVersion":"1.21.3","SrcRelease":"1"`),
		osPackage("rootio-zlib@1.2.13-1", "pkg:deb/debian/rootio-zlib@1.2.13-1?distro=debian-12", `"Version":"1.2.13","Release":"1","SrcName":"rootio-zlib","SrcVersion":"1.2.13","SrcRelease":"1"`),
		osPackage("tar@1.30-r1007", "pkg:apk/alpine/tar@1.30-r1007"+apk, `"Version":"1.30-r1007","SrcName":"tar","SrcVersion":"1.30-r1007"`),
	}
	res, sent, out := checkTrivy(t, trivyReportOf(trivyTarget("os-pkgs", entries...)))
	if len(sent) != 1 || deref(sent[0].Id) != "tar@1.30-r1007" || out.InputCoverage.Skipped != 9 {
		t.Errorf("exit %d, sent %+v, coverage %+v; want the distribution's tar alone", res.code, sent, out.InputCoverage)
	}
	if !strings.Contains(res.stderr, `whose advisories do not cover it: "nginx", "libssl3", "seal-wget", "libssl1.1", "linux-image-fips"`) {
		t.Errorf("stderr %q", res.stderr)
	}
}

// An npm lock file of version 1 gives an alias, or a download address, in place of a version.
func TestCheckTrivy_VersionsThatAreNoRelease(t *testing.T) {
	entry := func(name, purl string) string { return osPackage(name+"@1", purl, `"Version":"1"`) }
	res, sent, out := checkTrivy(t, trivyReportOf(trivyTarget("lang-pkgs",
		entry("util-alias", "pkg:npm/util-alias@npm:lodash%404.17.20"),
		entry("scoped-alias", "pkg:npm/scoped-alias@npm:%40babel/core%407.0.0"),
		entry("bundle", "pkg:npm/bundle@https:%2F%2Fdownload.example%2Fbundle.tgz%3Ftoken%3Dhunter2"),
		entry("local", "pkg:npm/local@file:..%2Flocal"),
		entry("broken", "pkg:npm/broken@npm:lodash"))))
	var got []string
	for _, item := range sent {
		got = append(got, deref(item.Purl))
	}
	if want := []string{"pkg:npm/lodash@4.17.20", "pkg:npm/%40babel/core@7.0.0"}; res.code != exitOK || !slices.Equal(got, want) || out.InputCoverage.Skipped != 3 {
		t.Errorf("exit %d, sent %q, want %q; coverage %+v", res.code, got, want, out.InputCoverage)
	}
	if !strings.Contains(res.stderr, `3 packages are left out, because the version is an address, not a release: "bundle", "local", "broken"`) || strings.Contains(res.stdout+res.stderr, "hunter2") {
		t.Errorf("stderr %q", res.stderr)
	}
}

// Trivy's ID of a package from a download address holds that address.
func TestCheckTrivy_ShowsNoAddress(t *testing.T) {
	report := trivyReportOf(trivyTarget("lang-pkgs",
		osPackage("debug@https://download.example/debug.tgz?token=hunter2", "pkg:npm/debug@4.3.5?repository_url=https://download.example/?token=hunter2", `"Version":"4.3.5"`)))
	refusing := checkServer(t, func(w http.ResponseWriter, req gen.CheckRequest) {
		for _, item := range req.Items {
			if item.Id != nil {
				t.Errorf("sent the id %q", *item.Id)
			}
		}
		writeProblem(w, http.StatusUnprocessableEntity, "urn:cvert:error:candidate_limit_exceeded", "Too many candidates", "split")
	})
	for _, output := range []string{"json", "table"} {
		res := runCLI(t, refusing.URL, report, "check", "--input", "trivy", "--output", output)
		if res.code != exitPartial || !strings.Contains(res.stdout, "candidate_limit") && !strings.Contains(res.stdout, "pkg:npm/debug@4.3.5") {
			t.Errorf("%s: exit %d, stdout %q", output, res.code, res.stdout)
		}
		if strings.Contains(res.stdout+res.stderr, "hunter2") {
			t.Errorf("%s shows the token:\n%s\n%s", output, res.stdout, res.stderr)
		}
	}
}

// An operating system target without packages is an image without a package database, or a list that is missing.
func TestCheckTrivy_SystemWithoutPackages(t *testing.T) {
	res, sent, out := checkTrivy(t, trivyReportOf(`{"Class":"os-pkgs","Target":"debian:12"}`, trivyTarget("lang-pkgs", osPackage("a@1", "pkg:npm/a@1", `"Version":"1"`))))
	if res.code != exitOK || len(sent) != 1 || out.InputCoverage.FullInventory != nil || !strings.Contains(res.stderr, "lists no package of the operating system") {
		t.Errorf("exit %d, sent %d items, coverage %+v, stderr %q", res.code, len(sent), out.InputCoverage, res.stderr)
	}
}

func TestCheckTrivy_GatesAPipeline(t *testing.T) {
	report := func(name string) string {
		return trivyReportOf(trivyTarget("lang-pkgs", osPackage(name+"@1", "pkg:npm/"+name+"@1", `"Version":"1"`)))
	}
	if res, _, _ := checkTrivy(t, report("kev"), "--fail-on", "kev"); res.code != exitPriorityTier {
		t.Errorf("a kev package: exit %d, want %d; stderr %q", res.code, exitPriorityTier, res.stderr)
	}
	if res, _, _ := checkTrivy(t, report("other"), "--fail-on", "kev"); res.code != exitOK {
		t.Errorf("a package of a lower tier: exit %d, want 0; stderr %q", res.code, res.stderr)
	}
}

// A gate that passed on part of what was scanned would say nothing about the rest.
func TestCheckTrivy_RefusalsSendNothing(t *testing.T) {
	for name, tc := range map[string]struct{ input, want, not string }{
		"only vulnerable packages": {testReport(t, "trivy-gomod-vulnerable-only.json"), "--list-all-pkgs", "replacing"},
		"a CycloneDX document":     {testReport(t, "trivy-npm.cdx.json"), "CycloneDX", "--cyclonedx"},
		"no package":               {`{"SchemaVersion":2}`, "no package to check", "replacing"},
		"no usable package":        {trivyReportOf(trivyTarget("lang-pkgs", `{"Name":"vendored"}`)), `"vendored"`, "replacing"},
		"purl lines":               {"pkg:npm/a@1\n", "JSON", "--trivy"},
	} {
		t.Run(name, func(t *testing.T) {
			res, sent, _ := checkTrivy(t, tc.input, "--fail-on", "kev")
			if res.code != exitUsage || sent != nil || res.stdout != "" || !strings.Contains(res.stderr, tc.want) || strings.Contains(res.stderr, tc.not) {
				t.Errorf("exit %d, sent %v, stdout %q, stderr %q; want 2 and %q without %q", res.code, sent, res.stdout, res.stderr, tc.want, tc.not)
			}
		})
	}
}

func TestCheckTrivy_ReadsARealReport(t *testing.T) {
	res, sent, out := checkTrivy(t, testReport(t, "trivy-npm.json"))
	if res.code != exitOK || len(sent) != 12 || deref(sent[0].Purl) != "pkg:npm/asap@2.0.6" || deref(sent[0].Id) != "asap@2.0.6" || out.InputCoverage.EntriesSeen != 12 {
		t.Errorf("exit %d, sent %d items, coverage %+v, stderr %q", res.code, len(sent), out.InputCoverage, res.stderr)
	}
}
