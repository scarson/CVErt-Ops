// ABOUTME: Tests of filling a watchlist from a Trivy report or a CycloneDX document, against reports Trivy wrote:
// ABOUTME: the items sent, what is left out and said so, and every input that must not replace a list.
package main

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/scarson/cvert-ops/internal/apiclient/gen"
)

// replaceFrom runs replace with the input on stdin and returns the result and the packages sent
// as ecosystem/name@version, or nil when nothing was sent.
func replaceFrom(t *testing.T, flag, input string, args ...string) (cliResult, []string) {
	t.Helper()
	srv := writeServer(t, func(_ int, w http.ResponseWriter, _ *http.Request, body string) { replaced(w, body) })
	res := runCLI(t, srv.URL, input, append([]string{"watchlists", "items", "replace", testWatchlistID, flag, "-"}, args...)...)
	sent := writes(srv)
	if len(sent) == 0 {
		if n := len(srv.recorded()); n != 0 {
			t.Errorf("%d requests before the refusal, want none", n)
		}
		return res, nil
	}
	if len(sent) != 1 || sent[0].method != http.MethodPut || sent[0].path != itemsPath {
		t.Fatalf("requests %+v, want one PUT %s", sent, itemsPath)
	}
	var body gen.ReplaceWatchlistItemsBody
	if err := json.Unmarshal([]byte(sent[0].body), &body); err != nil {
		t.Fatalf("body %s: %v", sent[0].body, err)
	}
	labels := []string{}
	for _, item := range body.Items {
		if item.ItemType != gen.CreateWatchlistItemBodyItemTypePackage || item.Purl != nil || item.Version == nil {
			t.Errorf("item %+v, want a package with a version", item)
		}
		labels = append(labels, packageLabel(item.Ecosystem, item.PackageName, item.Version))
	}
	return res, labels
}

func testReport(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestReplaceFromScan_SendsEveryPackage(t *testing.T) {
	npm := []string{
		"npm/asap@2.0.6", "npm/jquery@3.3.9", "npm/js-tokens@4.0.0", "npm/loose-envify@1.4.0", "npm/object-assign@4.1.1", "npm/promise@8.0.3",
		"npm/prop-types@15.7.2", "npm/react-is@16.8.6", "npm/react@16.8.6", "npm/redux@4.0.1", "npm/scheduler@0.13.6", "npm/symbol-observable@1.2.0",
	}
	for _, tc := range []struct {
		name, flag, input string
		want              []string
	}{
		{"a Trivy report", "--trivy", testReport(t, "trivy-npm.json"), npm},
		{"the same packages in CycloneDX", "--cyclonedx", testReport(t, "trivy-npm.cdx.json"), npm},
		{"a byte order mark", "--trivy", "\ufeff" + testReport(t, "trivy-npm.json"), npm},
		{"the scanned project too", "--trivy", testReport(t, "trivy-uv.json"), []string{"PyPI/click@8.1.3", "PyPI/colorama@0.4.6", "PyPI/uv-test@0.1.0", "PyPI/werkzeug@0.11.1"}},
		{"names and versions as the ecosystem writes them", "--trivy", `{"SchemaVersion":2,"Results":[{"Class":"lang-pkgs","Packages":[
			{"Identifier":{"PURL":"pkg:npm/%40babel/core@7.0.0"}},
			{"Identifier":{"PURL":"pkg:golang/github.com/docker/distribution@v2.7.1%2Bincompatible"}},
			{"Identifier":{"PURL":"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1?file_path=app.jar"}}]}]}`,
			[]string{"Go/github.com/docker/distribution@v2.7.1+incompatible", "Maven/org.apache.logging.log4j:log4j-core@2.14.1", "npm/@babel/core@7.0.0"}},
		{"targets that hold no packages", "--trivy", `{"SchemaVersion":2,"Results":[
			{"Class":"os-pkgs","Target":"an image without a package database"},
			{"Class":"lang-pkgs","Packages":[{"Identifier":{"PURL":"pkg:npm/a@1.0.0"}}]},
			{"Class":"config","Target":"Dockerfile","ExperimentalModifiedFindings":[{"Type":"misconfiguration","Status":"ignored"}]}]}`,
			[]string{"npm/a@1.0.0"}},
		{"packages whose labels are alike", "--trivy", `{"SchemaVersion":2,"Results":[{"Class":"lang-pkgs","Packages":[
			{"Identifier":{"PURL":"pkg:maven/org.example/a%40b@1"}},{"Identifier":{"PURL":"pkg:maven/org.example/a@b%401"}}]}]}`,
			[]string{"Maven/org.example:a@b@1", "Maven/org.example:a@b@1"}},
		{"the package behind an npm alias", "--trivy", `{"SchemaVersion":2,"Results":[{"Class":"lang-pkgs","Packages":[
			{"Name":"util-alias","Identifier":{"PURL":"pkg:npm/util-alias@npm:lodash%404.17.20"}}]}]}`, []string{"npm/lodash@4.17.20"}},
		{"one package under two package URLs", "--trivy", `{"SchemaVersion":2,"Results":[{"Class":"lang-pkgs","Packages":[
			{"Identifier":{"PURL":"pkg:npm/a@1.0.0?file_path=one"}},{"Identifier":{"PURL":"pkg:npm/a@1.0.0?file_path=two"}}]}]}`,
			[]string{"npm/a@1.0.0"}},
		{"nested components and the described one", "--cyclonedx", `{"bomFormat":"CycloneDX","specVersion":"1.5",
			"metadata":{"component":{"type":"application","name":"shop","purl":"pkg:npm/shop@1.0.0","components":[{"type":"library","name":"m","purl":"pkg:npm/m@1.0.0"}]}},
			"components":[{"type":"library","name":"a","purl":"pkg:npm/a@1.0.0","components":[{"type":"library","name":"b","purl":"pkg:npm/b@1.0.0"}]}]}`,
			[]string{"npm/a@1.0.0", "npm/b@1.0.0", "npm/m@1.0.0", "npm/shop@1.0.0"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res, got := replaceFrom(t, tc.flag, tc.input)
			slices.Sort(got)
			want := slices.Sorted(slices.Values(tc.want))
			if res.code != exitOK || !slices.Equal(got, want) {
				t.Errorf("exit %d, sent %v, want %v; stderr %q", res.code, got, want, res.stderr)
			}
			if strings.Contains(res.stderr, "left out") {
				t.Errorf("stderr %q says that something is left out", res.stderr)
			}
		})
	}
}

// What the server takes no version for is left out, and the command says how much that is.
func TestReplaceFromScan_SaysWhatIsLeftOut(t *testing.T) {
	trivy := `{"SchemaVersion":2,"Results":[
		{"Class":"os-pkgs","Type":"debian","Packages":[
			{"Name":"libssl3","Identifier":{"PURL":"pkg:deb/debian/libssl3@3.0.11?distro=debian-12.4"}},
			{"Name":"zlib1g","Identifier":{"PURL":"pkg:deb/debian/zlib1g@1.2.13?distro=debian-12.4"}},
			{"Name":"odd","Identifier":{"PURL":"pkg:rpm/redhat/odd@1"}}]},
		{"Class":"lang-pkgs","Packages":[
			{"Name":"lodash","Identifier":{"PURL":"pkg:npm/lodash@4.17.20"}},
			{"Name":"lodash","Identifier":{"PURL":"pkg:npm/lodash@4.17.20"}},
			{"Name":"unversioned","Identifier":{"PURL":"pkg:npm/unversioned"}},
			{"Name":"private","Identifier":{"PURL":"pkg:npm/private@1.0.0?repository_url=https://npm.example.internal"}},
			{"Name":"vendored\u001b[2J","Identifier":{}}]},
		{"Class":"secret","Target":"config.yml"}]}`
	cdx := `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[
		{"type":"operating-system","name":"debian","version":"12.4"},
		{"type":"application","name":"package-lock.json"},
		{"type":"container","name":"app","version":"sha256:1","purl":"pkg:oci/app@sha256%3A1"},
		{"type":"library","name":"libssl3","purl":"pkg:deb/debian/libssl3@3.0.11?distro=debian-12.4"},
		{"type":"library","name":"zlib1g","purl":"pkg:deb/debian/zlib1g@1.2.13?distro=debian-12.4"},
		{"type":"library","name":"odd","purl":"pkg:rpm/redhat/odd@1"},
		{"type":"library","name":"lodash","purl":"pkg:npm/lodash@4.17.20"},
		{"type":"library","name":"lodash","purl":"pkg:npm/lodash@4.17.20"},
		{"type":"library","name":"unversioned","purl":"pkg:npm/unversioned"},
		{"type":"library","name":"private","purl":"pkg:npm/private@1.0.0?repository_url=https://npm.example.internal"},
		{"type":"library","name":"vendored\u001b[2J"}]}`
	for flag, input := range map[string]string{"--trivy": trivy, "--cyclonedx": cdx} {
		t.Run(flag, func(t *testing.T) {
			res, got := replaceFrom(t, flag, input)
			if res.code != exitOK || !slices.Equal(got, []string{"npm/lodash@4.17.20"}) {
				t.Errorf("exit %d, sent %v; stderr %q", res.code, got, res.stderr)
			}
			for _, want := range []string{
				"3 packages are left out, because a watchlist takes no version for this type yet: deb (2), rpm (1)",
				`2 packages are left out, because the package URL has no version, or a part that a watchlist does not take: "pkg:npm/unversioned", "pkg:npm/private@1.0.0?…"`,
				`1 package is left out, because the input gives no package URL: "vendored\x1b[2J"`,
			} {
				if !strings.Contains(res.stderr, want) {
					t.Errorf("stderr lacks %q:\n%s", want, res.stderr)
				}
			}
		})
	}

	t.Run("versions of one package are counted each", func(t *testing.T) {
		res, _ := replaceFrom(t, "--cyclonedx", `{"bomFormat":"CycloneDX","components":[{"type":"library","name":"a","purl":"pkg:npm/a@1.0.0"},
			{"type":"library","name":"b","version":"1","purl":"pkg:npm/b"},{"type":"library","name":"b","version":"2","purl":"pkg:npm/b"}]}`)
		if !strings.Contains(res.stderr, "2 packages are left out") {
			t.Errorf("stderr %q", res.stderr)
		}
	})

	t.Run("one package with two IDs is counted once", func(t *testing.T) {
		res, _ := replaceFrom(t, "--trivy", `{"SchemaVersion":2,"Results":[{"Class":"lang-pkgs","Packages":[{"Identifier":{"PURL":"pkg:npm/a@1.0.0"}},
			{"ID":"plugin@file:one","Name":"plugin","Identifier":{"PURL":"pkg:npm/plugin"}},{"ID":"plugin@file:two","Name":"plugin","Identifier":{"PURL":"pkg:npm/plugin"}}]}]}`)
		if !strings.Contains(res.stderr, "1 package is left out") {
			t.Errorf("stderr %q", res.stderr)
		}
	})

	t.Run("a long type is cut", func(t *testing.T) {
		res, _ := replaceFrom(t, "--trivy", `{"SchemaVersion":2,"Results":[{"Class":"lang-pkgs","Packages":[{"Identifier":{"PURL":"pkg:npm/a@1.0.0"}},
			{"Identifier":{"PURL":"pkg:`+strings.Repeat("x", 4096)+`/a@1"}}]}]}`)
		if !strings.Contains(res.stderr, "1 package is left out") || len(res.stderr) > 500 {
			t.Errorf("stderr (%d bytes) %q", len(res.stderr), res.stderr)
		}
	})

	t.Run("many names are cut", func(t *testing.T) {
		pkgs := []string{`{"Identifier":{"PURL":"pkg:npm/lodash@4.17.20"}}`}
		for i := range 9 {
			pkgs = append(pkgs, `{"Name":"n","Identifier":{"PURL":"pkg:npm/`+strings.Repeat("n", 400)+jsonNumber(i)+`"}}`)
		}
		res, _ := replaceFrom(t, "--trivy", `{"SchemaVersion":2,"Results":[{"Class":"lang-pkgs","Packages":[`+strings.Join(pkgs, ",")+`]}]}`)
		if !strings.Contains(res.stderr, "9 packages are left out") || !strings.Contains(res.stderr, " and 4 more") || len(res.stderr) > 1500 {
			t.Errorf("stderr (%d bytes) %q; want 5 short names and the number of the others", len(res.stderr), res.stderr)
		}
	})
}

// A name from the input can hold a credential, in a URL or because the key was pasted there.
func TestReplaceFromScan_NotesHoldNoCredential(t *testing.T) {
	doc := func(components string) string {
		return `{"bomFormat":"CycloneDX","components":[{"type":"library","name":"a","purl":"pkg:npm/a@1.0.0"},` + components + `]}`
	}
	for name, component := range map[string]string{
		"a URL as the name":             `{"type":"library","name":"https://user:hunter2@example.org/pkg"}`,
		"a URL without a scheme":        `{"type":"library","name":"//user:hunter2@example.org/lib"}`,
		"a URL as the package URL":      `{"type":"library","name":"b","purl":"https://user:hunter2@example.org/pkg"}`,
		"a package URL as the name":     `{"type":"library","name":"pkg:npm/b?repository_url=https://user:hunter2@example.org"}`,
		"the key where the name is cut": `{"type":"library","name":"` + strings.Repeat("n", maxNamedPackageLen-len(testKey)+1) + testKey + `"}`,
	} {
		t.Run(name, func(t *testing.T) {
			res, sent := replaceFrom(t, "--cyclonedx", doc(component))
			if res.code != exitOK || len(sent) != 1 || !strings.Contains(res.stderr, "1 package is left out") {
				t.Errorf("exit %d, sent %v, stderr %q", res.code, sent, res.stderr)
			}
			if strings.Contains(res.stderr, "hunter2") || strings.Contains(res.stderr, testKey[:len(testKey)/2]) {
				t.Errorf("stderr holds a credential: %q", res.stderr)
			}
		})
	}
}

func TestReplaceFromScan_CycloneDX(t *testing.T) {
	t.Run("a document that declares itself incomplete", func(t *testing.T) {
		const doc = `{"bomFormat":"CycloneDX","components":[{"type":"library","name":"a","purl":"pkg:npm/a@1.0.0"}],"compositions":[{"aggregate":"%"}]}`
		for aggregate, want := range map[string]bool{"incomplete": true, "incomplete_third_party_only": true, "complete": false, "unknown": false} {
			res, sent := replaceFrom(t, "--cyclonedx", strings.ReplaceAll(doc, "%", aggregate))
			if res.code != exitOK || len(sent) != 1 || strings.Contains(res.stderr, "declares") != want {
				t.Errorf("%s: exit %d, sent %v, stderr %q; want a note: %v", aggregate, res.code, sent, res.stderr, want)
			}
		}
	})
	t.Run("packages of two groups are two", func(t *testing.T) {
		res, _ := replaceFrom(t, "--cyclonedx", `{"bomFormat":"CycloneDX","components":[{"type":"library","name":"a","purl":"pkg:npm/a@1.0.0"},
			{"type":"library","group":"org.a","name":"core","version":"1"},{"type":"library","group":"org.b","name":"core","version":"1"}]}`)
		if !strings.Contains(res.stderr, `2 packages are left out, because the input gives no package URL: "org.a/core", "org.b/core"`) {
			t.Errorf("stderr %q", res.stderr)
		}
	})
}

// A replacement with an input that does not list every package would remove the others.
func TestReplaceFromScan_RefusalsSendNothing(t *testing.T) {
	const cdx = `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"library","name":"a","purl":"pkg:npm/a@1.0.0"}]}`
	for name, tc := range map[string]struct {
		flag, input, message string
		args                 []string
	}{
		"only vulnerable packages": {"--trivy", testReport(t, "trivy-gomod-vulnerable-only.json"), "--list-all-pkgs", nil},
		"only vulnerable packages of one target": {"--trivy", `{"SchemaVersion":2,"Results":[
			{"Class":"lang-pkgs","Target":"a","Packages":[{"Identifier":{"PURL":"pkg:npm/a@1.0.0"}}]},
			{"Class":"lang-pkgs","Target":"b","Vulnerabilities":[{"PkgName":"b"}]}]}`, "--list-all-pkgs", nil},
		"only suppressed findings":              {"--trivy", `{"SchemaVersion":2,"Results":[{"Class":"lang-pkgs","Target":"b","ExperimentalModifiedFindings":[{"Type":"vulnerability"}]}]}`, "--list-all-pkgs", []string{"--allow-empty"}},
		"a clean scan without the package list": {"--trivy", `{"SchemaVersion":2,"Results":[{"Class":"os-pkgs","Target":"debian"}]}`, "--list-all-pkgs", []string{"--allow-empty"}},
		"--allow-empty does not excuse it":      {"--trivy", testReport(t, "trivy-gomod-vulnerable-only.json"), "--list-all-pkgs", []string{"--allow-empty"}},
		"no package":                            {"--trivy", `{"SchemaVersion":2}`, "--allow-empty", nil},
		"no usable package":                     {"--trivy", `{"SchemaVersion":2,"Results":[{"Class":"os-pkgs","Packages":[{"Identifier":{"PURL":"pkg:rpm/redhat/odd@1"}}]}]}`, "rpm (1)", nil},
		"no component":                          {"--cyclonedx", `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[]}`, "--allow-empty", nil},
		"CycloneDX given as Trivy":              {"--trivy", cdx, "CycloneDX document", nil},
		"Trivy given as CycloneDX":              {"--cyclonedx", testReport(t, "trivy-npm.json"), "--trivy", nil},
		"a language target without its packages": {"--trivy", `{"SchemaVersion":2,"Results":[
			{"Class":"lang-pkgs","Target":"a","Packages":[{"Identifier":{"PURL":"pkg:npm/a@1.0.0"}}]},
			{"Class":"lang-pkgs","Target":"b"}]}`, "--list-all-pkgs", nil},
		"a vulnerable system target without its packages": {"--trivy", `{"SchemaVersion":2,"Results":[
			{"Class":"lang-pkgs","Packages":[{"Identifier":{"PURL":"pkg:npm/a@1.0.0"}}]},
			{"Class":"os-pkgs","Vulnerabilities":[{"PkgName":"b"}]}]}`, "--list-all-pkgs", nil},
		"a system target with only a suppressed vulnerability": {"--trivy", `{"SchemaVersion":2,"Results":[
			{"Class":"lang-pkgs","Packages":[{"Identifier":{"PURL":"pkg:npm/a@1.0.0"}}]},
			{"Class":"os-pkgs","ExperimentalModifiedFindings":[{"Type":"vulnerability"}]}]}`, "--list-all-pkgs", nil},
		"a null Trivy result list":  {"--trivy", `{"SchemaVersion":2,"Results":null}`, "null", []string{"--allow-empty"}},
		"a null Trivy package list": {"--trivy", `{"SchemaVersion":2,"Results":[{"Class":"os-pkgs","Packages":null}]}`, "null", []string{"--allow-empty"}},
		"a null nested component list": {"--cyclonedx", `{"bomFormat":"CycloneDX","components":[{"type":"library","name":"a","purl":"pkg:npm/a@1.0.0"},
			{"type":"application","name":"b","components":null}]}`, "null", nil},
		"a component without a type": {"--cyclonedx", `{"bomFormat":"CycloneDX","components":[{"type":"library","name":"a","purl":"pkg:npm/a@1.0.0"},{"name":"b"}]}`, "type", nil},
		"a null Trivy result":        {"--trivy", `{"SchemaVersion":2,"Results":[null]}`, "null", []string{"--allow-empty"}},
		"a null Trivy package":       {"--trivy", `{"SchemaVersion":2,"Results":[{"Class":"lang-pkgs","Packages":[{"Identifier":{"PURL":"pkg:npm/a@1.0.0"}},null]}]}`, "null", nil},
		"a null component":           {"--cyclonedx", `{"bomFormat":"CycloneDX","components":[{"type":"library","name":"a","purl":"pkg:npm/a@1.0.0"},null]}`, "null", nil},
		"no component list":          {"--cyclonedx", `{"bomFormat":"CycloneDX","metadata":{"component":{"type":"application","name":"a","purl":"pkg:npm/a@1.0.0"}}}`, "components", []string{"--allow-empty"}},
		"a null component list":      {"--cyclonedx", `{"bomFormat":"CycloneDX","components":null}`, "components", []string{"--allow-empty"}},
		"another Trivy schema":       {"--trivy", `{"SchemaVersion":3,"Results":[]}`, "SchemaVersion 2", []string{"--allow-empty"}},
		"a Kubernetes report":        {"--trivy", `{"ClusterName":"c","Resources":[]}`, "SchemaVersion 2", []string{"--allow-empty"}},
		"SPDX":                       {"--cyclonedx", `{"spdxVersion":"SPDX-2.3","packages":[]}`, "CycloneDX", []string{"--allow-empty"}},
		"CycloneDX XML":              {"--cyclonedx", `<?xml version="1.0"?><bom/>`, "JSON", []string{"--allow-empty"}},
		"no input":                   {"--trivy", ``, "JSON", []string{"--allow-empty"}},
		"a cut file":                 {"--cyclonedx", cdx[:len(cdx)-2], "JSON", nil},
		"two documents":              {"--cyclonedx", cdx + cdx, "JSON", nil},
		"UTF-16":                     {"--trivy", "\xff\xfe{\x00}\x00", "UTF-8", nil},
		"beside --file":              {"--trivy", `{"SchemaVersion":2}`, "exactly one of", []string{"--file", "a.json"}},
		"a second --trivy":           {"--trivy", `{"SchemaVersion":2}`, "more than once", []string{"--trivy", "b.json"}},
	} {
		t.Run(name, func(t *testing.T) {
			res, sent := replaceFrom(t, tc.flag, tc.input, tc.args...)
			if sent != nil || res.code != exitUsage || res.stdout != "" || !strings.Contains(res.stderr, tc.message) {
				t.Errorf("exit %d, sent %v, stdout %q, stderr %q; want 2, nothing sent and %q", res.code, sent, res.stdout, res.stderr, tc.message)
			}
		})
	}
}

// A scan that found no package at all clears the list only when the caller says that this is right.
func TestReplaceFromScan_AllowEmpty(t *testing.T) {
	for flag, input := range map[string]string{"--trivy": `{"SchemaVersion":2}`, "--cyclonedx": `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[]}`} {
		if res, sent := replaceFrom(t, flag, input, "--allow-empty"); res.code != exitOK || sent == nil || len(sent) != 0 {
			t.Errorf("%s: exit %d, sent %v; want an empty list sent; stderr %q", flag, res.code, sent, res.stderr)
		}
	}
}

func TestReplaceFromScan_TooManyPackages(t *testing.T) {
	var pkgs []string
	for i := range maxReplaceItems + 1 {
		pkgs = append(pkgs, `{"Identifier":{"PURL":"pkg:npm/p`+strings.Repeat("x", i%7)+`@1.0.`+jsonNumber(i)+`"}}`)
	}
	report := func(p []string) string {
		return `{"SchemaVersion":2,"Results":[{"Class":"lang-pkgs","Packages":[` + strings.Join(p, ",") + `]}]}`
	}
	if res, sent := replaceFrom(t, "--trivy", report(pkgs)); sent != nil || res.code != exitUsage || !strings.Contains(res.stderr, "at most 10000") {
		t.Errorf("exit %d, %d sent, stderr %q; want 2 and the limit", res.code, len(sent), res.stderr)
	}
	pkgs[0] = pkgs[1] // a package is counted once
	if res, sent := replaceFrom(t, "--trivy", report(pkgs)); res.code != exitOK || len(sent) != maxReplaceItems {
		t.Errorf("exit %d, %d sent, stderr %q; want %d", res.code, len(sent), res.stderr, maxReplaceItems)
	}
}

func jsonNumber(i int) string {
	b, _ := json.Marshal(i)
	return string(b)
}
