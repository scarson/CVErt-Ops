// ABOUTME: Reads the packages of a Trivy JSON report or a CycloneDX JSON document as watchlist items with versions.
// ABOUTME: A report that does not list every package is refused, and packages that cannot be items are counted and named.
package main

import (
	"bytes"
	"cmp"
	jsonv2 "encoding/json/v2"
	"fmt"

	"maps"
	"slices"
	"strings"

	packageurl "github.com/package-url/packageurl-go"

	"github.com/scarson/cvert-ops/internal/apiclient/gen"
	"github.com/scarson/cvert-ops/internal/apiclient/watchlistitem"
	"github.com/scarson/cvert-ops/internal/ecosystem"
)

// How many of the left-out packages a note names, and how much of each name it shows.
const (
	maxNamedPackages   = 5
	maxNamedPackageLen = 100
)

// softwarePackage is one package an input lists. purl is "" when the input gives none.
type softwarePackage struct {
	name, version, purl string
}

// trivySchemaVersion is the version of Trivy's report format that parseTrivyReport reads.
const trivySchemaVersion = 2

// trivyReport is the part of a Trivy JSON report that names packages. BOMFormat is
// a CycloneDX document's, read to recognise one.
type trivyReport struct {
	SchemaVersion int           `json:"SchemaVersion"`
	BOMFormat     string        `json:"bomFormat"`
	Results       []trivyResult `json:"Results"`
}

type trivyResult struct {
	Target   string `json:"Target"`
	Class    string `json:"Class"`
	Packages []struct {
		Name       string `json:"Name"`
		Version    string `json:"Version"`
		Identifier struct {
			PURL string `json:"PURL"`
		} `json:"Identifier"`
	} `json:"Packages"`
	Vulnerabilities  []struct{} `json:"Vulnerabilities"`
	ModifiedFindings []struct{} `json:"ExperimentalModifiedFindings"`
}

// parseTrivyReport returns the packages of a Trivy JSON report. Without
// --list-all-pkgs a report holds only the packages with a known vulnerability,
// and a replacement with those would remove every other one, so a report with
// findings but no packages for a target is refused, and so is one that scanned
// packages and lists none.
func parseTrivyReport(data []byte) ([]softwarePackage, error) {
	var report trivyReport
	if err := decodeSoftwareList(data, "--trivy", &report); err != nil {
		return nil, err
	}
	switch {
	case report.BOMFormat != "":
		return nil, &usageError{msg: "--trivy input is a CycloneDX document: give it with --cyclonedx"}
	case report.SchemaVersion != trivySchemaVersion:
		return nil, &usageError{msg: fmt.Sprintf("--trivy input is not a Trivy JSON report with SchemaVersion %d, such as trivy image --format json --list-all-pkgs writes", trivySchemaVersion)}
	}
	packages := []softwarePackage{}
	scanned := false
	for _, r := range report.Results {
		if len(r.Packages) == 0 && len(r.Vulnerabilities)+len(r.ModifiedFindings) > 0 {
			return nil, incompleteTrivyReport()
		}
		scanned = scanned || r.Class == "os-pkgs" || r.Class == "lang-pkgs"
		for _, p := range r.Packages {
			packages = append(packages, softwarePackage{name: p.Name, version: p.Version, purl: p.Identifier.PURL})
		}
	}
	if scanned && len(packages) == 0 {
		return nil, incompleteTrivyReport()
	}
	return packages, nil
}

func incompleteTrivyReport() error {
	return &usageError{msg: "--trivy input does not list every package that was scanned, and replacing with it would remove the others: scan with --list-all-pkgs"}
}

// cycloneDXDocument is the part of a CycloneDX JSON document that names packages.
// SchemaVersion is a Trivy report's, read to recognise one.
type cycloneDXDocument struct {
	BOMFormat     string `json:"bomFormat"`
	SchemaVersion int    `json:"SchemaVersion"`
	Metadata      struct {
		Component *cycloneDXComponent `json:"component"`
	} `json:"metadata"`
	Components []cycloneDXComponent `json:"components"`
}

type cycloneDXComponent struct {
	Type       string               `json:"type"`
	Name       string               `json:"name"`
	Version    string               `json:"version"`
	Purl       string               `json:"purl"`
	Components []cycloneDXComponent `json:"components"`
}

// parseCycloneDX returns the packages of a CycloneDX JSON document: its
// components, the components inside them, and the component it describes.
func parseCycloneDX(data []byte) ([]softwarePackage, error) {
	var doc cycloneDXDocument
	if err := decodeSoftwareList(data, "--cyclonedx", &doc); err != nil {
		return nil, err
	}
	switch {
	case doc.BOMFormat == "CycloneDX":
	case doc.SchemaVersion != 0:
		return nil, &usageError{msg: "--cyclonedx input is a Trivy report: give it with --trivy"}
	default:
		return nil, &usageError{msg: "--cyclonedx input is not a CycloneDX JSON document: its bomFormat is not CycloneDX"}
	}
	packages := []softwarePackage{}
	var add func([]cycloneDXComponent)
	add = func(components []cycloneDXComponent) {
		for _, c := range components {
			if c.Purl != "" || c.isPackage() {
				packages = append(packages, softwarePackage{name: c.Name, version: c.Version, purl: c.Purl})
			}
			add(c.Components)
		}
	}
	if doc.Metadata.Component != nil {
		add([]cycloneDXComponent{*doc.Metadata.Component})
	}
	add(doc.Components)
	return packages, nil
}

// isPackage reports whether a component without a package URL is still software
// that the watchlist will miss. Scanners also write components for the operating
// system, the image, and each lock file, which is an application without a version.
func (c cycloneDXComponent) isPackage() bool {
	return c.Type == "library" || c.Type == "framework" || c.Type == "application" && c.Version != ""
}

// decodeSoftwareList decodes one JSON document. Members that v does not name are
// ignored, because both formats gain members between versions.
func decodeSoftwareList(data []byte, flag string, v any) error {
	if err := checkUTF8(data); err != nil {
		return err
	}
	if err := jsonv2.Unmarshal(withoutByteOrderMark(data), v); err != nil {
		return &usageError{msg: flag + " input is not the JSON document it should be: " + err.Error()}
	}
	return nil
}

// leftOutPackages are the packages of an input that cannot be watchlist items.
type leftOutPackages struct {
	byType   map[string]int // the package URL's type takes no version
	unusable []string       // the package URL names no public package at a version
	noPurl   []string
}

// packageItems turns packages into watchlist items, each package once in the
// order first seen, with what is left out.
func packageItems(packages []softwarePackage) ([]gen.CreateWatchlistItemBody, leftOutPackages) {
	items := []gen.CreateWatchlistItemBody{}
	left := leftOutPackages{byType: map[string]int{}}
	seenInput, seenItem := map[softwarePackage]bool{}, map[string]bool{}
	for _, p := range packages {
		key := softwarePackage{purl: p.purl}
		if p.purl == "" {
			key = p
		}
		if seenInput[key] {
			continue
		}
		seenInput[key] = true
		if p.purl == "" {
			left.noPurl = append(left.noPurl, p.name)
			continue
		}
		if parsed, err := packageurl.FromString(p.purl); err == nil && !ecosystem.PurlTypeTakesItemVersion(parsed.Type) {
			left.byType[parsed.Type]++
			continue
		}
		item, ok := packageItem(p.purl)
		if !ok {
			left.unusable = append(left.unusable, withoutQualifiers(p.purl))
			continue
		}
		if label := itemLabel(item); !seenItem[label] {
			seenItem[label] = true
			items = append(items, item)
		}
	}
	return items, left
}

// packageItem is the watchlist item of a package URL, as the server stores it, and
// whether the server takes it.
func packageItem(purl string) (gen.CreateWatchlistItemBody, bool) {
	c, err := ecosystem.FromRequestPurl(purl)
	if err != nil {
		return gen.CreateWatchlistItemBody{}, false
	}
	item, refusal := watchlistitem.Validate(gen.CreateWatchlistItemBody{ItemType: gen.CreateWatchlistItemBodyItemTypePackage,
		Ecosystem: &c.Ecosystem, PackageName: &c.Name, Version: &c.Version})
	return item, refusal == nil
}

// withoutQualifiers cuts a package URL's qualifiers and subpath: a repository or
// download address among them can hold credentials.
func withoutQualifiers(purl string) string {
	if i := strings.IndexAny(purl, "?#"); i >= 0 {
		return purl[:i+1] + "…"
	}
	return purl
}

// report writes one note for each reason packages are left out.
func (l leftOutPackages) report(w *bytes.Buffer) {
	note := func(n int, reason, detail string) {
		if n == 0 {
			return
		}
		subject := fmt.Sprintf("%d packages are", n)
		if n == 1 {
			subject = "1 package is"
		}
		fmt.Fprintf(w, "cvert: note: %s left out, because %s: %s\n", subject, reason, detail)
	}
	types := slices.SortedFunc(maps.Keys(l.byType), func(a, b string) int {
		return cmp.Or(l.byType[b]-l.byType[a], strings.Compare(a, b))
	})
	total, counts := 0, []string{}
	for _, t := range types {
		total += l.byType[t]
		counts = append(counts, fmt.Sprintf("%s (%d)", shortText(t), l.byType[t]))
	}
	note(total, "a watchlist takes no version for this type yet", cutList(counts))
	note(len(l.unusable), "the package URL names no public package at a version", quotedNames(l.unusable))
	note(len(l.noPurl), "the input gives no package URL", quotedNames(l.noPurl))
}

func quotedNames(names []string) string {
	quoted := make([]string, len(names))
	for i, n := range names {
		quoted[i] = fmt.Sprintf("%q", shortText(n))
	}
	return cutList(quoted)
}

// cutList joins the first maxNamedPackages entries and says how many others there are.
func cutList(entries []string) string {
	if len(entries) <= maxNamedPackages {
		return strings.Join(entries, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(entries[:maxNamedPackages], ", "), len(entries)-maxNamedPackages)
}

func shortText(s string) string {
	if r := []rune(s); len(r) > maxNamedPackageLen {
		return string(r[:maxNamedPackageLen]) + "…"
	}
	return s
}
