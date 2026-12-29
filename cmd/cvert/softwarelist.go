// ABOUTME: Reads the packages of a Trivy JSON report or a CycloneDX JSON document as watchlist items with versions.
// ABOUTME: A report that does not list every package is refused, and packages that cannot be items are counted and named.
package main

import (
	"cmp"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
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

// softwareList is what an input lists. declaredIncomplete is true when the input
// itself says that packages are missing from it.
type softwareList struct {
	packages           []softwarePackage
	declaredIncomplete bool
}

// inputList is a JSON array of objects that refuses null, for itself and for an
// entry: either would stand for packages that are missing from the input.
type inputList[T any] []T

func (l *inputList[T]) UnmarshalJSON(data []byte) error {
	var entries *[]*T
	if err := jsonv2.Unmarshal(data, &entries); err != nil {
		return err
	}
	if entries == nil {
		return errors.New("null in place of a list")
	}
	*l = make(inputList[T], 0, len(*entries))
	for _, e := range *entries {
		if e == nil {
			return errors.New("null in place of a list entry")
		}
		*l = append(*l, *e)
	}
	return nil
}

// trivySchemaVersion is the version of Trivy's report format that parseTrivyReport reads.
const trivySchemaVersion = 2

// trivyReport is the part of a Trivy JSON report that names packages. BOMFormat is
// a CycloneDX document's, read to recognise one.
type trivyReport struct {
	SchemaVersion int                    `json:"SchemaVersion"`
	BOMFormat     string                 `json:"bomFormat"`
	Results       inputList[trivyResult] `json:"Results"`
}

type trivyResult struct {
	Target           string                  `json:"Target"`
	Class            string                  `json:"Class"`
	Packages         inputList[trivyPackage] `json:"Packages"`
	Vulnerabilities  []struct{}              `json:"Vulnerabilities"`
	ModifiedFindings []struct {
		Type string `json:"Type"`
	} `json:"ExperimentalModifiedFindings"`
}

type trivyPackage struct {
	Name       string `json:"Name"`
	Version    string `json:"Version"`
	Identifier struct {
		PURL string `json:"PURL"`
	} `json:"Identifier"`
}

// withoutPackageList reports whether the result shows that packages were scanned and
// lists none. Trivy writes a language target only when it has packages. A target of the
// operating system can be empty, so only a vulnerability shows that its list is missing.
func (r *trivyResult) withoutPackageList() bool {
	if len(r.Packages) > 0 {
		return false
	}
	vulnerable := len(r.Vulnerabilities) > 0
	for _, f := range r.ModifiedFindings {
		vulnerable = vulnerable || f.Type == "vulnerability"
	}
	return vulnerable || r.Class == "lang-pkgs"
}

// parseTrivyReport returns the packages of a Trivy JSON report. Without
// --list-all-pkgs a report holds only the packages with a known vulnerability,
// and a replacement with those would remove every other one, so a report without
// the packages of a target is refused, and so is one that scanned an operating
// system and lists no package at all.
func parseTrivyReport(data []byte) (softwareList, error) {
	var report trivyReport
	if err := decodeSoftwareList(data, "--trivy", &report); err != nil {
		return softwareList{}, err
	}
	switch {
	case report.BOMFormat != "":
		return softwareList{}, &usageError{msg: "--trivy input is a CycloneDX document: give it with --cyclonedx"}
	case report.SchemaVersion != trivySchemaVersion:
		return softwareList{}, &usageError{msg: fmt.Sprintf("--trivy input is not a Trivy JSON report with SchemaVersion %d, such as trivy image --format json --list-all-pkgs writes", trivySchemaVersion)}
	}
	var list softwareList
	scanned := false
	for _, r := range report.Results {
		if r.withoutPackageList() {
			return softwareList{}, incompleteTrivyReport()
		}
		scanned = scanned || r.Class == "os-pkgs"
		for _, p := range r.Packages {
			list.packages = append(list.packages, softwarePackage{name: p.Name, version: p.Version, purl: p.Identifier.PURL})
		}
	}
	if scanned && len(list.packages) == 0 {
		return softwareList{}, incompleteTrivyReport()
	}
	return list, nil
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
	Components   inputList[cycloneDXComponent] `json:"components"`
	Compositions []struct {
		Aggregate string `json:"aggregate"`
	} `json:"compositions"`
}

type cycloneDXComponent struct {
	Type       string                        `json:"type"`
	Group      string                        `json:"group"`
	Name       string                        `json:"name"`
	Version    string                        `json:"version"`
	Purl       string                        `json:"purl"`
	Components inputList[cycloneDXComponent] `json:"components"`
}

// parseCycloneDX returns the packages of a CycloneDX JSON document: its
// components, the components inside them, and the component it describes.
func parseCycloneDX(data []byte) (softwareList, error) {
	var doc cycloneDXDocument
	if err := decodeSoftwareList(data, "--cyclonedx", &doc); err != nil {
		return softwareList{}, err
	}
	switch {
	case doc.BOMFormat == "CycloneDX":
	case doc.SchemaVersion != 0:
		return softwareList{}, &usageError{msg: "--cyclonedx input is a Trivy report: give it with --trivy"}
	default:
		return softwareList{}, &usageError{msg: "--cyclonedx input is not a CycloneDX JSON document: its bomFormat is not CycloneDX"}
	}
	if doc.Components == nil {
		return softwareList{}, &usageError{msg: "--cyclonedx input has no components list"}
	}
	var list softwareList
	var add func([]cycloneDXComponent) error
	add = func(components []cycloneDXComponent) error {
		for _, c := range components {
			if c.Type == "" {
				return &usageError{msg: "--cyclonedx input has a component without a type"}
			}
			if c.isPackage() {
				list.packages = append(list.packages, softwarePackage{name: strings.TrimPrefix(c.Group+"/"+c.Name, "/"), version: c.Version, purl: c.Purl})
			}
			if err := add(c.Components); err != nil {
				return err
			}
		}
		return nil
	}
	if doc.Metadata.Component != nil {
		if err := add([]cycloneDXComponent{*doc.Metadata.Component}); err != nil {
			return softwareList{}, err
		}
	}
	if err := add(doc.Components); err != nil {
		return softwareList{}, err
	}
	for _, c := range doc.Compositions {
		list.declaredIncomplete = list.declaredIncomplete || strings.HasPrefix(c.Aggregate, "incomplete")
	}
	return list, nil
}

// isPackage reports whether a component is software that belongs on the watchlist,
// with or without a package URL. Scanners also write components for the operating
// system, the image, and each lock file, which is an application without a version.
func (c cycloneDXComponent) isPackage() bool {
	switch c.Type {
	case "container", "operating-system":
		return false
	case "library", "framework":
		return true
	}
	return c.Purl != "" || c.Type == "application" && c.Version != ""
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
	unusable []string       // the package URL has no version, or a part a watchlist does not take
	noPurl   []string
}

// packageItems turns packages into watchlist items, each package once in the
// order first seen, with what is left out.
func packageItems(packages []softwarePackage) ([]gen.CreateWatchlistItemBody, leftOutPackages) {
	items := []gen.CreateWatchlistItemBody{}
	left := leftOutPackages{byType: map[string]int{}}
	seenInput, seenItem := map[softwarePackage]bool{}, map[ecosystem.PurlComponent]bool{}
	for _, p := range packages {
		if seenInput[p] {
			continue
		}
		seenInput[p] = true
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
			left.unusable = append(left.unusable, p.purl)
			continue
		}
		if id := (ecosystem.PurlComponent{Ecosystem: *item.Ecosystem, Name: *item.PackageName, Version: *item.Version}); !seenItem[id] {
			seenItem[id] = true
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

// packageNote is how a note names a package by text of the input: without a URL's
// host and what follows, and without a package URL's qualifiers, because both can hold
// credentials, and cut to maxNamedPackageLen. Text that holds the API key is not shown
// at all: after a cut, the check of the whole output would no longer find the key.
func (inv *invocation) packageNote(text string) string {
	if inv.holdsSecret([]byte(text)) {
		return "(not shown: it holds the API key)"
	}
	for _, mark := range []string{"?", "#", "//"} {
		if before, _, found := strings.Cut(text, mark); found {
			text = before + mark + "…"
		}
	}
	if r := []rune(text); len(r) > maxNamedPackageLen {
		text = string(r[:maxNamedPackageLen]) + "…"
	}
	return text
}

// noteLeftOut writes one note for each reason packages are left out.
func (inv *invocation) noteLeftOut(l leftOutPackages) {
	note := func(n int, reason, detail string) {
		if n == 0 {
			return
		}
		subject := fmt.Sprintf("%d packages are", n)
		if n == 1 {
			subject = "1 package is"
		}
		fmt.Fprintf(&inv.stderr, "cvert: note: %s left out, because %s: %s\n", subject, reason, detail)
	}
	types := slices.SortedFunc(maps.Keys(l.byType), func(a, b string) int {
		return cmp.Or(l.byType[b]-l.byType[a], strings.Compare(a, b))
	})
	total, counts := 0, []string{}
	for _, t := range types {
		total += l.byType[t]
		counts = append(counts, fmt.Sprintf("%s (%d)", inv.packageNote(t), l.byType[t]))
	}
	note(total, "a watchlist takes no version for this type yet", cutList(counts))
	note(len(l.unusable), "the package URL has no version, or a part that a watchlist does not take", inv.packageNotes(l.unusable))
	note(len(l.noPurl), "the input gives no package URL", inv.packageNotes(l.noPurl))
}

func (inv *invocation) packageNotes(names []string) string {
	notes := make([]string, len(names))
	for i, n := range names {
		notes[i] = strconv.Quote(inv.packageNote(n))
	}
	return cutList(notes)
}

// cutList joins the first maxNamedPackages entries and says how many others there are.
func cutList(entries []string) string {
	if len(entries) <= maxNamedPackages {
		return strings.Join(entries, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(entries[:maxNamedPackages], ", "), len(entries)-maxNamedPackages)
}
