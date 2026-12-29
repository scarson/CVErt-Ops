// ABOUTME: Reads the packages of a Trivy JSON report or a CycloneDX JSON document, as watchlist items or check items.
// ABOUTME: A report that does not list every package is refused, and packages that cannot be items are counted and named.
package main

import (
	"cmp"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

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
	trivy               trivyDetails
}

// trivyDetails are what a Trivy report alone says about a package: its ID there, the
// source package a distribution built it from, and whether it is a system package other
// than the distribution's standard build, such as a third party's.
type trivyDetails struct {
	id, sourceName, sourceVersion string
	thirdParty                    bool
}

// softwareList is what an input lists. declaredIncomplete is true when the input
// itself says that packages are missing from it.
type softwareList struct {
	packages           []softwarePackage
	declaredIncomplete bool
	// emptySystem is true when a Trivy report has an operating system target without
	// packages: the system has no package database, or its list is missing.
	emptySystem bool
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
	Metadata      struct {
		OS struct {
			// Supplier names a vendor that rebuilt the system's packages, with fixes and
			// version numbers of its own.
			Supplier string `json:"Supplier"`
		} `json:"OS"`
	} `json:"Metadata"`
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
	ID         string `json:"ID"`
	Name       string `json:"Name"`
	Version    string `json:"Version"`
	Release    string `json:"Release"`
	Identifier struct {
		PURL string `json:"PURL"`
	} `json:"Identifier"`
	SrcName    string `json:"SrcName"`
	SrcVersion string `json:"SrcVersion"`
	SrcRelease string `json:"SrcRelease"`
	SrcEpoch   int    `json:"SrcEpoch"`
	Repository struct {
		Class string `json:"Class"`
	} `json:"Repository"`
}

// details returns p's trivyDetails. system says whether p is a package of the operating
// system, and supplier who rebuilt that system's packages, if anyone.
func (p trivyPackage) details(system bool, supplier string) trivyDetails {
	d := trivyDetails{id: p.ID, thirdParty: system && (supplier != "" || p.Repository.Class == "third-party" || p.separateBuild())}
	if p.SrcName == "" || p.SrcVersion == "" {
		return d
	}
	d.sourceName, d.sourceVersion = p.SrcName, p.SrcVersion
	if p.SrcEpoch != 0 {
		d.sourceVersion = strconv.Itoa(p.SrcEpoch) + ":" + d.sourceVersion
	}
	if p.SrcRelease != "" {
		d.sourceVersion += "-" + p.SrcRelease
	}
	return d
}

// separateBuild reports whether the package itself is marked as a build with fixes of its
// own, by the version (ecosystem.IsSeparateBuild) or by the name a vendor gives it.
func (p trivyPackage) separateBuild() bool {
	// A package URL that names no release gives no ecosystem, and the server answers it as invalid.
	c, _ := ecosystem.FromPurl(p.Identifier.PURL)
	for _, version := range []string{c.Version, p.Version + "-" + p.Release, p.SrcVersion + "-" + p.SrcRelease} {
		if ecosystem.IsSeparateBuild(c.Ecosystem, version) {
			return true
		}
	}
	// Some of Ubuntu's FIPS kernels name FIPS only in the source package: linux-fips, linux-aws-fips.
	if strings.HasPrefix(c.Ecosystem, "Ubuntu:") && strings.HasSuffix(p.SrcName, "-fips") {
		return true
	}
	for _, vendor := range []string{"seal-", "rootio-"} {
		if strings.HasPrefix(p.Name, vendor) || strings.HasPrefix(p.SrcName, vendor) {
			return true
		}
	}
	return false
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
// --list-all-pkgs a report holds only the packages with a known vulnerability, so a
// report without the packages of a target is refused, and so is one that scanned an
// operating system and lists no package at all. flag names the input in a message.
func parseTrivyReport(data []byte, flag string) (softwareList, error) {
	incomplete := &usageError{msg: flag + " input does not list every package that was scanned: scan with --list-all-pkgs"}
	var report trivyReport
	if err := decodeSoftwareList(data, flag, &report); err != nil {
		return softwareList{}, err
	}
	switch {
	case report.BOMFormat != "":
		return softwareList{}, &usageError{msg: flag + " input is a CycloneDX document, not a Trivy JSON report"}
	case report.SchemaVersion != trivySchemaVersion:
		return softwareList{}, &usageError{msg: fmt.Sprintf("%s input is not a Trivy JSON report with SchemaVersion %d, such as trivy image --format json --list-all-pkgs writes", flag, trivySchemaVersion)}
	}
	var list softwareList
	scanned := false
	for _, r := range report.Results {
		if r.withoutPackageList() {
			return softwareList{}, incomplete
		}
		system := r.Class == "os-pkgs"
		scanned = scanned || system
		list.emptySystem = list.emptySystem || system && len(r.Packages) == 0
		for _, p := range r.Packages {
			list.packages = append(list.packages, softwarePackage{name: p.Name, version: p.Version, purl: p.Identifier.PURL, trivy: p.details(system, report.Metadata.OS.Supplier)})
		}
	}
	if scanned && len(list.packages) == 0 {
		return softwareList{}, incomplete
	}
	return list, nil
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

// leftOutPackages are the packages of an input that cannot be watchlist items or check items.
type leftOutPackages struct {
	byType   map[string]int // the package URL's type takes no version
	unusable []string       // the package URL has no version, or a part a watchlist does not take
	noPurl   []string
	// noRelease are the packages whose version is an address (registryPurl).
	noRelease []string
	// notDistribution are the system packages of a check that are not the distribution's
	// standard builds.
	notDistribution []string
}

// count is how many packages are left out.
func (l leftOutPackages) count() int {
	n := len(l.unusable) + len(l.noPurl) + len(l.noRelease) + len(l.notDistribution)
	for _, of := range l.byType {
		n += of
	}
	return n
}

// registryPurl returns the package URL of the release that raw installs, and whether it
// names one. An npm lock file can give, in place of a version, an alias of another
// package (npm:lodash@4.17.20) or the address the package came from. No version of a
// language's registry holds a colon, and an address can hold credentials.
func registryPurl(raw string) (string, bool) {
	purl, err := packageurl.FromString(raw)
	if err != nil || purl.Type == packageurl.TypeDebian || purl.Type == packageurl.TypeApk || purl.Type == packageurl.TypeRPM {
		return raw, true
	}
	if alias, ok := strings.CutPrefix(purl.Version, "npm:"); ok && purl.Type == packageurl.TypeNPM {
		at := strings.LastIndex(alias, "@")
		if at <= 0 {
			return "", false
		}
		slash := strings.LastIndex(alias[:at], "/")
		purl.Namespace, purl.Name, purl.Version = alias[:max(slash, 0)], alias[slash+1:at], alias[at+1:]
		raw = purl.ToString()
	}
	return raw, !strings.Contains(purl.Version, ":")
}

// packageItems turns packages into watchlist items, each package once in the
// order first seen, with what is left out.
func packageItems(packages []softwarePackage) ([]gen.CreateWatchlistItemBody, leftOutPackages) {
	items := []gen.CreateWatchlistItemBody{}
	left := leftOutPackages{byType: map[string]int{}}
	seenInput, seenItem := map[softwarePackage]bool{}, map[ecosystem.PurlComponent]bool{}
	for _, p := range packages {
		p.trivy = trivyDetails{} // says nothing about the watchlist item
		if seenInput[p] {
			continue
		}
		seenInput[p] = true
		if p.purl == "" {
			left.noPurl = append(left.noPurl, p.name)
			continue
		}
		purl, ok := registryPurl(p.purl)
		if !ok {
			left.noRelease = append(left.noRelease, p.name)
			continue
		}
		p.purl = purl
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

// maxCheckItemID is the server's limit on a check item's id, in characters.
const maxCheckItemID = 128

// checkItems turns the packages of a Trivy report into check items, each package URL
// once in the order first seen, with the first of its packages as the item's id, and
// with what is left out.
func checkItems(packages []softwarePackage) ([]gen.CheckItem, leftOutPackages) {
	items := []gen.CheckItem{}
	var left leftOutPackages
	seen := map[string]bool{}
	for _, p := range packages {
		switch {
		case p.purl == "":
			left.noPurl = append(left.noPurl, p.name)
			continue
		case p.trivy.thirdParty:
			left.notDistribution = append(left.notDistribution, p.name)
			continue
		}
		purl, ok := registryPurl(p.checkedPurl())
		if !ok {
			left.noRelease = append(left.noRelease, p.name)
			continue
		}
		if seen[purl] {
			continue
		}
		seen[purl] = true
		item := gen.CheckItem{Purl: &purl}
		// Trivy's ID of a package from a download address holds that address.
		if id := p.trivy.id; id != "" && id == withoutAddress(id) && utf8.RuneCountInString(id) <= maxCheckItemID && !strings.ContainsFunc(id, unicode.IsControl) {
			item.Id = &id
		}
		items = append(items, item)
	}
	return items, left
}

// checkedPurl is the package URL to check p by. The advisories of Debian, Ubuntu and
// Alpine name source packages, so a package of theirs is checked as its source package.
// The epoch and architecture qualifiers are the installed package's own. A package URL
// the server refuses, such as one with two epochs, stays as it is, so that the refusal
// is reported and the source package's version does not hide it.
func (p softwarePackage) checkedPurl() string {
	purl, err := packageurl.FromString(p.purl)
	if err != nil || p.trivy.sourceName == "" || purl.Type != packageurl.TypeDebian && purl.Type != packageurl.TypeApk {
		return p.purl
	}
	if _, err := ecosystem.FromPurl(p.purl); err != nil {
		return p.purl
	}
	purl.Name, purl.Version = p.trivy.sourceName, p.trivy.sourceVersion
	purl.Qualifiers = slices.DeleteFunc(purl.Qualifiers, func(q packageurl.Qualifier) bool { return q.Key == "epoch" || q.Key == "arch" })
	return purl.ToString()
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

// withoutAddress is text of the input without a URL's host and what follows, and without
// a package URL's qualifiers and subpath, because these can hold credentials. A package
// URL can hold an address percent-encoded, and such text is returned decoded.
func withoutAddress(text string) string {
	if decoded, err := url.PathUnescape(text); err == nil && (strings.ContainsAny(decoded, "?#") || strings.Contains(decoded, "//")) {
		text = decoded
	}
	for _, mark := range []string{"?", "#", "//"} {
		if before, _, found := strings.Cut(text, mark); found {
			text = before + mark + "…"
		}
	}
	return text
}

// packageNote is how a note names a package by text of the input: withoutAddress, and
// cut to maxNamedPackageLen. Text that holds the API key is not shown
// at all: after a cut, the check of the whole output would no longer find the key.
func (inv *invocation) packageNote(text string) string {
	if inv.holdsSecret([]byte(text)) {
		return "(not shown: it holds the API key)"
	}
	text = withoutAddress(text)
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
	note(len(l.notDistribution), "it is not the distribution's standard build, whose advisories do not cover it", inv.packageNotes(l.notDistribution))
	note(len(l.noRelease), "the version is an address, not a release", inv.packageNotes(l.noRelease))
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
