// ABOUTME: Local validation of watchlist items as the server validates them, and the replacement inputs: CVE ID lines,
// ABOUTME: and the replace endpoint's own body decoded strictly, so that what is sent is exactly what the input holds.
package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/scarson/cvert-ops/internal/apiclient/gen"
	"github.com/scarson/cvert-ops/internal/apiclient/watchlistitem"
	"github.com/scarson/cvert-ops/internal/ecosystem"
)

// The server's limits on a whole-list replacement (internal/api/watchlists.go).
const (
	maxReplaceItems     = 10000
	maxReplaceBodyBytes = 1 << 20
)

// validateItem checks one item as the server does (watchlistitem.Validate) and
// returns the item to send: a CVE ID in upper case, a CPE in lower case, an empty
// namespace as none. where names the item in a message.
func validateItem(item gen.CreateWatchlistItemBody, where string) (gen.CreateWatchlistItemBody, error) {
	out, refusal := watchlistitem.Validate(item)
	if refusal != nil {
		return gen.CreateWatchlistItemBody{}, &usageError{msg: where + ": " + itemRefusalMessage(item, refusal)}
	}
	return out, nil
}

// itemRefusalMessage words a refusal of item for the command line, naming the
// rejected value where that helps the person who typed it.
func itemRefusalMessage(item gen.CreateWatchlistItemBody, r *watchlistitem.Refusal) string {
	switch r.Reason {
	case watchlistitem.ReasonUnknownType:
		return fmt.Sprintf("item_type must be package, cpe or cve, not %q", item.ItemType)
	case watchlistitem.ReasonForeignField:
		return fmt.Sprintf("%s does not apply to %s items", r.Field, item.ItemType)
	case watchlistitem.ReasonMissingField:
		switch item.ItemType {
		case gen.CreateWatchlistItemBodyItemTypePackage:
			return "a package needs an ecosystem and a package_name, or a purl"
		case gen.CreateWatchlistItemBodyItemTypeCpe:
			return "a CPE must start with " + watchlistitem.CPEPrefix
		default:
			return "a CVE item needs a cve_id"
		}
	case watchlistitem.ReasonInvalidEcosystem:
		return fmt.Sprintf("%q is not an ecosystem name; valid names, compared exactly: %s", deref(item.Ecosystem), strings.Join(ecosystem.Names(), ", "))
	case watchlistitem.ReasonEcosystemNotImported:
		return ecosystem.Refusal(deref(item.Ecosystem))
	case watchlistitem.ReasonCPEPrefix:
		return "a CPE must start with " + watchlistitem.CPEPrefix
	case watchlistitem.ReasonInvalidText:
		switch r.Field {
		case "package_name":
			return fmt.Sprintf("package_name must be 1 to %d characters, without control characters if the item has a version", watchlistitem.MaxPackageNameLen)
		case "namespace":
			return fmt.Sprintf("namespace must be at most %d characters", watchlistitem.MaxNamespaceLen)
		case "version":
			return fmt.Sprintf("version must be 1 to %d characters, without control characters", watchlistitem.MaxVersionLen)
		case "purl":
			return fmt.Sprintf("purl must be at most %d characters, without control characters", watchlistitem.MaxPurlLen)
		default:
			return fmt.Sprintf("a CPE must be at most %d characters", watchlistitem.MaxCPELen)
		}
	case watchlistitem.ReasonSurroundingSpace:
		value := item.PackageName
		switch r.Field {
		case "namespace":
			value = item.Namespace
		case "cpe_normalized":
			value = item.CpeNormalized
		case "version":
			value = item.Version
		}
		return fmt.Sprintf("%s %q must not start or end with white space", r.Field, deref(value))
	case watchlistitem.ReasonVersionUnsupported:
		return "a version is not supported for this package's ecosystem yet: leave it out to match every version"
	case watchlistitem.ReasonInvalidPurl:
		return fmt.Sprintf("%q is not a package URL with a version that the server takes, such as pkg:npm/lodash@4.17.21", deref(item.Purl))
	case watchlistitem.ReasonBesidePurl:
		return r.Field + " does not apply beside purl, which gives the package and its version"
	default:
		return fmt.Sprintf("%q is not a CVE ID such as CVE-2024-3094 of at most %d characters", deref(item.CveId), watchlistitem.MaxCVEIDLen)
	}
}

// itemLabel names an item in a message, by its type and value.
func itemLabel(item gen.CreateWatchlistItemBody) string {
	switch item.ItemType {
	case gen.CreateWatchlistItemBodyItemTypePackage:
		if item.Purl != nil {
			return "package " + *item.Purl
		}
		return "package " + packageLabel(item.Ecosystem, item.PackageName, item.Version)
	case gen.CreateWatchlistItemBodyItemTypeCpe:
		return "cpe " + deref(item.CpeNormalized)
	default:
		return "cve " + deref(item.CveId)
	}
}

// packageLabel is a package item in one string: ecosystem/name, and @version when it has one.
func packageLabel(eco, name, version *string) string {
	label := deref(eco) + "/" + deref(name)
	if version != nil {
		label += "@" + *version
	}
	return label
}

// parseCVELines reads one CVE ID per line: each trimmed and upper-cased,
// blank lines and one byte order mark at the start skipped, duplicates kept
// once in the order first seen. Any other line refuses the whole input, and so
// does an input that is not UTF-8.
func parseCVELines(data []byte) ([]string, error) {
	if err := checkUTF8(data); err != nil {
		return nil, err
	}
	data = withoutByteOrderMark(data)
	ids := []string{}
	seen := map[string]bool{}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64<<10), len(data)+1)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		id, ok := watchlistitem.NormalizeCVEID(line)
		if !ok {
			return nil, &usageError{msg: fmt.Sprintf("--cves input line %d is not a CVE ID such as CVE-2024-3094 of at most %d characters", n, watchlistitem.MaxCVEIDLen)}
		}
		if !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, &usageError{msg: "read the --cves input: " + err.Error()}
	}
	if len(ids) > maxReplaceItems {
		return nil, &usageError{msg: fmt.Sprintf("--cves input holds %d distinct CVE IDs; one replacement takes at most %d", len(ids), maxReplaceItems)}
	}
	if size := encodedLen(gen.ReplaceWatchlistCVEItemsBody{CveIds: ids}); size > maxReplaceBodyBytes {
		return nil, &usageError{msg: fmt.Sprintf("--cves input encodes to %d bytes; one replacement takes at most %d", size, maxReplaceBodyBytes)}
	}
	return ids, nil
}

// replaceFile is the whole-list replace endpoint's body. The top-level
// $schema, which the server ignores whatever its value, is read and dropped.
type replaceFile struct {
	Schema jsontext.Value `json:"$schema,omitzero"`
	Items  *[]*fileItem   `json:"items"`
}

// fileItem is one item of a --file body, with the request schema's members.
type fileItem struct {
	ItemType      string  `json:"item_type"`
	Ecosystem     *string `json:"ecosystem"`
	PackageName   *string `json:"package_name"`
	Namespace     *string `json:"namespace"`
	CpeNormalized *string `json:"cpe_normalized"`
	CveID         *string `json:"cve_id"`
	Version       *string `json:"version"`
	Purl          *string `json:"purl"`
}

// parseItemsFile reads a whole-list replacement with the strict decoding the
// server uses: one object, member names matched exactly, no repeated or
// unknown member, no trailing data, valid UTF-8, and no unpaired surrogate
// escape, which a decoder would turn into a replacement character. Each item
// is then validated as the server validates it; a null optional field is
// absent.
func parseItemsFile(data []byte) ([]gen.CreateWatchlistItemBody, error) {
	if err := checkUTF8(data); err != nil {
		return nil, err
	}
	if off, ok := unpairedSurrogate(data); ok {
		return nil, &usageError{msg: fmt.Sprintf("--file input, at byte offset %d: an unpaired surrogate escape, which names no character", off)}
	}
	var file replaceFile
	if err := jsonv2.Unmarshal(data, &file, jsonv2.RejectUnknownMembers(true)); err != nil {
		return nil, &usageError{msg: "--file input is not the replace body {\"items\": [...]}: " + err.Error()}
	}
	if file.Items == nil {
		return nil, &usageError{msg: "--file input has no items list: give {\"items\": []} with --allow-empty to clear the watchlist"}
	}
	items := make([]gen.CreateWatchlistItemBody, 0, len(*file.Items))
	for i, f := range *file.Items {
		where := fmt.Sprintf("--file items[%d]", i)
		if f == nil {
			return nil, &usageError{msg: where + " is null, not an item"}
		}
		item, err := validateItem(gen.CreateWatchlistItemBody{ItemType: gen.CreateWatchlistItemBodyItemType(f.ItemType), Ecosystem: f.Ecosystem,
			PackageName: f.PackageName, Namespace: f.Namespace, CpeNormalized: f.CpeNormalized, CveId: f.CveID,
			Version: f.Version, Purl: f.Purl}, where)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, checkReplaceSize("--file", items)
}

// checkReplaceSize refuses more items than one whole-list replacement takes. flag names their input.
func checkReplaceSize(flag string, items []gen.CreateWatchlistItemBody) error {
	if len(items) > maxReplaceItems {
		return &usageError{msg: fmt.Sprintf("%s input holds %d items; one replacement takes at most %d", flag, len(items), maxReplaceItems)}
	}
	if size := encodedLen(gen.ReplaceWatchlistItemsBody{Items: items}); size > maxReplaceBodyBytes {
		return &usageError{msg: fmt.Sprintf("%s input encodes to %d bytes; one replacement takes at most %d", flag, size, maxReplaceBodyBytes)}
	}
	return nil
}

// encodedLen is the length of v encoded as the client encodes a request body.
func encodedLen(v any) int {
	b, err := json.Marshal(v)
	if err != nil {
		return 0
	}
	return len(b)
}

// unpairedSurrogate returns the byte offset of the first \u escape inside a
// JSON string that is half of a surrogate pair without its other half.
func unpairedSurrogate(data []byte) (int, bool) {
	hex4 := func(at int) (uint64, bool) {
		if at+4 > len(data) {
			return 0, false
		}
		v, err := strconv.ParseUint(string(data[at:at+4]), 16, 16)
		return v, err == nil
	}
	isHigh := func(v uint64) bool { return v >= 0xD800 && v <= 0xDBFF }
	isLow := func(v uint64) bool { return v >= 0xDC00 && v <= 0xDFFF }
	inString := false
	for i := 0; i < len(data); i++ {
		switch {
		case !inString:
			inString = data[i] == '"'
		case data[i] == '"':
			inString = false
		case data[i] == '\\' && i+1 < len(data) && data[i+1] == 'u':
			v, ok := hex4(i + 2)
			switch {
			case ok && isHigh(v):
				low, lowOK := hex4(i + 8)
				if i+7 < len(data) && data[i+6] == '\\' && data[i+7] == 'u' && lowOK && isLow(low) {
					i += 11
					continue
				}
				return i, true
			case ok && isLow(v):
				return i, true
			}
			i += 5
		case data[i] == '\\':
			i++
		}
	}
	return 0, false
}

// errNoItems is the refusal of an add with nothing to add.
var errNoItems = errors.New("give at least one --cve, --package, --purl or --cpe")
