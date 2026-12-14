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
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/scarson/cvert-ops/internal/apiclient/gen"
	"github.com/scarson/cvert-ops/internal/ecosystem"
)

// The server's limits on watchlist items (internal/api/watchlists.go).
const (
	maxReplaceItems     = 10000
	maxReplaceBodyBytes = 1 << 20
	maxPackageNameLen   = 255
	maxNamespaceLen     = 255
	maxCPELen           = 512
	maxCVEIDLen         = 32
)

// cveIDPattern is the server's form of a CVE ID, compared in upper case.
var cveIDPattern = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)

// normalizeCVEID returns id in upper case, and whether that is a CVE ID
// within the server's length limit.
func normalizeCVEID(id string) (string, bool) {
	upper := strings.ToUpper(id)
	return upper, len(upper) <= maxCVEIDLen && cveIDPattern.MatchString(upper)
}

// validItemText reports whether s can be stored in a watchlist item field:
// valid UTF-8, not blank, at most maxLen characters, and without a NUL. A
// string that is not valid UTF-8 would be encoded with each invalid byte
// replaced, and the server would store another value than the one given.
func validItemText(s string, maxLen int) bool {
	return utf8.ValidString(s) && strings.TrimSpace(s) != "" && utf8.RuneCountInString(s) <= maxLen && !strings.ContainsRune(s, 0)
}

// validateItem checks one item as the server does and returns the item to
// send: a CVE ID in upper case, an empty namespace as none. A field of
// another item type is refused, as the server refuses it. where names the
// item in a message.
func validateItem(item gen.CreateWatchlistItemBody, where string) (gen.CreateWatchlistItemBody, error) {
	refuse := func(format string, args ...any) (gen.CreateWatchlistItemBody, error) {
		return gen.CreateWatchlistItemBody{}, &usageError{msg: where + ": " + fmt.Sprintf(format, args...)}
	}
	foreign := []struct {
		name     string
		sent     bool
		itemType gen.CreateWatchlistItemBodyItemType
	}{
		{"ecosystem", item.Ecosystem != nil, gen.CreateWatchlistItemBodyItemTypePackage},
		{"package_name", item.PackageName != nil, gen.CreateWatchlistItemBodyItemTypePackage},
		{"namespace", item.Namespace != nil, gen.CreateWatchlistItemBodyItemTypePackage},
		{"cpe_normalized", item.CpeNormalized != nil, gen.CreateWatchlistItemBodyItemTypeCpe},
		{"cve_id", item.CveId != nil, gen.CreateWatchlistItemBodyItemTypeCve},
	}
	if !item.ItemType.Valid() {
		return refuse("item_type must be package, cpe or cve, not %q", item.ItemType)
	}
	for _, f := range foreign {
		if f.sent && f.itemType != item.ItemType {
			return refuse("%s does not apply to %s items", f.name, item.ItemType)
		}
	}
	switch item.ItemType {
	case gen.CreateWatchlistItemBodyItemTypePackage:
		if item.Ecosystem == nil || item.PackageName == nil {
			return refuse("a package needs an ecosystem and a package_name")
		}
		if !utf8.ValidString(*item.Ecosystem) || !ecosystem.Valid(*item.Ecosystem) {
			return refuse("%q is not an ecosystem name; valid names, compared exactly: %s", *item.Ecosystem, strings.Join(ecosystem.Names(), ", "))
		}
		if !validItemText(*item.PackageName, maxPackageNameLen) {
			return refuse("package_name must be 1 to %d characters", maxPackageNameLen)
		}
		out := gen.CreateWatchlistItemBody{ItemType: item.ItemType, Ecosystem: item.Ecosystem, PackageName: item.PackageName}
		if item.Namespace != nil && *item.Namespace != "" {
			if !validItemText(*item.Namespace, maxNamespaceLen) {
				return refuse("namespace must be at most %d characters", maxNamespaceLen)
			}
			out.Namespace = item.Namespace
		}
		return out, nil
	case gen.CreateWatchlistItemBodyItemTypeCpe:
		if item.CpeNormalized == nil || !strings.HasPrefix(*item.CpeNormalized, "cpe:2.3:") {
			return refuse("a CPE must start with cpe:2.3:")
		}
		if !validItemText(*item.CpeNormalized, maxCPELen) {
			return refuse("a CPE must be at most %d characters", maxCPELen)
		}
		return gen.CreateWatchlistItemBody{ItemType: item.ItemType, CpeNormalized: item.CpeNormalized}, nil
	default:
		if item.CveId == nil {
			return refuse("a CVE item needs a cve_id")
		}
		id, ok := normalizeCVEID(*item.CveId)
		if !ok {
			return refuse("%q is not a CVE ID such as CVE-2024-3094 of at most %d characters", *item.CveId, maxCVEIDLen)
		}
		return gen.CreateWatchlistItemBody{ItemType: item.ItemType, CveId: &id}, nil
	}
}

// itemLabel names an item in a message, by its type and value.
func itemLabel(item gen.CreateWatchlistItemBody) string {
	switch item.ItemType {
	case gen.CreateWatchlistItemBodyItemTypePackage:
		return "package " + deref(item.Ecosystem) + "/" + deref(item.PackageName)
	case gen.CreateWatchlistItemBodyItemTypeCpe:
		return "cpe " + deref(item.CpeNormalized)
	default:
		return "cve " + deref(item.CveId)
	}
}

// parseCVELines reads one CVE ID per line: each trimmed and upper-cased,
// blank lines skipped, duplicates kept once in the order first seen. Any
// other line refuses the whole input.
func parseCVELines(data []byte) ([]string, error) {
	ids := []string{}
	seen := map[string]bool{}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64<<10), len(data)+1)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		id, ok := normalizeCVEID(line)
		if !ok {
			return nil, &usageError{msg: fmt.Sprintf("--cves input line %d is not a CVE ID such as CVE-2024-3094 of at most %d characters", n, maxCVEIDLen)}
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
			PackageName: f.PackageName, Namespace: f.Namespace, CpeNormalized: f.CpeNormalized, CveId: f.CveID}, where)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	if len(items) > maxReplaceItems {
		return nil, &usageError{msg: fmt.Sprintf("--file input holds %d items; one replacement takes at most %d", len(items), maxReplaceItems)}
	}
	if size := encodedLen(gen.ReplaceWatchlistItemsBody{Items: items}); size > maxReplaceBodyBytes {
		return nil, &usageError{msg: fmt.Sprintf("--file input encodes to %d bytes; one replacement takes at most %d", size, maxReplaceBodyBytes)}
	}
	return items, nil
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
var errNoItems = errors.New("give at least one --cve, --package or --cpe")
