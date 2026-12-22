// ABOUTME: Local validation of one watchlist item as the server validates it, and of the IDs a watchlist write names.
// ABOUTME: It returns a field and a fixed reason, never the rejected value: each caller words its own message.
package watchlistitem

import (
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/apiclient/gen"
	"github.com/scarson/cvert-ops/internal/ecosystem"
)

// The server's limits on watchlist item fields (internal/api/watchlists.go).
const (
	MaxPackageNameLen = 255
	MaxNamespaceLen   = 255
	MaxCPELen         = 512
	MaxCVEIDLen       = 32
)

// CPEPrefix is how every watchlist CPE item starts, compared in lower case.
const CPEPrefix = "cpe:2.3:"

// cveIDPattern is the server's form of a CVE ID, compared in upper case.
var cveIDPattern = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)

// Reason is why an item was refused. Its values are stable.
type Reason string

// The reasons Validate gives.
const (
	// ReasonUnknownType: item_type is not package, cpe or cve.
	ReasonUnknownType Reason = "unknown_item_type"
	// ReasonForeignField: a field of another item type is present, even empty.
	ReasonForeignField Reason = "field_of_another_type"
	// ReasonMissingField: a field the item's type needs is absent.
	ReasonMissingField Reason = "missing_field"
	// ReasonInvalidEcosystem: the ecosystem is not an OSV ecosystem name.
	ReasonInvalidEcosystem Reason = "invalid_ecosystem"
	// ReasonInvalidText: the text is not valid UTF-8, is blank, holds a NUL, or is too long.
	ReasonInvalidText Reason = "invalid_text"
	// ReasonCPEPrefix: the CPE does not start with cpe:2.3:.
	ReasonCPEPrefix Reason = "invalid_cpe_prefix"
	// ReasonInvalidCVEID: the CVE ID is not CVE-YYYY-NNNN... of at most MaxCVEIDLen characters.
	ReasonInvalidCVEID Reason = "invalid_cve_id"
)

// Refusal names the field an item was refused at, and why.
type Refusal struct {
	Field  string
	Reason Reason
}

// NormalizeCVEID returns id in upper case, and whether that is a CVE ID within
// the server's length limit.
func NormalizeCVEID(id string) (string, bool) {
	upper := strings.ToUpper(id)
	return upper, len(upper) <= MaxCVEIDLen && cveIDPattern.MatchString(upper)
}

// ValidText reports whether s can be stored in a watchlist item field: valid
// UTF-8, not blank, at most maxLen characters, and without a NUL. A string that
// is not valid UTF-8 would be encoded with each invalid byte replaced, and the
// server would store another value than the one given.
func ValidText(s string, maxLen int) bool {
	return utf8.ValidString(s) && strings.TrimSpace(s) != "" && utf8.RuneCountInString(s) <= maxLen && !strings.ContainsRune(s, 0)
}

// ParseUUID reads a UUID in one of the forms uuid.Validate accepts, the whole
// value checked: uuid.Parse alone reads the middle 36 bytes of a 38-byte value
// whatever encloses them.
func ParseUUID(value string) (uuid.UUID, error) {
	if err := uuid.Validate(value); err != nil {
		return uuid.UUID{}, err
	}
	return uuid.Parse(value)
}

// Validate checks one item as the server does and returns the item to send: a
// CVE ID in upper case, a CPE in lower case, an empty namespace as none, every
// other field exactly as given. A field of another item type is refused, as the server refuses it,
// whatever its value.
func Validate(item gen.CreateWatchlistItemBody) (gen.CreateWatchlistItemBody, *Refusal) {
	refuse := func(field string, reason Reason) (gen.CreateWatchlistItemBody, *Refusal) {
		return gen.CreateWatchlistItemBody{}, &Refusal{Field: field, Reason: reason}
	}
	if !item.ItemType.Valid() {
		return refuse("item_type", ReasonUnknownType)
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
	for _, f := range foreign {
		if f.sent && f.itemType != item.ItemType {
			return refuse(f.name, ReasonForeignField)
		}
	}
	switch item.ItemType {
	case gen.CreateWatchlistItemBodyItemTypePackage:
		if item.Ecosystem == nil {
			return refuse("ecosystem", ReasonMissingField)
		}
		if item.PackageName == nil {
			return refuse("package_name", ReasonMissingField)
		}
		if !utf8.ValidString(*item.Ecosystem) || !ecosystem.Valid(*item.Ecosystem) {
			return refuse("ecosystem", ReasonInvalidEcosystem)
		}
		if !ValidText(*item.PackageName, MaxPackageNameLen) {
			return refuse("package_name", ReasonInvalidText)
		}
		out := gen.CreateWatchlistItemBody{ItemType: item.ItemType, Ecosystem: item.Ecosystem, PackageName: item.PackageName}
		if item.Namespace != nil && *item.Namespace != "" {
			if !ValidText(*item.Namespace, MaxNamespaceLen) {
				return refuse("namespace", ReasonInvalidText)
			}
			out.Namespace = item.Namespace
		}
		return out, nil
	case gen.CreateWatchlistItemBodyItemTypeCpe:
		if item.CpeNormalized == nil {
			return refuse("cpe_normalized", ReasonMissingField)
		}
		cpe := strings.ToLower(*item.CpeNormalized)
		if !strings.HasPrefix(cpe, CPEPrefix) {
			return refuse("cpe_normalized", ReasonCPEPrefix)
		}
		// Checked as given: ToLower replaces bytes that are not valid UTF-8.
		if !ValidText(*item.CpeNormalized, MaxCPELen) {
			return refuse("cpe_normalized", ReasonInvalidText)
		}
		return gen.CreateWatchlistItemBody{ItemType: item.ItemType, CpeNormalized: &cpe}, nil
	default:
		if item.CveId == nil {
			return refuse("cve_id", ReasonMissingField)
		}
		id, ok := NormalizeCVEID(*item.CveId)
		if !ok {
			return refuse("cve_id", ReasonInvalidCVEID)
		}
		return gen.CreateWatchlistItemBody{ItemType: item.ItemType, CveId: &id}, nil
	}
}
