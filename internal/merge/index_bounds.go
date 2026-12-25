// ABOUTME: Length bounds for the feed text the merge stores in indexed columns.
// ABOUTME: Leaves out values too long to index and refuses records whose IDs are, so one bad value cannot stop a feed.
package merge

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"

	"github.com/scarson/cvert-ops/internal/feed"
)

// A btree index row holds at most 2,704 bytes over all its columns and a GIN key at
// most 2,712, and PostgreSQL refuses the insert of a longer one. No feed bounds its
// text, so the merge does. The bounds of the columns that share an index leave room for
// each other and for the row's own 24 bytes or fewer of headers and padding:
//
//   - cve_affected_packages_check_idx holds an ecosystem and a folded package name.
//     Folding can make a name longer: lower-casing Ⱥ turns 2 bytes into 3, and a
//     Turkish database locale turns I into 2 bytes. A name of twice its bound and an
//     ecosystem are 2,304 bytes.
//   - cve_sources_pkey holds a CVE ID, a source name and a source ID, 1,280 bytes.
//
// The other indexes hold one of these values, or one beside values of fixed length.
const (
	// maxIndexedPackageNameBytes bounds a package name. No registry allows a name near
	// this length, and a watchlist item, matched by its exact folded name of at most
	// 255 characters, cannot match a longer one.
	maxIndexedPackageNameBytes = 1024

	// maxIndexedLabelBytes bounds a value that is a short name from a vocabulary: an
	// ecosystem, a severity, a CWE ID, a vendor's severity or fix state. The ecosystem
	// of a watchlist item or an API request has at most 64 characters, which are at most
	// this many bytes.
	maxIndexedLabelBytes = 256

	// maxIndexedIDBytes bounds a CVE ID and a source ID, which for a CSAF advisory
	// joins the publisher's tracking ID and a CVE ID.
	maxIndexedIDBytes = 512

	// MaxSourceNameBytes bounds a source name. The callers that take one from outside
	// check it: the ingest API and custom feed configurations.
	MaxSourceNameBytes = 256
)

// ErrIDTooLong reports a record whose CVE ID or source ID is too long to index. The
// record cannot be stored at all, whatever its other values are.
var ErrIDTooLong = errors.New("ID too long to index")

// checkIDLengths returns an error wrapping ErrIDTooLong when either ID is over the bound.
func checkIDLengths(cveID, sourceID string) error {
	if len(cveID) > maxIndexedIDBytes {
		return fmt.Errorf("merge: CVE %w: %d bytes, limit %d", ErrIDTooLong, len(cveID), maxIndexedIDBytes)
	}
	if len(sourceID) > maxIndexedIDBytes {
		return fmt.Errorf("merge: source %w: %d bytes, limit %d", ErrIDTooLong, len(sourceID), maxIndexedIDBytes)
	}
	return nil
}

// StoresPackage reports whether the merge stores an affected package entry in
// cve_affected_packages. cve_sources keeps every entry as the source sent it, so a
// reader of that JSON uses this to show the same packages as the stored rows.
func StoresPackage(p feed.AffectedPackage) bool {
	return len(p.Ecosystem) <= maxIndexedLabelBytes && len(p.PackageName) <= maxIndexedPackageNameBytes
}

// leftOutValue describes a source's value that is too long to index.
type leftOutValue struct {
	source, sourceID string
	what             string // names the value, such as "ecosystem"
	bytes            int
}

// log reports the value, without its text, which can be megabytes long.
func (v leftOutValue) log(ctx context.Context, cveID string) {
	slog.WarnContext(ctx, "merge: "+v.what+" too long to index, left out",
		"cve_id", cveID, "source", v.source, "source_id", v.sourceID, "bytes", v.bytes)
}

// dropUnindexable removes from a source's patch the values that are too long to index,
// and returns them. The merge does this before it resolves any field, so that another
// source's severity is used in place of a dropped one, and so that the change hashes and
// the search document cover the same values as the stored rows. A package entry is
// dropped whole, because a range without its ecosystem or name says nothing.
func dropUnindexable(row sourceRow) (feed.CanonicalPatch, []leftOutValue) {
	p := row.patch
	var dropped []leftOutValue
	drop := func(what, value string) {
		dropped = append(dropped, leftOutValue{source: row.name, sourceID: row.id, what: what, bytes: len(value)})
	}
	if p.Severity != nil && len(*p.Severity) > maxIndexedLabelBytes {
		drop("severity", *p.Severity)
		p.Severity = nil
	}
	p.CWEIDs = slices.DeleteFunc(p.CWEIDs, func(id string) bool {
		if len(id) <= maxIndexedLabelBytes {
			return false
		}
		drop("CWE ID", id)
		return true
	})
	p.AffectedPackages = slices.DeleteFunc(p.AffectedPackages, func(pkg feed.AffectedPackage) bool {
		if StoresPackage(pkg) {
			return false
		}
		if len(pkg.Ecosystem) > maxIndexedLabelBytes {
			drop("ecosystem", pkg.Ecosystem)
		} else {
			drop("package name", pkg.PackageName)
		}
		return true
	})
	return p, dropped
}

// indexableVendorValue returns a vendor enrichment value, or nil with a warning when it
// is too long to index.
func indexableVendorValue(ctx context.Context, cveID, source, what string, value *string) *string {
	if value == nil || len(*value) <= maxIndexedLabelBytes {
		return value
	}
	leftOutValue{source: source, sourceID: cveID, what: what, bytes: len(*value)}.log(ctx, cveID)
	return nil
}
