// ABOUTME: Converts a CSAF document into canonical patches for a generic feed.
// ABOUTME: One patch per CVE per document, with an advisory-scoped source ID and the published JSON as raw payload.
package generic

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/scarson/cvert-ops/internal/feed"
	"github.com/scarson/cvert-ops/internal/feed/csaf"
)

// csafDocument is one CSAF document converted for merging.
type csafDocument struct {
	// patches holds one patch per CVE, in the order the document first names
	// each CVE.
	patches []feed.CanonicalPatch
	// hash identifies the document's vulnerabilities content: the first 16 hex
	// digits of the SHA-256 of its compacted vulnerabilities JSON. Vendors
	// regenerate documents with new release dates and unchanged content; the
	// hash tells those apart from revisions.
	hash string
}

// documentPatches parses a CSAF document fetched from docURL and converts it.
// A document without document.tracking.id is rejected: an empty JSON object or
// another JSON file parses, and must not read as an advisory with no CVEs.
func documentPatches(body []byte, docURL string) (*csafDocument, error) {
	doc, err := csaf.Parse(bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	trackingID := strings.TrimSpace(feed.StripNullBytes(doc.DocumentMeta.Tracking.ID))
	if trackingID == "" {
		return nil, errors.New("csaf: document has no document.tracking.id")
	}

	// The vulnerability objects as published, so the raw payload keeps fields
	// the parser does not model.
	var published struct {
		Vulnerabilities json.RawMessage `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(body, &published); err != nil {
		return nil, fmt.Errorf("csaf: read vulnerabilities: %w", err)
	}
	var rawVulns []json.RawMessage
	if len(published.Vulnerabilities) > 0 && string(published.Vulnerabilities) != "null" {
		if err := json.Unmarshal(published.Vulnerabilities, &rawVulns); err != nil {
			return nil, fmt.Errorf("csaf: read vulnerabilities: %w", err)
		}
	}
	if len(rawVulns) != len(doc.Vulnerabilities) {
		return nil, fmt.Errorf("csaf: %d vulnerabilities parsed, %d published", len(doc.Vulnerabilities), len(rawVulns))
	}

	// The hash covers the vulnerabilities and whether the document is a draft,
	// so a draft published unchanged reads as new content.
	var compact bytes.Buffer
	if len(published.Vulnerabilities) > 0 {
		if err := json.Compact(&compact, published.Vulnerabilities); err != nil {
			return nil, fmt.Errorf("csaf: compact vulnerabilities: %w", err)
		}
	}
	if isDraft(doc.DocumentMeta.Tracking) {
		compact.WriteString("\x00draft")
	}
	sum := sha256.Sum256(compact.Bytes())

	return &csafDocument{
		patches: csafToPatches(doc, rawVulns, trackingID, docURL),
		hash:    hex.EncodeToString(sum[:8]),
	}, nil
}

// csafToPatches converts a parsed CSAF document to CanonicalPatch values.
// rawVulns holds the document's vulnerability objects as published, index for
// index with doc.Vulnerabilities.
//
// SourceID is "<tracking ID>:<CVE ID>". The merge pipeline treats a
// (source_name, source_id) pair found under another CVE as an advisory that
// moved to a new CVE and moves it, so a source ID must name one CVE; one
// Oracle Critical Patch Update document names 1,739. The tracking ID keeps a
// vendor's several documents naming one CVE as separate cve_sources rows.
//
// Vulnerability entries that repeat a CVE (one per product, as Fortinet
// publishes) become one patch: the first description, the highest CVSS v3 and
// v4 scores, and the references of all of them. A document with tracking
// status "draft" yields nothing.
func csafToPatches(doc *csaf.Document, rawVulns []json.RawMessage, trackingID, docURL string) []feed.CanonicalPatch {
	tracking := doc.DocumentMeta.Tracking
	if isDraft(tracking) {
		return nil
	}
	published := feed.ParseTimePtr(tracking.InitialReleaseDate)
	modified := feed.ParseTimePtr(tracking.CurrentReleaseDate)

	// Group the vulnerability entries by CVE, in document order.
	var order []string
	byCVE := make(map[string][]int)
	for i, vuln := range doc.Vulnerabilities {
		cveID := strings.TrimSpace(feed.StripNullBytes(vuln.CVE))
		if cveID == "" {
			continue
		}
		if _, seen := byCVE[cveID]; !seen {
			order = append(order, cveID)
		}
		byCVE[cveID] = append(byCVE[cveID], i)
	}

	patches := make([]feed.CanonicalPatch, 0, len(order))
	for _, cveID := range order {
		p := feed.CanonicalPatch{
			CVEID:         cveID,
			SourceID:      trackingID + ":" + cveID,
			DatePublished: published,
			DateModified:  modified,
		}
		var v3, v4 *csafScore
		seenRefs := make(map[string]struct{})
		var raws []json.RawMessage
		for _, i := range byCVE[cveID] {
			vuln := doc.Vulnerabilities[i]
			raws = append(raws, storableJSON(rawVulns[i]))
			if p.DescriptionPrimary == nil {
				p.DescriptionPrimary = csafDescription(vuln)
			}
			for _, s := range vuln.Scores {
				if s.CVSSv3 != nil && (v3 == nil || s.CVSSv3.BaseScore > v3.score) {
					v3 = &csafScore{score: s.CVSSv3.BaseScore, vector: s.CVSSv3.VectorString}
				}
				if s.CVSSv4 != nil && (v4 == nil || s.CVSSv4.BaseScore > v4.score) {
					v4 = &csafScore{score: s.CVSSv4.BaseScore, vector: s.CVSSv4.VectorString}
				}
			}
			for _, ref := range vuln.References {
				u := feed.StripNullBytes(ref.URL)
				if u == "" {
					continue
				}
				if _, dup := seenRefs[u]; dup {
					continue
				}
				seenRefs[u] = struct{}{}
				p.References = append(p.References, feed.ReferenceEntry{URL: u})
			}
		}
		if v3 != nil {
			p.CVSSv3Score, p.CVSSv3Vector = v3.fields()
		}
		if v4 != nil {
			p.CVSSv4Score, p.CVSSv4Vector = v4.fields()
		}
		if raw, err := json.Marshal(csafRawPayload{DocumentURL: docURL, TrackingID: trackingID, Vulnerabilities: raws}); err == nil {
			p.RawPayload = raw
		}
		patches = append(patches, p)
	}
	return patches
}

// isDraft reports whether a CSAF document's tracking status is draft.
func isDraft(tracking csaf.Tracking) bool {
	return strings.EqualFold(strings.TrimSpace(tracking.Status), "draft")
}

// storableJSON returns raw re-encoded so Postgres jsonb accepts it, or nil
// when raw is not JSON. Go's decoder accepts text jsonb rejects: U+0000
// (pitfall DB-10), invalid UTF-8, and unpaired UTF-16 surrogate escapes. A raw
// payload keeps the upstream text as sent, so without this one such string in
// any field, modeled or not, fails the merge and stops the feed at that page.
// Decoding turns invalid UTF-8 and unpaired surrogates into U+FFFD, U+0000 is
// removed from strings and keys, and numbers keep their text (UseNumber). An
// escaped backslash followed by "u0000" is text and stays.
func storableJSON(raw json.RawMessage) json.RawMessage {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil
	}
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(stripNullCharacters(v)); err != nil {
		return nil
	}
	return json.RawMessage(bytes.TrimSuffix(out.Bytes(), []byte("\n")))
}

// stripNullCharacters removes U+0000 from the strings and keys of a decoded
// JSON value.
func stripNullCharacters(v any) any {
	switch t := v.(type) {
	case string:
		return strings.ReplaceAll(t, "\x00", "")
	case []any:
		for i := range t {
			t[i] = stripNullCharacters(t[i])
		}
		return t
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, val := range t {
			out[strings.ReplaceAll(k, "\x00", "")] = stripNullCharacters(val)
		}
		return out
	default:
		return v
	}
}

// csafRawPayload is the raw payload stored for one CVE of a CSAF document: the
// document it came from and its vulnerability objects for that CVE.
type csafRawPayload struct {
	DocumentURL     string            `json:"document_url"`
	TrackingID      string            `json:"tracking_id"`
	Vulnerabilities []json.RawMessage `json:"vulnerabilities"`
}

// csafScore is the best CVSS score of one version seen for a CVE.
type csafScore struct {
	score  float64
	vector string
}

// fields returns the score and, when present, the vector for a patch.
func (s *csafScore) fields() (*float64, *string) {
	score := s.score
	vec := feed.StripNullBytes(s.vector)
	if vec == "" {
		return &score, nil
	}
	return &score, &vec
}

// descriptionNoteKinds are the note categories read as a vulnerability's
// description, most preferred first. HPE Aruba writes its text only in a
// details note.
var descriptionNoteKinds = []string{"description", "summary", "details"}

// csafDescription returns the text of the vulnerability's first note of the
// most preferred description kind it has, or nil if it has none.
func csafDescription(vuln csaf.Vulnerability) *string {
	for _, kind := range descriptionNoteKinds {
		for _, note := range vuln.Notes {
			if note.Kind() == kind {
				desc := feed.StripNullBytes(note.Text)
				return &desc
			}
		}
	}
	return nil
}
