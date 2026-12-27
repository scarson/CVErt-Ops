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
	// malformed holds the values in place of a CVE ID that are not one, each once.
	malformed malformedIDs
	// hash identifies the content the patches are built from: the first 16
	// hex digits of the SHA-256 of its compacted vulnerabilities JSON and its
	// document summary. Vendors regenerate documents with new release dates
	// and unchanged content; the hash tells those apart from revisions.
	hash string
}

// documentPatches parses a CSAF document fetched from docURL and converts it.
// A document without document.tracking.id is rejected: an empty JSON object or
// another JSON file parses, and must not read as an advisory with no CVEs.
func documentPatches(body []byte, docURL string) (*csafDocument, error) {
	doc, err := csaf.Parse(bytes.NewReader(body))
	if err != nil {
		return nil, feed.WithoutValues(err)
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
		return nil, fmt.Errorf("csaf: read vulnerabilities: %w", feed.WithoutValues(err))
	}
	var rawVulns []json.RawMessage
	if len(published.Vulnerabilities) > 0 && string(published.Vulnerabilities) != "null" {
		if err := json.Unmarshal(published.Vulnerabilities, &rawVulns); err != nil {
			return nil, fmt.Errorf("csaf: read vulnerabilities: %w", feed.WithoutValues(err))
		}
	}
	if len(rawVulns) != len(doc.Vulnerabilities) {
		return nil, fmt.Errorf("csaf: %d vulnerabilities parsed, %d published", len(doc.Vulnerabilities), len(rawVulns))
	}

	patches, malformed, usedSummary := csafToPatches(doc, rawVulns, trackingID, docURL)

	// The hash covers the vulnerabilities, the document summary when a CVE
	// takes it as its description, and whether the document is a draft, so a
	// draft published unchanged reads as new content. A summary no CVE uses is
	// left out: revising it changes no patch.
	var compact bytes.Buffer
	if len(published.Vulnerabilities) > 0 {
		if err := json.Compact(&compact, published.Vulnerabilities); err != nil {
			return nil, fmt.Errorf("csaf: compact vulnerabilities: %w", err)
		}
	}
	if usedSummary != nil {
		compact.WriteString("\x00summary\x00")
		compact.WriteString(*usedSummary)
	}
	if isDraft(doc.DocumentMeta.Tracking) {
		compact.WriteString("\x00draft")
	}
	sum := sha256.Sum256(compact.Bytes())

	return &csafDocument{
		patches:   patches,
		malformed: malformed,
		hash:      hex.EncodeToString(sum[:8]),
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
// v4 scores, and the references of all of them. A CVE none of whose entries
// has a description takes the document's summary note when every
// vulnerability entry of the document is that CVE's, and otherwise its first
// entry title. A bulletin's summary describes all its flaws, CVE or
// vendor-tracked, and as one CVE's description it would let a text rule about
// another flaw match. usedSummary is the summary when the CVE took it. A document with tracking status "draft" yields nothing.
//
// An entry whose cve is not a CVE ID gives no patch, but like one without a cve it is
// another flaw that the summary describes.
func csafToPatches(doc *csaf.Document, rawVulns []json.RawMessage, trackingID, docURL string) (patches []feed.CanonicalPatch, malformed malformedIDs, usedSummary *string) {
	tracking := doc.DocumentMeta.Tracking
	if isDraft(tracking) {
		return nil, malformed, nil
	}
	published := feed.ParseTimePtr(tracking.InitialReleaseDate)
	modified := feed.ParseTimePtr(tracking.CurrentReleaseDate)

	// Group the vulnerability entries by CVE, in document order.
	var order []string
	byCVE := make(map[string][]int)
	entryWithoutCVE := false
	malformedSeen := make(map[string]struct{})
	for i, vuln := range doc.Vulnerabilities {
		cveID := strings.TrimSpace(feed.StripNullBytes(vuln.CVE))
		if !feed.IsCVEID(cveID) {
			entryWithoutCVE = true
			if _, seen := malformedSeen[cveID]; !seen {
				malformedSeen[cveID] = struct{}{}
				malformed.add(cveID)
			}
			continue
		}
		if _, seen := byCVE[cveID]; !seen {
			order = append(order, cveID)
		}
		byCVE[cveID] = append(byCVE[cveID], i)
	}

	var summary *string
	if len(order) == 1 && !entryWithoutCVE {
		summary = documentSummary(doc.DocumentMeta)
	}

	patches = make([]feed.CanonicalPatch, 0, len(order))
	for _, cveID := range order {
		p := feed.CanonicalPatch{
			CVEID:         cveID,
			SourceID:      trackingID + ":" + cveID,
			DatePublished: published,
			DateModified:  modified,
		}
		var v3, v4 *csafScore
		var title *string
		seenRefs := make(map[string]struct{})
		var raws []json.RawMessage
		for _, i := range byCVE[cveID] {
			vuln := doc.Vulnerabilities[i]
			raws = append(raws, rawVulns[i])
			if p.DescriptionPrimary == nil {
				p.DescriptionPrimary = csafDescription(vuln)
			}
			if title == nil {
				title = nonBlank(vuln.Title)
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
		if p.DescriptionPrimary == nil && summary != nil {
			desc := *summary
			p.DescriptionPrimary = &desc
			usedSummary = summary
		}
		if p.DescriptionPrimary == nil {
			p.DescriptionPrimary = title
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
	return patches, malformed, usedSummary
}

// isDraft reports whether a CSAF document's tracking status is draft.
func isDraft(tracking csaf.Tracking) bool {
	return strings.EqualFold(strings.TrimSpace(tracking.Status), "draft")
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

// csafDescription returns the text of the vulnerability's first non-blank
// note of the most preferred description kind it has, or nil if it has none.
func csafDescription(vuln csaf.Vulnerability) *string {
	for _, kind := range descriptionNoteKinds {
		for _, note := range vuln.Notes {
			if note.Kind() == kind {
				if text := noteText(note); text != nil {
					return text
				}
			}
		}
	}
	return nil
}

// noteText returns a note's text as nonBlank does.
func noteText(note csaf.Note) *string {
	return nonBlank(note.Text)
}

// nonBlank returns s without NUL bytes, or nil when nothing but whitespace is
// left. The merge takes the first description it finds, so a blank one would
// hide another feed's text.
func nonBlank(s string) *string {
	text := feed.StripNullBytes(s)
	if strings.TrimSpace(text) == "" {
		return nil
	}
	return &text
}

// documentSummary returns the text of the document's first non-blank summary
// note, or nil if it has none. Cisco writes no description note on its
// vulnerabilities; the advisory's text is this note.
func documentSummary(meta csaf.DocumentMeta) *string {
	for _, note := range meta.Notes {
		if note.Kind() == "summary" {
			if text := noteText(note); text != nil {
				return text
			}
		}
	}
	return nil
}
