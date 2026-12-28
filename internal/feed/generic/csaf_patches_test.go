// ABOUTME: Tests for converting a CSAF document into canonical patches in the generic adapter.
// ABOUTME: Covers source IDs, repeated CVEs in one document, drafts, raw payloads and the content hash.
package generic

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testDocURL = "https://vendor.test/csaf/2026/adv.json"

func TestDocumentPatches_SourceIDCombinesTrackingIDAndCVE(t *testing.T) {
	t.Parallel()
	// One source ID per CVE: the merge pipeline moves a (feed, source ID) pair
	// it finds under another CVE, so a source ID shared by two CVEs would move
	// rows between them.
	d, err := documentPatches([]byte(`{
		"document": {"category": "csaf_vex", "tracking": {"id": " PAN-SA-2026-0005 ", "status": "final"}},
		"vulnerabilities": [{"cve": "CVE-2026-0001"}, {"cve": "CVE-2026-0002"}]
	}`), testDocURL)
	require.NoError(t, err)
	require.Len(t, d.patches, 2)
	assert.Equal(t, "PAN-SA-2026-0005:CVE-2026-0001", d.patches[0].SourceID)
	assert.Equal(t, "PAN-SA-2026-0005:CVE-2026-0002", d.patches[1].SourceID)
}

func TestDocumentPatches_RejectsDocumentWithoutTrackingID(t *testing.T) {
	t.Parallel()
	for name, body := range map[string]string{
		"empty object":   `{}`,
		"no tracking id": `{"document": {"tracking": {"status": "final"}}, "vulnerabilities": [{"cve": "CVE-2026-0001"}]}`,
		"not json":       `<html>Access Denied</html>`,
	} {
		_, err := documentPatches([]byte(body), testDocURL)
		assert.Error(t, err, name)
	}
}

func TestDocumentPatches_DescriptionFromCategoryNote(t *testing.T) {
	t.Parallel()
	d, err := documentPatches([]byte(`{
		"document": {"tracking": {"id": "cpuoct2026csaf", "status": "final"}},
		"vulnerabilities": [{"cve": "CVE-2026-0001", "notes": [
			{"category": "general", "text": "not this"},
			{"category": "description", "text": "Oracle text"}]}]
	}`), testDocURL)
	require.NoError(t, err)
	require.Len(t, d.patches, 1)
	require.NotNil(t, d.patches[0].DescriptionPrimary)
	assert.Equal(t, "Oracle text", *d.patches[0].DescriptionPrimary)
}

func TestDocumentPatches_DescriptionPrefersDescriptionThenSummaryThenDetails(t *testing.T) {
	t.Parallel()
	doc := func(notes string) string {
		return `{"document": {"tracking": {"id": "A"}}, "vulnerabilities": [{"cve": "CVE-2026-0001", "notes": [` + notes + `]}]}`
	}
	for name, tc := range map[string]struct{ notes, want string }{
		"description over summary": {`{"category": "summary", "text": "S"}, {"category": "description", "text": "D"}`, "D"},
		"summary over details":     {`{"category": "details", "text": "X"}, {"category": "summary", "text": "S"}`, "S"},
		"details alone (HPE)":      {`{"category": "other", "text": "O"}, {"category": "details", "text": "X"}`, "X"},
	} {
		d, err := documentPatches([]byte(doc(tc.notes)), testDocURL)
		require.NoError(t, err, name)
		require.NotNil(t, d.patches[0].DescriptionPrimary, name)
		assert.Equal(t, tc.want, *d.patches[0].DescriptionPrimary, name)
	}
	d, err := documentPatches([]byte(doc(`{"category": "faq", "text": "F"}`)), testDocURL)
	require.NoError(t, err)
	assert.Nil(t, d.patches[0].DescriptionPrimary, "an FAQ is not a description")
}

func TestDocumentPatches_DescriptionFallsBackToDocumentSummary(t *testing.T) {
	t.Parallel()
	// Cisco writes no description note on its vulnerabilities; the advisory's
	// text is the document's summary note.
	d, err := documentPatches([]byte(`{
		"document": {"tracking": {"id": "cisco-sa-vmanage-xss-ZqkhP9W9", "status": "final"}, "notes": [
			{"category": "general", "title": "Workarounds", "text": "not this"},
			{"category": "summary", "title": "Summary", "text": "Cisco text"}]},
		"vulnerabilities": [{"cve": "CVE-2026-20108", "notes": [
			{"category": "other", "title": "Affected Product Comprehensiveness", "text": "Complete."}]}]
	}`), testDocURL)
	require.NoError(t, err)
	require.Len(t, d.patches, 1)
	require.NotNil(t, d.patches[0].DescriptionPrimary)
	assert.Equal(t, "Cisco text", *d.patches[0].DescriptionPrimary)
}

func TestDocumentPatches_VulnerabilityDescriptionBeatsDocumentSummary(t *testing.T) {
	t.Parallel()
	// The CVE's first entry has no description note and its second has one:
	// the vulnerability's own text wins over the document summary.
	d, err := documentPatches([]byte(`{
		"document": {"tracking": {"id": "A", "status": "final"}, "notes": [
			{"category": "summary", "text": "document text"}]},
		"vulnerabilities": [
			{"cve": "CVE-2026-0001", "product_status": {"known_affected": ["p1"]}},
			{"cve": "CVE-2026-0001", "product_status": {"known_affected": ["p2"]},
			 "notes": [{"category": "description", "text": "vulnerability text"}]}]
	}`), testDocURL)
	require.NoError(t, err)
	require.Len(t, d.patches, 1)
	require.NotNil(t, d.patches[0].DescriptionPrimary)
	assert.Equal(t, "vulnerability text", *d.patches[0].DescriptionPrimary)
}

func TestDocumentPatches_DocumentSummaryHasNoNullCharacters(t *testing.T) {
	t.Parallel()
	d, err := documentPatches([]byte(`{
		"document": {"tracking": {"id": "A"}, "notes": [{"category": "summary", "text": "a\u0000b"}]},
		"vulnerabilities": [{"cve": "CVE-2026-0001"}]
	}`), testDocURL)
	require.NoError(t, err)
	require.NotNil(t, d.patches[0].DescriptionPrimary)
	assert.Equal(t, "ab", *d.patches[0].DescriptionPrimary)
}

func TestDocumentPatches_SeveralCVEsTakeTheirOwnTitleNotTheSummary(t *testing.T) {
	t.Parallel()
	// A bulletin's summary describes all its CVEs; as one CVE's description
	// it would let a text rule about another CVE match this one.
	d, err := documentPatches([]byte(`{
		"document": {"tracking": {"id": "B"}, "notes": [{"category": "summary", "text": "mail proxy flaw and resolver flaw"}]},
		"vulnerabilities": [
			{"cve": "CVE-2026-0001", "title": "Mail proxy flaw"},
			{"cve": "CVE-2026-0002", "title": "  "},
			{"cve": "CVE-2026-0002", "title": "Resolver flaw"},
			{"cve": "CVE-2026-0003"}]
	}`), testDocURL)
	require.NoError(t, err)
	require.Len(t, d.patches, 3)
	require.NotNil(t, d.patches[0].DescriptionPrimary)
	assert.Equal(t, "Mail proxy flaw", *d.patches[0].DescriptionPrimary)
	require.NotNil(t, d.patches[1].DescriptionPrimary)
	assert.Equal(t, "Resolver flaw", *d.patches[1].DescriptionPrimary)
	assert.Nil(t, d.patches[2].DescriptionPrimary, "no title and a shared summary: no description")
}

func TestDocumentPatches_EntryWithoutCVEKeepsTheSummaryFromTheCVE(t *testing.T) {
	t.Parallel()
	// The summary covers both flaws, the CVE and a vendor-tracked one, so it
	// is not the CVE's description alone.
	d, err := documentPatches([]byte(`{
		"document": {"tracking": {"id": "A"}, "notes": [{"category": "summary", "text": "two flaws"}]},
		"vulnerabilities": [
			{"cve": "CVE-2026-0001", "title": "The CVE's flaw"},
			{"ids": [{"system_name": "Vendor Bug ID", "text": "B1"}], "title": "Vendor-only flaw"}]
	}`), testDocURL)
	require.NoError(t, err)
	require.Len(t, d.patches, 1)
	require.NotNil(t, d.patches[0].DescriptionPrimary)
	assert.Equal(t, "The CVE's flaw", *d.patches[0].DescriptionPrimary)
}

func TestDocumentPatches_OneCVEPrefersSummaryThenTitle(t *testing.T) {
	t.Parallel()
	doc := func(docNotes string) []byte {
		return []byte(`{"document": {"tracking": {"id": "A"}, "notes": [` + docNotes + `]},
			"vulnerabilities": [{"cve": "CVE-2026-0001", "title": "Title text"}]}`)
	}
	d, err := documentPatches(doc(`{"category": "summary", "text": "Summary text"}`), testDocURL)
	require.NoError(t, err)
	require.NotNil(t, d.patches[0].DescriptionPrimary)
	assert.Equal(t, "Summary text", *d.patches[0].DescriptionPrimary)

	d, err = documentPatches(doc(``), testDocURL)
	require.NoError(t, err)
	require.NotNil(t, d.patches[0].DescriptionPrimary)
	assert.Equal(t, "Title text", *d.patches[0].DescriptionPrimary)
}

func TestDocumentPatches_CiscoBulletinDescriptionsNameOnlyTheirCVE(t *testing.T) {
	t.Parallel()
	body, err := os.ReadFile(filepath.Join(goldenDir, "cisco", "docs", ".well-known", "csaf", "2026", "cisco-sa-nginx-nov-2026-e8jska2s.json"))
	require.NoError(t, err)
	d, err := documentPatches(body, testDocURL)
	require.NoError(t, err)
	require.Len(t, d.patches, 5)
	for _, p := range d.patches {
		require.NotNil(t, p.DescriptionPrimary, p.CVEID)
		assert.NotContains(t, *p.DescriptionPrimary, "ngx_", "%s: the bulletin summary names other CVEs' modules", p.CVEID)
		assert.NotContains(t, *p.DescriptionPrimary, "CVE-", "%s: the bulletin summary lists other CVEs", p.CVEID)
	}
}

func TestDocumentPatches_BlankNotesAreNotDescriptions(t *testing.T) {
	t.Parallel()
	doc := func(docNotes, vulnNotes string) []byte {
		return []byte(`{"document": {"tracking": {"id": "A"}, "notes": [` + docNotes + `]},
			"vulnerabilities": [{"cve": "CVE-2026-0001", "notes": [` + vulnNotes + `]}]}`)
	}
	for name, tc := range map[string]struct{ docNotes, vulnNotes, want string }{
		"blank description, later summary": {``, `{"category": "description", "text": "  "}, {"category": "summary", "text": "S"}`, "S"},
		"NUL-only description":             {`{"category": "summary", "text": "D"}`, `{"category": "description", "text": "\u0000 \n"}`, "D"},
		"blank document summary skipped":   {`{"category": "summary", "text": " "}, {"category": "summary", "text": "D2"}`, ``, "D2"},
	} {
		d, err := documentPatches(doc(tc.docNotes, tc.vulnNotes), testDocURL)
		require.NoError(t, err, name)
		require.NotNil(t, d.patches[0].DescriptionPrimary, name)
		assert.Equal(t, tc.want, *d.patches[0].DescriptionPrimary, name)
	}
	// A blank description would win the merge over another feed's text.
	d, err := documentPatches(doc(`{"category": "summary", "text": "\t"}`, `{"category": "details", "text": ""}`), testDocURL)
	require.NoError(t, err)
	assert.Nil(t, d.patches[0].DescriptionPrimary)
}

func TestDocumentPatches_RepeatedCVEBecomesOnePatch(t *testing.T) {
	t.Parallel()
	// Fortinet repeats one CVE once per affected product.
	d, err := documentPatches([]byte(`{
		"document": {"tracking": {"id": "FG-IR-26-290", "status": "final"}},
		"vulnerabilities": [
			{"cve": "CVE-2026-0290", "product_status": {"known_affected": ["FMG"]},
			 "notes": [{"category": "description", "text": "FortiManager text"}],
			 "scores": [{"cvss_v3": {"baseScore": 9.1, "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"}}],
			 "references": [{"url": "https://example.test/a"}]},
			{"cve": "CVE-2026-0290", "x_vendor_field": "kept",
			 "notes": [{"category": "description", "text": "FortiAnalyzer text"}],
			 "scores": [{"cvss_v3": {"baseScore": 9.6, "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"}},
			            {"cvss_v4": {"baseScore": 0.0, "vectorString": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N"}}],
			 "references": [{"url": "https://example.test/a"}, {"url": "https://example.test/b"}]},
			{"cve": "CVE-2026-0291"}
		]
	}`), testDocURL)
	require.NoError(t, err)
	require.Len(t, d.patches, 2)

	p := d.patches[0]
	assert.Equal(t, "CVE-2026-0290", p.CVEID)
	require.NotNil(t, p.DescriptionPrimary)
	assert.Equal(t, "FortiManager text", *p.DescriptionPrimary, "first description wins")
	require.NotNil(t, p.CVSSv3Score)
	assert.Equal(t, 9.6, *p.CVSSv3Score, "highest v3 score across repeats")
	assert.Equal(t, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", *p.CVSSv3Vector)
	require.NotNil(t, p.CVSSv4Score, "a 0.0 score is a score")
	assert.Equal(t, 0.0, *p.CVSSv4Score)
	var urls []string
	for _, r := range p.References {
		urls = append(urls, r.URL)
	}
	assert.Equal(t, []string{"https://example.test/a", "https://example.test/b"}, urls)

	// The raw payload keeps every published object for the CVE, as published.
	var raw struct {
		DocumentURL     string            `json:"document_url"`
		TrackingID      string            `json:"tracking_id"`
		Vulnerabilities []json.RawMessage `json:"vulnerabilities"`
	}
	require.NoError(t, json.Unmarshal(p.RawPayload, &raw))
	assert.Equal(t, testDocURL, raw.DocumentURL)
	assert.Equal(t, "FG-IR-26-290", raw.TrackingID)
	require.Len(t, raw.Vulnerabilities, 2)
	assert.Contains(t, string(raw.Vulnerabilities[1]), `"x_vendor_field":"kept"`, "fields the parser does not model survive")

	assert.Equal(t, "CVE-2026-0291", d.patches[1].CVEID)
}

func TestDocumentPatches_DescriptionHasNoNullCharacters(t *testing.T) {
	t.Parallel()
	// Postgres text columns reject U+0000. The raw payload keeps the upstream
	// text: merge makes it storable (feed.StorableJSON).
	d, err := documentPatches([]byte(`{"document": {"tracking": {"id": "A"}}, "vulnerabilities": [{
		"cve": "CVE-2026-0001", "x_note": "bad\u0000value", "notes": [{"category": "description", "text": "t\u0000ext"}],
		"x_nested": {"k\u0000ey": ["a\u0000"]}, "x_literal": "keep \\u0000 as text"}]}`), testDocURL)
	require.NoError(t, err)
	assert.NotNil(t, d.patches[0].RawPayload)
	require.NotNil(t, d.patches[0].DescriptionPrimary)
	assert.Equal(t, "text", *d.patches[0].DescriptionPrimary)
}

func TestDocumentPatches_DraftDocumentYieldsNothing(t *testing.T) {
	t.Parallel()
	d, err := documentPatches([]byte(`{
		"document": {"tracking": {"id": "X-1", "status": "draft"}},
		"vulnerabilities": [{"cve": "CVE-2026-0001"}]
	}`), testDocURL)
	require.NoError(t, err)
	assert.Empty(t, d.patches)
}

func TestDocumentPatches_HashFollowsDocumentSummary(t *testing.T) {
	t.Parallel()
	// A summary that is a CVE's description is new content when revised;
	// other document notes are not, and neither is a summary no CVE uses.
	doc := func(notes, vulnNotes string) []byte {
		return []byte(`{"document": {"tracking": {"id": "A"}, "notes": [` + notes + `]},
			"vulnerabilities": [{"cve": "CVE-2026-0001", "notes": [` + vulnNotes + `]}]}`)
	}
	hash := func(notes, vulnNotes string) string {
		d, err := documentPatches(doc(notes, vulnNotes), testDocURL)
		require.NoError(t, err)
		return d.hash
	}
	const first, revised = `{"category": "summary", "text": "first"}`, `{"category": "summary", "text": "revised"}`
	assert.Equal(t, hash(first, ``), hash(first+`, {"category": "general", "text": "added"}`, ``))
	assert.NotEqual(t, hash(first, ``), hash(revised, ``), "a used summary is content")

	const described = `{"category": "description", "text": "own text"}`
	assert.Equal(t, hash(first, described), hash(revised, described), "an unused summary is not content")
	assert.Equal(t, hash(``, described), hash(first, described))
}

func TestDocumentPatches_HashIgnoresReleaseDates(t *testing.T) {
	t.Parallel()
	// Palo Alto rewrites current_release_date when it regenerates files; only
	// a change to the vulnerabilities is new content.
	a, err := documentPatches([]byte(`{"document": {"tracking": {"id": "A", "current_release_date": "2026-12-01T00:00:00Z"}}, "vulnerabilities": [{"cve": "CVE-2026-0001"}]}`), testDocURL)
	require.NoError(t, err)
	b, err := documentPatches([]byte(`{"document": {"tracking": {"id": "A", "current_release_date": "2026-12-08T00:00:00Z"}}, "vulnerabilities": [{"cve": "CVE-2026-0001"}]}`), testDocURL)
	require.NoError(t, err)
	c, err := documentPatches([]byte(`{"document": {"tracking": {"id": "A", "current_release_date": "2026-12-08T00:00:00Z"}}, "vulnerabilities": [{"cve": "CVE-2026-0002"}]}`), testDocURL)
	require.NoError(t, err)
	assert.Len(t, a.hash, 16)
	assert.Equal(t, a.hash, b.hash)
	assert.NotEqual(t, a.hash, c.hash)
}
