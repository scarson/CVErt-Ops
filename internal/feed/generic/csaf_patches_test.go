// ABOUTME: Tests for converting a CSAF document into canonical patches in the generic adapter.
// ABOUTME: Covers source IDs, repeated CVEs in one document, drafts, raw payloads and the content hash.
package generic

import (
	"encoding/json"
	"strings"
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

func TestDocumentPatches_RawPayloadHasNoNullCharacters(t *testing.T) {
	t.Parallel()
	// Postgres jsonb rejects U+0000, so an escaped NUL in any field, modeled
	// or not, would fail the merge and stop the feed at this document.
	d, err := documentPatches([]byte(`{"document": {"tracking": {"id": "A"}}, "vulnerabilities": [{
		"cve": "CVE-2026-0001", "x_note": "bad\u0000value", "notes": [{"category": "description", "text": "t\u0000ext"}],
		"x_nested": {"k\u0000ey": ["a\u0000"]}, "x_literal": "keep \\u0000 as text"}]}`), testDocURL)
	require.NoError(t, err)
	raw := string(d.patches[0].RawPayload)
	assert.NotContains(t, strings.ReplaceAll(raw, `\\u0000`, ""), `\u0000`)
	assert.NotContains(t, raw, "\x00")
	assert.Contains(t, raw, `"x_note":"badvalue"`)
	assert.Contains(t, raw, `"key":["a"]`)
	assert.Contains(t, raw, `"x_literal":"keep \\u0000 as text"`, "an escaped backslash before u0000 is text, not a NUL")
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

func TestDocumentPatches_HashFollowsVulnerabilitiesOnly(t *testing.T) {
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
