// ABOUTME: Tests for the CSAF document index parsers: changes.csv, ROLIE JSON feeds and RSS.
// ABOUTME: Inputs reproduce the shapes vendors publish (Palo Alto, Cisco, Schneider, Siemens, CISA, Oracle, Fortinet).
package generic

import (
	"strings"
	"testing"
	"time"
)

func mustTime(t *testing.T, s string) time.Time {
	t.Helper()
	tm, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		t.Fatalf("parse %q: %v", s, err)
	}
	return tm
}

func TestParseChangesCSV_QuotedAndUnquotedRows(t *testing.T) {
	// Palo Alto quotes both fields; Cisco and HPE Aruba quote neither;
	// Schneider mixes second, centisecond and millisecond precision.
	body := `"2026/pan-sa-2026-0005.json","2026-12-10T01:07:40.568Z"
2026/cisco-sa-vmanage-xss-zqkhp9w9.json,2026-12-10T06:05:59Z
"2022/sevd-2022-130-01.json","2022-05-10T00:00:00.00Z"
`
	entries, skipped, err := parseChangesCSV(strings.NewReader(body))
	if err != nil {
		t.Fatalf("parseChangesCSV: %v", err)
	}
	if skipped != 0 {
		t.Errorf("skipped = %d, want 0", skipped)
	}
	want := []indexEntry{
		{Ref: "2026/pan-sa-2026-0005.json", Updated: mustTime(t, "2026-12-10T01:07:40.568Z")},
		{Ref: "2026/cisco-sa-vmanage-xss-zqkhp9w9.json", Updated: mustTime(t, "2026-12-10T06:05:59Z")},
		{Ref: "2022/sevd-2022-130-01.json", Updated: mustTime(t, "2022-05-10T00:00:00Z")},
	}
	assertEntries(t, entries, want)
}

func TestParseChangesCSV_SkipsRowsWithUnreadableTime(t *testing.T) {
	body := "2026/a.json,not-a-time\n2026/b.json,2026-12-10T06:05:59Z\n2026/c.json,\n"
	entries, skipped, err := parseChangesCSV(strings.NewReader(body))
	if err != nil {
		t.Fatalf("parseChangesCSV: %v", err)
	}
	if skipped != 2 {
		t.Errorf("skipped = %d, want 2", skipped)
	}
	assertEntries(t, entries, []indexEntry{{Ref: "2026/b.json", Updated: mustTime(t, "2026-12-10T06:05:59Z")}})
}

func TestParseChangesCSV_RejectsWrongColumnCount(t *testing.T) {
	// An HTML error page served with status 200 must fail the run, not read as
	// an empty index.
	_, _, err := parseChangesCSV(strings.NewReader("<HTML><HEAD>\n<TITLE>Access Denied</TITLE>\n"))
	if err == nil {
		t.Fatal("parseChangesCSV accepted an HTML page")
	}
}

func TestParseROLIE_ContentSrcAndSelfLink(t *testing.T) {
	// CISA gives content.src; Siemens gives only link[rel=self].
	body := `{"feed": {"id": "x", "entry": [
	  {"id": "ICSA-26-342-09",
	   "link": [{"href": "https://example.test/2026/icsa-26-342-09.json.asc", "rel": "signature"},
	            {"href": "https://example.test/2026/icsa-26-342-09.json", "rel": "self"}],
	   "updated": "2026-12-08T07:00:00.000000Z",
	   "content": {"src": "https://example.test/2026/icsa-26-342-09.json", "type": "application/json"}},
	  {"id": "SSA-008010",
	   "link": [{"rel": "self", "href": "https://example.test/ssa-008010.json"},
	            {"rel": "hash", "href": "https://example.test/ssa-008010.json.sha512"}],
	   "updated": "2026-12-08T00:00:00Z"}
	]}}`
	entries, skipped, err := parseROLIE(strings.NewReader(body))
	if err != nil {
		t.Fatalf("parseROLIE: %v", err)
	}
	if skipped != 0 {
		t.Errorf("skipped = %d, want 0", skipped)
	}
	assertEntries(t, entries, []indexEntry{
		{Ref: "https://example.test/2026/icsa-26-342-09.json", Updated: mustTime(t, "2026-12-08T07:00:00Z")},
		{Ref: "https://example.test/ssa-008010.json", Updated: mustTime(t, "2026-12-08T00:00:00Z")},
	})
}

func TestParseROLIE_SkipsEntriesWithoutDocumentOrTime(t *testing.T) {
	body := `{"feed": {"entry": [
	  {"id": "a", "updated": "2026-12-08T00:00:00Z"},
	  {"id": "b", "link": [{"rel": "self", "href": "https://example.test/b.json"}]},
	  {"id": "c", "link": [{"rel": "self", "href": "https://example.test/c.json"}], "updated": "2026-12-08T00:00:00Z"}
	]}}`
	entries, skipped, err := parseROLIE(strings.NewReader(body))
	if err != nil {
		t.Fatalf("parseROLIE: %v", err)
	}
	if skipped != 2 {
		t.Errorf("skipped = %d, want 2", skipped)
	}
	assertEntries(t, entries, []indexEntry{{Ref: "https://example.test/c.json", Updated: mustTime(t, "2026-12-08T00:00:00Z")}})
}

func TestParseROLIE_RejectsDocumentWithoutFeed(t *testing.T) {
	if _, _, err := parseROLIE(strings.NewReader(`{"document": {}}`)); err == nil {
		t.Fatal("parseROLIE accepted JSON with no feed object")
	}
}

func TestParseRSS_PlainLink(t *testing.T) {
	// Oracle: the document URL is the item's <link>, with trailing space. The
	// channel's own <link> and atom:link must not be read as items.
	body := `<?xml version="1.0" encoding="utf-8"?>
<rss xmlns:atom="http://www.w3.org/2005/Atom" version="2.0"><channel>
  <title>Oracle Security Alerts</title>
  <link>http://www.oracle.com/technetwork/topics/security/alerts-086861.html</link>
  <atom:link href="https://example.test/feed.xml" rel="self"/>
  <item>
    <title>Oracle Critical Security Patch Update Advisory - November 2026 </title>
    <link>https://www.oracle.com/a/tech/docs/security-alerts/cspunov2026csaf.json </link>
    <pubDate>Tue, 17 Nov 2026 13:00:00 -0700</pubDate>
    <guid isPermaLink="false">CSPUNov2026</guid>
  </item>
</channel></rss>`
	entries, skipped, err := parseRSS(strings.NewReader(body), "link", "")
	if err != nil {
		t.Fatalf("parseRSS: %v", err)
	}
	if skipped != 0 {
		t.Errorf("skipped = %d, want 0", skipped)
	}
	assertEntries(t, entries, []indexEntry{{
		Ref:     "https://www.oracle.com/a/tech/docs/security-alerts/cspunov2026csaf.json",
		Updated: mustTime(t, "2026-11-17T20:00:00Z"),
	}})
}

func TestParseRSS_NamespacedLink(t *testing.T) {
	// Fortinet: the item's <link> is an HTML page; the CSAF document is in
	// <csaf:link>.
	body := `<?xml version='1.0' encoding='UTF-8'?>
<rss xmlns:csaf="https://fortiguard.fortinet.com/rss/ns/csaf" xmlns:cvrf="https://fortiguard.fortinet.com/rss/ns/cvrf" version="2.0"><channel>
<item><title>Authentication bypass</title><link>https://fortiguard.fortinet.com/psirt/FG-IR-26-290</link>
<pubDate>Wed, 09 Dec 2026 00:00:00 -0700</pubDate>
<csaf:link>https://filestore.fortinet.com/fortiguard/psirt/csaf_x_fg-ir-26-290.json</csaf:link>
<cvrf:link>https://fortiguard.fortinet.com/psirt/cvrf/FG-IR-26-290</cvrf:link></item>
</channel></rss>`
	entries, _, err := parseRSS(strings.NewReader(body), "link", "https://fortiguard.fortinet.com/rss/ns/csaf")
	if err != nil {
		t.Fatalf("parseRSS: %v", err)
	}
	assertEntries(t, entries, []indexEntry{{
		Ref:     "https://filestore.fortinet.com/fortiguard/psirt/csaf_x_fg-ir-26-290.json",
		Updated: mustTime(t, "2026-12-09T07:00:00Z"),
	}})
}

func TestParseRSS_SkipsItemsWithoutLinkOrDate(t *testing.T) {
	body := `<rss version="2.0"><channel>
<item><link>https://example.test/a.json</link></item>
<item><pubDate>Tue, 17 Nov 2026 13:00:00 -0700</pubDate></item>
<item><link>https://example.test/c.json</link><pubDate>Tue, 17 Nov 2026 13:00:00 GMT</pubDate></item>
</channel></rss>`
	entries, skipped, err := parseRSS(strings.NewReader(body), "link", "")
	if err != nil {
		t.Fatalf("parseRSS: %v", err)
	}
	if skipped != 2 {
		t.Errorf("skipped = %d, want 2", skipped)
	}
	assertEntries(t, entries, []indexEntry{{Ref: "https://example.test/c.json", Updated: mustTime(t, "2026-11-17T13:00:00Z")}})
}

func TestParseRSS_RejectsNonRSS(t *testing.T) {
	if _, _, err := parseRSS(strings.NewReader(`<html><body>Access Denied</body></html>`), "link", ""); err == nil {
		t.Fatal("parseRSS accepted an HTML page")
	}
}

func assertEntries(t *testing.T, got, want []indexEntry) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("got %d entries %+v, want %d %+v", len(got), got, len(want), want)
	}
	for i := range want {
		if got[i].Ref != want[i].Ref || !got[i].Updated.Equal(want[i].Updated) {
			t.Errorf("entry %d = %+v, want %+v", i, got[i], want[i])
		}
	}
}
