// ABOUTME: Tests watchlist items with a version or a package URL through the API: accepted, refused and listed.
// ABOUTME: The end-to-end test compares open alerts with POST /check, CVE by CVE, over upgrades and downgrades.
package api

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/scarson/cvert-ops/internal/alert"
	"github.com/scarson/cvert-ops/internal/apiclient/gen"
	"github.com/scarson/cvert-ops/internal/apiclient/watchlistitem"
	"github.com/scarson/cvert-ops/internal/testutil"
)

func TestParseWatchlistItem_Version(t *testing.T) {
	t.Parallel()
	pkg := func(eco, name, version string) createWatchlistItemBody {
		return createWatchlistItemBody{ItemType: "package", Ecosystem: &eco, PackageName: &name, Version: &version}
	}
	purl := func(p string) createWatchlistItemBody {
		return createWatchlistItemBody{ItemType: "package", Purl: &p}
	}
	for _, tc := range []struct {
		item                     createWatchlistItemBody
		ecosystem, name, version string
	}{
		{pkg("npm", "@types/node", "20.1.0"), "npm", "@types/node", "20.1.0"},
		{pkg("npm", "lodash", "not a version"), "npm", "lodash", "not a version"},
		{pkg("Packagist:https://packages.drupal.org/8", "drupal/webform", "6.2.0"), "Packagist:https://packages.drupal.org/8", "drupal/webform", "6.2.0"},
		{purl("pkg:npm/%40types/node@20.1.0"), "npm", "@types/node", "20.1.0"},
		{purl("pkg:gem/rack@2.2.4?platform=java"), "RubyGems", "rack", "2.2.4"},
		{purl("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"), "Maven", "org.apache.logging.log4j:log4j-core", "2.14.1"},
	} {
		p, detail := parseWatchlistItem(tc.item, "body")
		if detail != nil {
			t.Errorf("%s %s@%s: refused at %s: %s", tc.ecosystem, tc.name, tc.version, detail.Location, detail.Message)
			continue
		}
		if _, refusal := clientValidate(tc.item); refusal != nil {
			t.Errorf("%s %s@%s: the client's validation refuses it at %s (%s)", tc.ecosystem, tc.name, tc.version, refusal.Field, refusal.Reason)
		}
		if *p.Ecosystem != tc.ecosystem || *p.PackageName != tc.name || p.Version == nil || *p.Version != tc.version {
			t.Errorf("got %s %s@%v, want %s %s@%s", *p.Ecosystem, *p.PackageName, p.Version, tc.ecosystem, tc.name, tc.version)
		}
	}

	with := func(item createWatchlistItemBody, change func(*createWatchlistItemBody)) createWatchlistItemBody {
		change(&item)
		return item
	}
	const lodash = "pkg:npm/lodash@4.17.21"
	for name, tc := range map[string]struct {
		item  createWatchlistItemBody
		field string
	}{
		"empty version":                      {pkg("npm", "lodash", ""), "version"},
		"blank version":                      {pkg("npm", "lodash", " "), "version"},
		"version with a space after it":      {pkg("npm", "lodash", "1.0 "), "version"},
		"version with a control character":   {pkg("npm", "lodash", "1.\u00070"), "version"},
		"name with a control character":      {pkg("npm", "lo\tdash", "1.0"), "package_name"},
		"version over 256 characters":        {pkg("npm", "lodash", strings.Repeat("1", 257)), "version"},
		"version on a distribution":          {pkg("Debian", "openssl", "3.0.11-1"), "version"},
		"version on a distribution release":  {pkg("Debian:12", "openssl", "3.0.11-1"), "version"},
		"version on another ecosystem":       {pkg("GitHub Actions", "actions/checkout", "4.1.0"), "version"},
		"version on another repository":      {pkg("Packagist:https://example.com", "a/b", "1.0.0"), "version"},
		"version on a CPE item":              {createWatchlistItemBody{ItemType: "cpe", CpeNormalized: new("cpe:2.3:a:f5:nginx:"), Version: new("1.25.0")}, "version"},
		"version on a CVE item":              {createWatchlistItemBody{ItemType: "cve", CveID: new("CVE-2024-3094"), Version: new("1.0")}, "version"},
		"purl on a CPE item":                 {createWatchlistItemBody{ItemType: "cpe", CpeNormalized: new("cpe:2.3:a:f5:nginx:"), Purl: new(lodash)}, "purl"},
		"purl with an ecosystem":             {with(purl(lodash), func(b *createWatchlistItemBody) { b.Ecosystem = new("npm") }), "ecosystem"},
		"purl with a package name":           {with(purl(lodash), func(b *createWatchlistItemBody) { b.PackageName = new("lodash") }), "package_name"},
		"purl with a namespace":              {with(purl(lodash), func(b *createWatchlistItemBody) { b.Namespace = new("") }), "namespace"},
		"purl with a version field":          {with(purl(lodash), func(b *createWatchlistItemBody) { b.Version = new("4.17.21") }), "version"},
		"purl without a version":             {purl("pkg:npm/lodash"), "purl"},
		"purl of a distribution":             {purl("pkg:deb/debian/openssl@3.0.11-1?distro=debian-12"), "purl"},
		"purl of an unknown type":            {purl("pkg:generic/openssl@3.0.11"), "purl"},
		"purl of another repository":         {purl("pkg:npm/lodash@4.17.21?repository_url=https://npm.example.com"), "purl"},
		"purl with a download location":      {purl("pkg:npm/lodash@4.17.21?download_url=https://example.com/a.tgz"), "purl"},
		"purl of a name over 255 characters": {purl("pkg:npm/" + strings.Repeat("a", 256) + "@1.0.0"), "purl"},
		"purl over 1024 characters":          {purl("pkg:npm/a@1.0.0?x=" + strings.Repeat("a", 1024)), "purl"},
		"not a purl":                         {purl("lodash@4.17.21"), "purl"},
		"empty purl":                         {purl(""), "purl"},
	} {
		if _, detail := parseWatchlistItem(tc.item, "body.items[3]"); detail == nil {
			t.Errorf("%s: accepted", name)
		} else if want := "body.items[3]." + tc.field; detail.Location != want {
			t.Errorf("%s: refused at %s, want %s (message %q)", name, detail.Location, want, detail.Message)
		}
		if _, refusal := clientValidate(tc.item); refusal == nil || refusal.Field != tc.field {
			t.Errorf("%s: the client's validation gives %+v, want a refusal at %s", name, refusal, tc.field)
		}
	}
}

// clientValidate runs the validation that the command line and the MCP tool apply before they
// send an item, which must refuse what the server refuses.
func clientValidate(b createWatchlistItemBody) (gen.CreateWatchlistItemBody, *watchlistitem.Refusal) {
	return watchlistitem.Validate(gen.CreateWatchlistItemBody{ItemType: gen.CreateWatchlistItemBodyItemType(b.ItemType), Ecosystem: b.Ecosystem,
		PackageName: b.PackageName, Namespace: b.Namespace, CpeNormalized: b.CpeNormalized, CveId: b.CveID, Version: b.Version, Purl: b.Purl})
}

// openAlert is an event of GET /alert-events as this file reads it.
type openAlert struct {
	CveID string                `json:"cve_id"`
	Rule  AlertEventRuleContext `json:"rule"`
}

// openAlerts reads every open event through the API, by CVE.
func openAlerts(t *testing.T, f *securityFixture) map[string]openAlert {
	t.Helper()
	open := map[string]openAlert{}
	cursor := ""
	for {
		status, body := keyRequest(t, t.Context(), f.server, http.MethodGet,
			f.server.URL+"/api/v1/orgs/"+f.orgID.String()+"/alert-events?last_match_state=true&expand=rule&cursor="+cursor, f.keys["viewer"], "")
		if status != http.StatusOK {
			t.Fatalf("list events: %d %s", status, body)
		}
		var page struct {
			Items      []openAlert `json:"items"`
			NextCursor string      `json:"next_cursor"`
		}
		if err := json.Unmarshal(body, &page); err != nil {
			t.Fatalf("decode events: %v", err)
		}
		for _, e := range page.Items {
			open[e.CveID] = e
		}
		if cursor = page.NextCursor; cursor == "" {
			return open
		}
	}
}

// assertAlertsEqualCheck compares the open alerts with what POST /check says of components:
// the same CVEs and, for each, the same verdict and reason per component.
func assertAlertsEqualCheck(t *testing.T, f *securityFixture, step string, components [][3]string) (cves int) {
	t.Helper()
	want := map[string]map[string]string{}
	for chunk := range slices.Chunk(components, 100) {
		var items []string
		for _, c := range chunk {
			items = append(items, pkgItem(c[0], c[1], c[2]))
		}
		for i, res := range checkItems(t, f, items...).Results {
			if res.AdvisoriesTruncated {
				t.Fatalf("%s: the check cut the advisories of %v, so it cannot be compared", step, chunk[i])
			}
			for _, a := range res.Advisories {
				if want[a.AdvisoryID] == nil {
					want[a.AdvisoryID] = map[string]string{}
				}
				want[a.AdvisoryID][strings.Join(chunk[i][:], " ")] = a.Verdict + " " + strOrEmpty(a.Reason)
			}
		}
	}
	open := openAlerts(t, f)
	for id, byItem := range want {
		e, ok := open[id]
		if !ok {
			t.Errorf("%s: no open alert for %s, which the check lists for %v", step, id, byItem)
			continue
		}
		got := map[string]string{}
		for _, m := range e.Rule.MatchedWatchlistItems {
			got[strings.Join([]string{strOrEmpty(m.Ecosystem), strOrEmpty(m.PackageName), strOrEmpty(m.Version)}, " ")] = strOrEmpty(m.Verdict) + " " + strOrEmpty(m.Reason)
		}
		if !maps.Equal(got, byItem) {
			t.Errorf("%s: %s: matched items %v, the check says %v", step, id, got, byItem)
		}
	}
	for id := range open {
		if want[id] == nil {
			t.Errorf("%s: open alert for %s, which the check does not list", step, id)
		}
	}
	return len(want)
}

// TestWatchlistItemVersions_AlertsEqualCheck fills, upgrades and downgrades a list through the
// API, with an active rule bound to it, and compares the open alerts with POST /check.
func TestWatchlistItemVersions_AlertsEqualCheck(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newSecurityFixtureOn(t, testutil.NewCorpusDB(t))
	setCheckCursors(t, f, "ghsa", "osv", "nvd")
	base := f.server.URL + "/api/v1/orgs/" + f.orgID.String()
	member := f.keys["member"]
	request := func(method, path, body string, want int) []byte {
		t.Helper()
		status, answer := keyRequest(t, ctx, f.server, method, base+path, member, body)
		if status != want {
			t.Fatalf("%s %s: %d, want %d: %s", method, path, status, want, answer)
		}
		return answer
	}
	created := func(body []byte) string {
		var entry struct{ ID string }
		if err := json.Unmarshal(body, &entry); err != nil || entry.ID == "" {
			t.Fatalf("decode created entry: %v: %s", err, body)
		}
		return entry.ID
	}

	// Each language package of the corpus with a version that some range starts at, and one
	// that is above every range.
	rows, err := f.db.DB().QueryContext(ctx, `
		SELECT DISTINCT ON (ecosystem, lower(package_name)) ecosystem, package_name, CASE WHEN introduced = '0' THEN '0.0.1' ELSE introduced END
		FROM cve_affected_packages
		WHERE ecosystem = ANY('{npm,PyPI,Packagist,Maven,crates.io}') AND introduced <> '' AND range_type IS DISTINCT FROM 'GIT'
		ORDER BY ecosystem, lower(package_name), introduced`)
	if err != nil {
		t.Fatalf("read packages: %v", err)
	}
	defer rows.Close() //nolint:errcheck // read to the end below
	old := [][3]string{{"npm", "fastify", "5.12.3"}}
	upgraded := [][3]string{{"npm", "fastify", "5.12.3"}}
	for rows.Next() {
		var c [3]string
		if err := rows.Scan(&c[0], &c[1], &c[2]); err != nil {
			t.Fatalf("scan package: %v", err)
		}
		old = append(old, c)
		upgraded = append(upgraded, [3]string{c[0], c[1], "99999.0.0"})
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("read packages: %v", err)
	}

	list := created(request(http.MethodPost, "/watchlists", `{"name":"lockfile"}`, http.StatusCreated))
	rule := created(request(http.MethodPost, "/alert-rules", `{"name":"any","logic":"and","conditions":[{"field":"cve_id","operator":"neq","value":"CVE-1999-0001"}],"watchlist_ids":["`+list+`"],"enabled":true}`, http.StatusAccepted))
	if _, err := f.db.DB().ExecContext(ctx, `UPDATE alert_rules SET status = 'active' WHERE id = $1`, rule); err != nil {
		t.Fatalf("activate rule: %v", err)
	}
	ev := alert.New(f.db.AppStore.DB(), f.db.AppStore, alert.NewRuleCache(), slog.New(slog.DiscardHandler), 0)
	evaluate := func() {
		t.Helper()
		if err := ev.EvaluateBatch(ctx); err != nil {
			t.Fatalf("EvaluateBatch: %v", err)
		}
	}
	evaluate()
	// From here on no CVE changes: only the list's changes select CVEs.
	if _, err := f.db.DB().ExecContext(ctx, `UPDATE cves SET date_modified_canonical = now() - interval '1 hour', date_match_inputs_changed = now() - interval '1 hour'`); err != nil {
		t.Fatalf("age corpus: %v", err)
	}

	put := func(components [][3]string) {
		t.Helper()
		var items []string
		for _, c := range components {
			items = append(items, fmt.Sprintf(`{"item_type":"package","ecosystem":%q,"package_name":%q,"version":%q}`, c[0], c[1], c[2]))
		}
		request(http.MethodPut, "/watchlists/"+list+"/items", `{"items":[`+strings.Join(items, ",")+`]}`, http.StatusOK)
	}
	django := testutil.DjangoAdvisory()
	f.db.MustIngest(t, ctx, django, "osv")
	for _, tc := range testutil.DjangoVersions {
		components := [][3]string{{"PyPI", "django", tc.Version}}
		put(components)
		evaluate()
		assertAlertsEqualCheck(t, f, tc.Version, components)
		got, ok := openAlerts(t, f)[django.CVEID]
		if tc.Verdict == "not_affected" {
			if ok {
				t.Errorf("unexpected alert on %s", tc.Version)
			}
			continue
		}
		if !ok || len(got.Rule.MatchedWatchlistItems) != 1 {
			t.Fatalf("%s: missing matched item", tc.Version)
		}
		item := got.Rule.MatchedWatchlistItems[0]
		if strOrEmpty(item.Verdict) != tc.Verdict || strOrEmpty(item.Reason) != tc.Reason {
			t.Errorf("%s: got %s %s", tc.Version, strOrEmpty(item.Verdict), strOrEmpty(item.Reason))
		}
	}
	put(old)
	evaluate()
	before := assertAlertsEqualCheck(t, f, "filled", old)
	put(upgraded)
	evaluate()
	after := assertAlertsEqualCheck(t, f, "upgraded", upgraded)
	if after >= before {
		t.Errorf("%d CVEs after the upgrade and %d before, want fewer", after, before)
	}
	put(old)
	evaluate()
	if again := assertAlertsEqualCheck(t, f, "downgraded", old); again != before {
		t.Errorf("%d CVEs after the downgrade, want %d again", again, before)
	}

	// Two versions of one package, one by package URL.
	request(http.MethodPut, "/watchlists/"+list+"/items", `{"items":[]}`, http.StatusOK)
	eco, name := old[1][0], old[1][1]
	request(http.MethodPost, "/watchlists/"+list+"/items", fmt.Sprintf(`{"item_type":"package","ecosystem":%q,"package_name":%q,"version":"99999.0.0"}`, eco, name), http.StatusCreated)
	answer := request(http.MethodPost, "/watchlists/"+list+"/items", `{"item_type":"package","purl":"pkg:npm/fastify@5.12.3"}`, http.StatusCreated)
	var entry watchlistItemEntry
	if err := json.Unmarshal(answer, &entry); err != nil {
		t.Fatalf("decode item: %v", err)
	}
	if strOrEmpty(entry.Ecosystem) != "npm" || strOrEmpty(entry.PackageName) != "fastify" || strOrEmpty(entry.Version) != "5.12.3" {
		t.Errorf("item added by package URL = %s, want npm fastify 5.12.3", answer)
	}
	request(http.MethodPost, "/watchlists/"+list+"/items", `{"item_type":"package","purl":"pkg:npm/fastify@5.12.4"}`, http.StatusCreated)
	request(http.MethodPost, "/watchlists/"+list+"/items", `{"item_type":"package","ecosystem":"npm","package_name":"fastify","version":"5.12.4"}`, http.StatusConflict)
	evaluate()
	assertAlertsEqualCheck(t, f, "two versions", [][3]string{{eco, name, "99999.0.0"}, {"npm", "fastify", "5.12.3"}, {"npm", "fastify", "5.12.4"}})
}
