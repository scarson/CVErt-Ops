// ABOUTME: cvert against one real server: the production handler over a test database, built through api.NewServer,
// ABOUTME: with orgs and keys made through the store and two golden records ingested through the merge pipeline.
package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/scarson/cvert-ops/internal/alert"
	"github.com/scarson/cvert-ops/internal/api"
	"github.com/scarson/cvert-ops/internal/auth"
	"github.com/scarson/cvert-ops/internal/config"
	"github.com/scarson/cvert-ops/internal/mcpserver"
	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// drupalCVE is stored from the golden OSV advisory DRUPAL-CORE-2018-002, whose
// drupal/core ranges hold 8.4.2, and is in the golden CISA KEV catalogue with
// known ransomware campaign use.
const drupalCVE = "CVE-2018-7600"

const drupalItem = `[{"ecosystem":"Packagist","name":"drupal/core","version":"8.4.2"}]`

// serverFixture is one real server over one database, with its org rate
// limiter's clock held still so that no bucket refills while the test runs.
type serverFixture struct {
	db     *testutil.TestDB
	ts     *httptest.Server
	checks atomic.Int32
	// logs holds what the server's alert evaluator logs.
	logs *testutil.CapturedLog
}

// cliKey is an API key with the org and key IDs it belongs to.
type cliKey struct {
	raw   string
	id    uuid.UUID
	orgID uuid.UUID
}

func newServerFixture(t *testing.T) *serverFixture {
	t.Helper()
	f := &serverFixture{db: testutil.NewTestDB(t), logs: &testutil.CapturedLog{}}
	ctx := context.Background()
	f.db.MustIngest(t, ctx, testutil.GoldenAdvisory(t, "osv", "DRUPAL-CORE-2018-002"), "osv")
	f.db.MustIngest(t, ctx, testutil.GoldenPatch(t, "kev", drupalCVE), "kev")
	frozen := time.Now()
	// Without an evaluator every dry-run answers 503.
	evaluator := alert.New(f.db.DB(), f.db.Store, alert.NewRuleCache(), slog.New(slog.NewJSONHandler(f.logs, nil)), 0)
	srv, err := api.NewServer(f.db.Store, &config.Config{JWTSecret: "cvert-cli-test-secret"}, //nolint:exhaustruct,gosec // test: only the JWT secret is needed; G101: a fixed secret of this test server, not a credential
		api.ServerDeps{OrgRateLimitClock: func() time.Time { return frozen }, AlertEvaluator: evaluator})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	t.Cleanup(srv.Close)
	handler := srv.Handler()
	f.ts = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/check") {
			f.checks.Add(1)
		}
		handler.ServeHTTP(w, r)
	}))
	t.Cleanup(f.ts.Close)
	return f
}

// newKey creates an org with one member and a full-scope member key of theirs.
func (f *serverFixture) newKey(t *testing.T) cliKey {
	t.Helper()
	ctx := context.Background()
	org := f.db.MustCreateOrg(t, ctx, "CLI Org "+uuid.NewString()[:8])
	user := f.db.MustCreateUser(t, ctx, uuid.NewString()+"@example.test", "CLI User", "fakehash", 1)
	f.db.MustCreateOrgMember(t, ctx, org.ID, user.ID, "member")
	raw, hash, err := auth.GenerateAPIKey()
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	key, err := f.db.CreateAPIKey(ctx, org.ID, user.ID, hash, "cli key", "member", "full", sql.NullTime{})
	if err != nil {
		t.Fatalf("create key: %v", err)
	}
	return cliKey{raw: raw, id: key.ID, orgID: org.ID}
}

// cli runs the command against the server with key.
func (f *serverFixture) cli(t *testing.T, key cliKey, stdin string, args ...string) cliResult {
	t.Helper()
	return runWith(t, key.raw, []string{"CVERT_URL=" + f.ts.URL, "CVERT_API_KEY=" + key.raw}, stdin, args...)
}

// direct sends one request with key, bypassing the command, and returns the
// body of its 200 answer.
func (f *serverFixture) direct(t *testing.T, key cliKey, method, path, body string) []byte {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), method, f.ts.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+key.raw)
	req.Header.Set("Content-Type", "application/json")
	resp, err := f.ts.Client().Do(req) //nolint:gosec // G704 false positive: the URL is the httptest server's
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close() //nolint:errcheck
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("%s %s: HTTP %d: %s", method, path, resp.StatusCode, raw)
	}
	return raw
}

func wantExit(t *testing.T, res cliResult, code int) {
	t.Helper()
	if res.code != code {
		t.Errorf("exit %d, want %d; stderr:\n%s", res.code, code, res.stderr)
	}
}

// TestCommandsAgainstARealServer runs each command's success path, comparing
// its output with the server's own answer, and the exit codes a real server
// gives. Its subtests share one server, which runs one check at a time, so
// they run one after another.
func TestCommandsAgainstARealServer(t *testing.T) {
	f := newServerFixture(t)
	reader := f.newKey(t)

	t.Run("whoami", func(t *testing.T) {
		key := f.newKey(t)
		res := f.cli(t, key, "", "whoami")
		wantExit(t, res, exitOK)
		if want := string(f.direct(t, key, http.MethodGet, "/api/v1/whoami", "")) + "\n"; res.stdout != want {
			t.Errorf("stdout = %s\nwant the server's answer %s", res.stdout, want)
		}
	})

	for _, tc := range []struct {
		name string
		args []string
		path string
	}{
		{"cves search", []string{"cves", "search", "--kev"}, "/api/v1/cves?in_cisa_kev=true"},
		{"cves get", []string{"cves", "get", drupalCVE}, "/api/v1/cves/" + drupalCVE},
		{"cves sources", []string{"cves", "sources", drupalCVE}, "/api/v1/cves/" + drupalCVE + "/sources"},
		{"cves fix-status", []string{"cves", "fix-status", drupalCVE}, "/api/v1/cves/" + drupalCVE + "/fix-status"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := f.cli(t, reader, "", tc.args...)
			wantExit(t, res, exitOK)
			want := string(f.direct(t, reader, http.MethodGet, tc.path, "")) + "\n"
			if res.stdout != want || !strings.Contains(res.stdout, drupalCVE) {
				t.Errorf("stdout = %s\nwant the server's answer, naming %s: %s", res.stdout, drupalCVE, want)
			}
		})
	}

	t.Run("empty search", func(t *testing.T) {
		res := f.cli(t, reader, "", "cves", "search", "--q", "zzqxnomatchzzqx")
		wantExit(t, res, exitOK)
		var page listPage
		if err := json.Unmarshal([]byte(res.stdout), &page); err != nil || page.Items == nil || len(page.Items) != 0 {
			t.Errorf("stdout = %q (%v), want an envelope with no item", res.stdout, err)
		}
	})

	t.Run("unknown CVE", func(t *testing.T) {
		res := f.cli(t, reader, "", "cves", "get", "CVE-1999-0001")
		wantExit(t, res, exitNotFound)
	})

	t.Run("check of 501 items", func(t *testing.T) {
		key := f.newKey(t)
		var b strings.Builder
		for i := range 501 {
			fmt.Fprintf(&b, "pkg:npm/cvert-cli-test-%d@1.0.0\n", i)
		}
		before := f.checks.Load()
		res := f.cli(t, key, b.String(), "check")
		wantExit(t, res, exitOK)
		if n := f.checks.Load() - before; n != 2 {
			t.Errorf("%d check requests, want 2", n)
		}
		out := decodeCheck(t, res.stdout)
		if len(out.Results) != 501 || len(out.Unanswered) != 0 || out.InputCoverage.Submitted != 501 || out.InputCoverage.Answered != 501 {
			t.Fatalf("%d results, %d unanswered, coverage %+v; want 501 answered", len(out.Results), len(out.Unanswered), out.InputCoverage)
		}
		for i, r := range out.Results {
			if r.Index != i {
				t.Fatalf("results[%d].index = %d, want %d", i, r.Index, i)
			}
		}
	})

	t.Run("check --fail-on kev", func(t *testing.T) {
		key := f.newKey(t)
		res := f.cli(t, key, drupalItem, "check", "--input", "json", "--fail-on", "kev")
		wantExit(t, res, exitPriorityTier)
		var got, want struct {
			Results []map[string]any `json:"results"`
		}
		if err := json.Unmarshal([]byte(res.stdout), &got); err != nil || len(got.Results) != 1 {
			t.Fatalf("stdout = %s (%v), want one result", res.stdout, err)
		}
		direct := f.direct(t, key, http.MethodPost, "/api/v1/orgs/"+key.orgID.String()+"/check", `{"items":`+drupalItem+`}`)
		if err := json.Unmarshal(direct, &want); err != nil || len(want.Results) != 1 {
			t.Fatalf("direct check = %s (%v)", direct, err)
		}
		if !reflect.DeepEqual(got.Results[0], want.Results[0]) {
			t.Errorf("result = %v\nwant the server's %v", got.Results[0], want.Results[0])
		}
		if got.Results[0]["status"] != "affected" || got.Results[0]["priority"] != "kev_ransomware" {
			t.Errorf("status %v, priority %v; want affected, kev_ransomware", got.Results[0]["status"], got.Results[0]["priority"])
		}
	})

	// The advisory names Ubuntu's source package php8.5, and the scan its installed package php8.5-cli.
	t.Run("check --input trivy of an Ubuntu image", func(t *testing.T) {
		f.db.MustIngest(t, context.Background(), testutil.GoldenAdvisory(t, "osv", "UBUNTU-CVE-2026-109618"), "osv")
		type answer struct {
			status                string
			affected, notAffected int
		}
		check := func(input string, args ...string) answer {
			res := f.cli(t, f.newKey(t), input, append([]string{"check"}, args...)...)
			wantExit(t, res, exitOK)
			var out struct {
				Results []struct {
					Status string `json:"status"`
					Counts struct {
						Affected    int `json:"affected"`
						NotAffected int `json:"not_affected"`
					} `json:"counts"`
				} `json:"results"`
			}
			if err := json.Unmarshal([]byte(res.stdout), &out); err != nil || len(out.Results) != 1 {
				t.Fatalf("stdout = %s (%v), want one result", res.stdout, err)
			}
			return answer{out.Results[0].Status, out.Results[0].Counts.Affected, out.Results[0].Counts.NotAffected}
		}
		report := func(revision string) string {
			return trivyReportOf(trivyTarget("os-pkgs", osPackage("php8.5-cli@8.5.4-"+revision,
				"pkg:deb/ubuntu/php8.5-cli@8.5.4-"+revision+"?arch=amd64&distro=ubuntu-26.04", `"SrcName":"php8.5","SrcVersion":"8.5.4","SrcRelease":"`+revision+`"`)))
		}
		if got := check(report("0ubuntu1.4"), "--input", "trivy"); got != (answer{"affected", 1, 0}) {
			t.Errorf("a version below the fix: %+v, want affected by the advisory", got)
		}
		if got := check(report("0ubuntu1.5"), "--input", "trivy"); got.status == "affected" || got.notAffected != 1 {
			t.Errorf("the fixed version: %+v, want not affected by the advisory", got)
		}
		if got := check("pkg:deb/ubuntu/php8.5-cli@8.5.4-0ubuntu1.4?arch=amd64&distro=ubuntu-26.04\n"); got != (answer{"cannot_evaluate", 0, 0}) {
			t.Errorf("the installed package's own URL: %+v, want no advisory found for it", got)
		}
	})

	t.Run("revoked key", func(t *testing.T) {
		key := f.newKey(t)
		if err := f.db.RevokeAPIKey(context.Background(), key.orgID, key.id); err != nil {
			t.Fatalf("revoke: %v", err)
		}
		wantExit(t, f.cli(t, key, "", "whoami"), exitAuthentication)
	})

	t.Run("suspended org", func(t *testing.T) {
		key := f.newKey(t)
		f.db.SetOrgSuspended(t, context.Background(), key.orgID, true)
		res := f.cli(t, key, "", "whoami")
		wantExit(t, res, exitPermission)
		if !strings.Contains(res.stderr, "suspended") {
			t.Errorf("stderr = %q, want it reported as suspension", res.stderr)
		}
	})

	t.Run("rate limited", func(t *testing.T) {
		key := f.newKey(t)
		var ident struct {
			Org struct {
				RateLimit struct {
					Burst int `json:"burst"`
				} `json:"rate_limit"`
			} `json:"org"`
		}
		if err := json.Unmarshal(f.direct(t, key, http.MethodGet, "/api/v1/whoami", ""), &ident); err != nil || ident.Org.RateLimit.Burst < 2 {
			t.Fatalf("whoami rate limit = %+v (%v), want a burst of at least 2", ident, err)
		}
		// One token is left: the command's whoami spends it, so its check is
		// the request the bucket refuses.
		for range ident.Org.RateLimit.Burst - 2 {
			f.direct(t, key, http.MethodGet, "/api/v1/whoami", "")
		}
		before := f.checks.Load()
		res := f.cli(t, key, drupalItem, "--max-wait", "0", "check", "--input", "json")
		wantExit(t, res, exitRateLimited)
		if n := f.checks.Load() - before; n != 1 {
			t.Errorf("%d check requests, want the one that was refused", n)
		}
		if !strings.Contains(res.stderr, "check-components: the server answered HTTP 429") || !strings.Contains(res.stderr, "type: urn:cvert:error:rate_limited") {
			t.Errorf("stderr = %q, want the check's own request refused as rate_limited", res.stderr)
		}
	})

	// Five polls of the feed through the CLI, each with its whoami: the
	// free tier's burst of 10 under the held limiter clock, and --max-wait 0
	// makes any extra request fail at once.
	t.Run("events", func(t *testing.T) {
		ctx := context.Background()
		key := f.newKey(t)
		rule, err := f.db.CreateAlertRule(ctx, key.orgID, store.CreateAlertRuleParams{
			Name:       "Python deps",
			Logic:      "and",
			Conditions: json.RawMessage(`[{"field":"cvss_v3_score","operator":"gte","value":0}]`),
			Status:     "active",
		})
		if err != nil {
			t.Fatalf("create rule: %v", err)
		}
		type entry struct {
			ID         string `json:"id"`
			Open       bool   `json:"last_match_state"`
			TimesFired int    `json:"times_fired"`
		}
		poll := func(t *testing.T, after string) ([]entry, *string, []json.RawMessage) {
			t.Helper()
			args := []string{"--max-wait", "0", "events", "list"}
			if after != "" {
				args = append(args, "--after", after)
			}
			res := f.cli(t, key, "", args...)
			wantExit(t, res, exitOK)
			var page struct {
				Items      []json.RawMessage `json:"items"`
				NextCursor *string           `json:"next_cursor"`
			}
			if err := json.Unmarshal([]byte(res.stdout), &page); err != nil {
				t.Fatalf("stdout %q: %v", res.stdout, err)
			}
			entries := make([]entry, len(page.Items))
			for i, raw := range page.Items {
				if err := json.Unmarshal(raw, &entries[i]); err != nil {
					t.Fatalf("item %d: %v", i, err)
				}
			}
			if page.NextCursor == nil {
				t.Fatalf("stdout %q has no next_cursor", res.stdout)
			}
			return entries, page.NextCursor, page.Items
		}
		record := func() {
			if _, _, err := f.db.RecordAlertEvent(ctx, key.orgID, rule.ID, drupalCVE, "hash-1", testutil.FirePayload(drupalCVE), nil); err != nil {
				t.Fatalf("record: %v", err)
			}
		}

		record()
		got, c1, raw := poll(t, "")
		if len(got) != 1 || !got[0].Open {
			t.Fatalf("first poll %+v, want one open event", got)
		}
		t.Logf("one event entry, expanded, is %d bytes", len(raw[0]))
		eventID := got[0].ID

		if _, err := f.db.ResolveAlertEvent(ctx, rule.ID, key.orgID, drupalCVE, nil, nil); err != nil {
			t.Fatalf("resolve: %v", err)
		}
		got, c2, _ := poll(t, *c1)
		if len(got) != 1 || got[0].ID != eventID || got[0].Open {
			t.Fatalf("poll after the resolve %+v, want the same event closed", got)
		}

		record()
		got, c3, _ := poll(t, *c2)
		if len(got) != 1 || got[0].ID != eventID || !got[0].Open || got[0].TimesFired != 2 {
			t.Fatalf("poll after the reopen %+v, want the same event open, fired twice", got)
		}

		got, replay, _ := poll(t, *c1)
		if len(got) != 1 || got[0].ID != eventID || !got[0].Open || *replay != *c3 {
			t.Fatalf("replay after C1: %+v with cursor %s, want the event once, open, and cursor %s", got, *replay, *c3)
		}

		got, again, _ := poll(t, *c3)
		if len(got) != 0 || *again != *c3 {
			t.Fatalf("poll after C3: %+v with cursor %s, want nothing and %s back", got, *again, *c3)
		}
	})

	// Five watchlist writes through the CLI, each with its whoami: the free
	// tier's burst of 10 under the held limiter clock, and --max-wait 0 makes
	// any extra request fail at once. The stored items are read through the
	// store, which spends no HTTP token.
	t.Run("watchlists", func(t *testing.T) {
		ctx := context.Background()
		key := f.newKey(t)
		wl, err := f.db.CreateWatchlist(ctx, key.orgID, uuid.NullUUID{}, "scanner", sql.NullString{})
		if err != nil {
			t.Fatalf("create watchlist: %v", err)
		}
		const cveA, cveB = "CVE-2024-3094", "CVE-2021-44228"
		seed := func(p store.CreateWatchlistItemParams) uuid.UUID {
			item, err := f.db.CreateWatchlistItem(ctx, key.orgID, wl.ID, p)
			if err != nil || item == nil {
				t.Fatalf("seed item: %v", err)
			}
			return item.ID
		}
		pkgID := seed(store.CreateWatchlistItemParams{ItemType: "package", Ecosystem: ptr("npm"), PackageName: ptr("left-pad")})
		cpeID := seed(store.CreateWatchlistItemParams{ItemType: "cpe", CpeNormalized: ptr("cpe:2.3:a:acme:widget")})
		seed(store.CreateWatchlistItemParams{ItemType: "cve", CveID: ptr(cveA)})
		stored := func(t *testing.T) (ids map[string]uuid.UUID, cves []string) {
			t.Helper()
			items, err := f.db.ListWatchlistItems(ctx, key.orgID, wl.ID, nil, nil, 100)
			if err != nil {
				t.Fatalf("list items: %v", err)
			}
			ids = map[string]uuid.UUID{}
			for _, it := range items {
				ids[string(it.ItemType)+":"+it.Ecosystem.String+it.PackageName.String+it.CpeNormalized.String+it.CveID.String] = it.ID
				if it.CveID.Valid {
					cves = append(cves, it.CveID.String)
				}
			}
			slices.Sort(cves)
			return ids, cves
		}
		wlID := wl.ID.String()
		// holdsAandB checks the store holds exactly CVEs A and B beside the
		// seeded package and CPE, which keep their original IDs.
		holdsAandB := func(t *testing.T, after string) {
			t.Helper()
			ids, cves := stored(t)
			if !slices.Equal(cves, []string{cveB, cveA}) || ids["package:npmleft-pad"] != pkgID || ids["cpe:cpe:2.3:a:acme:widget"] != cpeID || len(ids) != 4 {
				t.Fatalf("after %s: stored items %v with CVEs %v, want the package and CPE with their IDs, and A and B", after, ids, cves)
			}
		}
		counts := func(t *testing.T, res cliResult) map[string]int {
			t.Helper()
			var c map[string]int
			if err := json.Unmarshal([]byte(res.stdout), &c); err != nil {
				t.Fatalf("stdout %q: %v", res.stdout, err)
			}
			return c
		}

		res := f.cli(t, key, cveA+"\n"+cveB+"\n", "--max-wait", "0", "watchlists", "items", "replace", wlID, "--cves", "-")
		wantExit(t, res, exitOK)
		if c := counts(t, res); c["added"] != 1 || c["unchanged"] != 1 || c["removed"] != 0 {
			t.Errorf("first replace counts %v, want added 1, unchanged 1, removed 0", c)
		}
		holdsAandB(t, "the first replace")

		res = f.cli(t, key, cveA+"\n"+cveB+"\n", "--max-wait", "0", "watchlists", "items", "replace", wlID, "--cves", "-")
		wantExit(t, res, exitOK)
		if c := counts(t, res); c["added"] != 0 || c["unchanged"] != 2 || c["removed"] != 0 {
			t.Errorf("second replace counts %v, want added 0, unchanged 2, removed 0", c)
		}
		holdsAandB(t, "the second replace")

		res = f.cli(t, key, "", "--max-wait", "0", "watchlists", "items", "add", wlID, "--cve", cveB)
		wantExit(t, res, exitOK)
		var added struct {
			Added          []json.RawMessage `json:"added"`
			AlreadyPresent []map[string]any  `json:"already_present"`
		}
		if err := json.Unmarshal([]byte(res.stdout), &added); err != nil || len(added.Added) != 0 || len(added.AlreadyPresent) != 1 ||
			added.AlreadyPresent[0]["cve_id"] != cveB {
			t.Errorf("add of a present CVE printed %q (%v), want it already present", res.stdout, err)
		}
		holdsAandB(t, "the add of a present CVE")

		res = f.cli(t, key, "", "--max-wait", "0", "watchlists", "items", "replace", wlID, "--cves", "-", "--allow-empty")
		wantExit(t, res, exitOK)
		if c := counts(t, res); c["removed"] != 2 || c["added"] != 0 || c["unchanged"] != 0 {
			t.Errorf("clearing the CVEs printed counts %v, want removed 2", c)
		}
		ids, cves := stored(t)
		if len(cves) != 0 || ids["package:npmleft-pad"] != pkgID || ids["cpe:cpe:2.3:a:acme:widget"] != cpeID || len(ids) != 2 {
			t.Fatalf("stored items %v with CVEs %v, want the package and CPE with their original IDs and no CVE", ids, cves)
		}

		member, err := f.db.GetOrgAPIKey(ctx, key.orgID, key.id)
		if err != nil || member == nil {
			t.Fatalf("read the member key: %v", err)
		}
		raw, hash, err := auth.GenerateAPIKey()
		if err != nil {
			t.Fatalf("generate key: %v", err)
		}
		viewer, err := f.db.CreateAPIKey(ctx, key.orgID, member.CreatedByUserID, hash, "viewer key", "viewer", "full", sql.NullTime{})
		if err != nil {
			t.Fatalf("create viewer key: %v", err)
		}
		before, _ := stored(t)
		res = f.cli(t, cliKey{raw: raw, id: viewer.ID, orgID: key.orgID}, "", "--max-wait", "0", "watchlists", "items", "add", wlID, "--cve", cveA)
		wantExit(t, res, exitPermission)
		if after, _ := stored(t); !maps.Equal(after, before) {
			t.Errorf("after the viewer's refused add, stored items %v, want them unchanged: %v", after, before)
		}
	})

	// One cvert mcp session: whoami at startup and five org-scoped tool calls, so six of the
	// free tier's burst of 10 under the held limiter clock. The tool list, a tool that is not
	// offered and an advisory spend none.
	t.Run("stdio", func(t *testing.T) {
		ctx := context.Background()
		key := f.newKey(t)
		wl, err := f.db.CreateWatchlist(ctx, key.orgID, uuid.NullUUID{}, "agent", sql.NullString{})
		if err != nil {
			t.Fatalf("create watchlist: %v", err)
		}
		r := startMCP(t, f.ts.URL, mcpOptions{key: key.raw, args: []string{"--enable-write-tool", mcpserver.ToolAddWatchlistItem}})
		session := r.client(t)

		offered := slices.Sorted(slices.Values(append([]string{mcpserver.ToolAddWatchlistItem}, memberReadTools...)))
		if names := toolNames(t, session); !slices.Equal(names, offered) {
			t.Errorf("tools %q, want %q", names, offered)
		}
		if res, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: mcpserver.ToolRemoveWatchlistItem,
			Arguments: map[string]any{"watchlist_id": wl.ID.String(), "item_id": uuid.NewString()}}); err == nil {
			t.Errorf("remove_watchlist_item, not enabled: %+v, want an unknown tool", res)
		}
		succeed := func(name string, args map[string]any) map[string]any {
			t.Helper()
			res, got := toolCall(t, session, name, args)
			if res.IsError {
				t.Fatalf("%s: %v", name, got)
			}
			return got
		}
		if got := fmt.Sprint(succeed(mcpserver.ToolWhoami, nil)); !strings.Contains(got, key.orgID.String()) {
			t.Errorf("whoami %s, want org %s", got, key.orgID)
		}
		if got := succeed(mcpserver.ToolGetAdvisory, map[string]any{"id": drupalCVE}); got["id"] != drupalCVE || got["url"] != f.ts.URL+"/cves/"+drupalCVE {
			t.Errorf("get_advisory %v, want %s with a link to the server", got, drupalCVE)
		}
		if got := fmt.Sprint(succeed(mcpserver.ToolListWatchlists, nil)); !strings.Contains(got, wl.ID.String()) {
			t.Errorf("list_watchlists %s, want watchlist %s", got, wl.ID)
		}
		add := map[string]any{"watchlist_id": wl.ID.String(), "cve_id": drupalCVE}
		for _, already := range []bool{false, true} {
			if got := succeed(mcpserver.ToolAddWatchlistItem, add); got["already_present"] != already {
				t.Errorf("add_watchlist_item %v, want already_present %v", got, already)
			}
		}
		if items, ok := succeed(mcpserver.ToolListWatchlistItems, map[string]any{"watchlist_id": wl.ID.String()})["items"].([]any); !ok || len(items) != 1 {
			t.Errorf("list_watchlist_items %v, want the one item", items)
		}
		_ = r.stdin.Close()
		r.ended(t, exitOK, "")

		for range 4 {
			f.direct(t, key, http.MethodGet, "/api/v1/whoami", "")
		}
		wantExit(t, f.cli(t, key, "", "--max-wait", "0", "whoami"), exitRateLimited)
	})

	// Five rule commands through the CLI, each with its whoami: the free
	// tier's burst of 10 under the held limiter clock, and --max-wait 0 makes
	// any extra request fail at once. The rule is created through the store,
	// which spends no HTTP token.
	t.Run("rules", func(t *testing.T) {
		ctx := context.Background()
		key := f.newKey(t)
		const conditions = `[{"field":"cve_id","operator":"eq","value":"` + drupalCVE + `"}]`
		rule, err := f.db.CreateAlertRule(ctx, key.orgID, store.CreateAlertRuleParams{
			Name:       "Drupal",
			Logic:      "and",
			Conditions: json.RawMessage(conditions),
			Status:     "active",
		})
		if err != nil {
			t.Fatalf("create rule: %v", err)
		}
		decode := func(t *testing.T, res cliResult, v any) {
			t.Helper()
			if err := json.Unmarshal([]byte(res.stdout), v); err != nil {
				t.Fatalf("stdout %q: %v", res.stdout, err)
			}
		}

		res := f.cli(t, key, "", "--max-wait", "0", "rules", "list")
		wantExit(t, res, exitOK)
		var page struct {
			Items []struct {
				ID     string `json:"id"`
				Status string `json:"status"`
			} `json:"items"`
		}
		decode(t, res, &page)
		if len(page.Items) != 1 || page.Items[0].ID != rule.ID.String() || page.Items[0].Status != "active" {
			t.Errorf("rules list %+v, want the one active rule %s", page.Items, rule.ID)
		}

		type validation struct {
			Valid  bool              `json:"valid"`
			Errors []json.RawMessage `json:"errors"`
		}
		unsaved := `{"logic":"and","conditions":` + conditions + `,"watchlist_ids":[]}`
		res = f.cli(t, key, unsaved, "--max-wait", "0", "rules", "validate")
		wantExit(t, res, exitOK)
		var v validation
		decode(t, res, &v)
		if !v.Valid || len(v.Errors) != 0 {
			t.Errorf("validation of a valid rule: %s", res.stdout)
		}

		type dryRun struct {
			MatchCount int64 `json:"match_count"`
			Partial    bool  `json:"partial"`
			Lookback   *struct {
				Days    int64  `json:"days"`
				Total   *int64 `json:"total"`
				Partial bool   `json:"partial"`
			} `json:"lookback"`
		}
		res = f.cli(t, key, "", "--max-wait", "0", "rules", "dry-run", rule.ID.String(), "--lookback-days", "30")
		wantExit(t, res, exitOK)
		var saved dryRun
		decode(t, res, &saved)
		if saved.MatchCount != 1 || saved.Partial || saved.Lookback == nil || saved.Lookback.Days != 30 || saved.Lookback.Partial ||
			saved.Lookback.Total == nil || *saved.Lookback.Total != 0 {
			t.Errorf("saved rule's dry-run %s, want one match and none of it in a complete 30-day look-back", res.stdout)
		}

		res = f.cli(t, key, unsaved, "--max-wait", "0", "rules", "dry-run", "--file", "-")
		wantExit(t, res, exitOK)
		var fromFile dryRun
		decode(t, res, &fromFile)
		if fromFile.MatchCount != 1 || fromFile.Partial || fromFile.Lookback != nil {
			t.Errorf("unsaved rule's dry-run %s, want one match and no look-back", res.stdout)
		}

		invalid := `{"logic":"and","conditions":[{"field":"no_such_field","operator":"eq","value":"x"}],"watchlist_ids":[]}`
		res = f.cli(t, key, invalid, "--max-wait", "0", "rules", "validate")
		wantExit(t, res, exitRuleInvalid)
		v = validation{}
		decode(t, res, &v)
		if v.Valid || len(v.Errors) == 0 {
			t.Errorf("validation of an unknown field: %s", res.stdout)
		}

		if records := f.logs.JSONRecords(t, "level", "ERROR"); len(records) != 0 {
			t.Errorf("the evaluator logged errors: %v", records)
		}
	})
}
