// ABOUTME: Tests that the Red Hat feed refreshes a CVE Red Hat changed and finds one added late with an old date.
// ABOUTME: Drives the real Red Hat adapter and merge pipeline against a fake Security Data API and changes.csv.
package ingest

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/scarson/cvert-ops/internal/merge"
	"github.com/scarson/cvert-ops/internal/store"
	generated "github.com/scarson/cvert-ops/internal/store/generated"
	"github.com/scarson/cvert-ops/internal/testutil"
	"github.com/scarson/cvert-ops/internal/testutil/reroute"
)

// fakeRedHatCVE is one CVE Red Hat publishes. A CVE with a VEX file and no
// inAPI is listed in changes.csv while the Security Data API answers 404.
type fakeRedHatCVE struct {
	publicDate string // YYYY-MM-DD
	changed    time.Time
	advisory   string // the fix advisory; empty while the product is only affected
	inAPI      bool
}

// fakeRedHat serves the Security Data API's list and details, and changes.csv.
// Like the real list, it filters `after` on public_date and lists newest first.
// Every CVE is on list page 1.
type fakeRedHat struct {
	mu   sync.Mutex
	cves map[string]fakeRedHatCVE
}

func (f *fakeRedHat) set(id string, c fakeRedHatCVE) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cves[id] = c
}

func (f *fakeRedHat) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	const api = "/hydra/rest/securitydata/"
	switch r.URL.Path {
	case api + "cve.json":
		type entry struct {
			CVE        string `json:"CVE"`
			PublicDate string `json:"public_date"`
		}
		entries := []entry{}
		for id, c := range f.cves {
			if c.inAPI && c.publicDate > r.URL.Query().Get("after") && r.URL.Query().Get("page") == "1" {
				entries = append(entries, entry{id, c.publicDate + "T00:00:00Z"})
			}
		}
		slices.SortFunc(entries, func(a, b entry) int { return strings.Compare(b.PublicDate, a.PublicDate) })
		_ = json.NewEncoder(w).Encode(entries)
	case "/data/csaf/v2/vex/changes.csv":
		type row struct {
			path    string
			changed time.Time
		}
		var rows []row
		for id, c := range f.cves {
			rows = append(rows, row{id[4:8] + "/" + strings.ToLower(id) + ".json", c.changed})
		}
		slices.SortFunc(rows, func(a, b row) int { return b.changed.Compare(a.changed) })
		for _, row := range rows {
			_, _ = fmt.Fprintf(w, "%q,%q\n", row.path, row.changed.Format("2006-01-02T15:04:05-07:00"))
		}
	default:
		id, ok := strings.CutPrefix(strings.TrimSuffix(r.URL.Path, ".json"), api+"cve/")
		c := f.cves[id]
		if !ok || !c.inAPI {
			http.Error(w, `{"message":"Not Found"}`, http.StatusNotFound)
			return
		}
		detail := map[string]any{
			"name":            id,
			"threat_severity": "Important",
			"public_date":     c.publicDate + "T00:00:00Z",
			"details":         []string{"A flaw in " + id},
		}
		const product, cpe = "Red Hat Enterprise Linux 9", "cpe:/o:redhat:enterprise_linux:9"
		if c.advisory == "" {
			detail["package_state"] = []map[string]string{{"product_name": product, "fix_state": "Affected", "package_name": "grub2", "cpe": cpe}}
		} else {
			detail["affected_release"] = []map[string]string{{"product_name": product, "release_date": c.changed.Format(time.RFC3339), "advisory": c.advisory, "package": "grub2-0:2.06-1.el9", "cpe": cpe}}
		}
		_ = json.NewEncoder(w).Encode(detail)
	}
}

// redHatFixState returns the stored fix state and fix advisories of a CVE.
func redHatFixState(t *testing.T, db *testutil.TestDB, cveID string) (state string, advisories []string) {
	t.Helper()
	row, err := generated.New(db.DB()).GetVendorEnrichment(context.Background(),
		generated.GetVendorEnrichmentParams{CveID: cveID, SourceName: "redhat"})
	if err != nil {
		t.Fatalf("Red Hat enrichment of %s: %v", cveID, err)
	}
	var data struct {
		AffectedRelease []struct {
			Advisory string `json:"advisory"`
		} `json:"affected_release"`
		PackageState []struct {
			FixState string `json:"fix_state"`
		} `json:"package_state"`
	}
	if err := json.Unmarshal(row.Enrichment, &data); err != nil {
		t.Fatalf("unmarshal enrichment of %s: %v", cveID, err)
	}
	for _, r := range data.AffectedRelease {
		advisories = append(advisories, r.Advisory)
	}
	for _, p := range data.PackageState {
		state = p.FixState
	}
	return state, advisories
}

func runRedHatFeed(t *testing.T, db *testutil.TestDB, upstream *fakeRedHat) {
	t.Helper()
	srv := httptest.NewServer(upstream)
	defer srv.Close()
	handler := handlerWithStore(db.Store, db.Store, &http.Client{Transport: reroute.To(srv.URL)}, merge.Ingest, BuiltInAdapters(), nil, nil)
	payload, _ := json.Marshal(Payload{FeedName: "redhat"})
	if err := handler(context.Background(), payload); err != nil {
		t.Fatalf("Red Hat feed run: %v", err)
	}
}

// After the first walk, a run merges what Red Hat changed since: a stored CVE
// that gained a fix advisory, and a CVE Red Hat added late with an old public
// date. A changed CVE the Security Data API does not hold is passed over.
func TestFeedHandler_RedHatRefreshesChangedAndLateAddedCVEs(t *testing.T) {
	db := testutil.NewTestDB(t)
	testutil.CaptureDefaultLog(t, testutil.TextLog, nil)

	walked := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	upstream := &fakeRedHat{cves: map[string]fakeRedHatCVE{
		"CVE-2026-92728": {publicDate: "2026-12-04", changed: walked, inAPI: true},
	}}
	runRedHatFeed(t, db, upstream)
	if state, advisories := redHatFixState(t, db, "CVE-2026-92728"); state != "Affected" || len(advisories) != 0 {
		t.Fatalf("after the first walk: state %q, advisories %v, want Affected and none", state, advisories)
	}

	changed := walked.Add(29 * time.Hour)
	upstream.set("CVE-2026-92728", fakeRedHatCVE{publicDate: "2026-12-04", changed: changed, advisory: "RHSA-2026:120575", inAPI: true})
	upstream.set("CVE-2025-10001", fakeRedHatCVE{publicDate: "2025-03-01", changed: changed.Add(time.Minute), inAPI: true})
	upstream.set("CVE-2026-10002", fakeRedHatCVE{publicDate: "2026-12-20", changed: changed.Add(2 * time.Minute)})
	runRedHatFeed(t, db, upstream)

	if state, advisories := redHatFixState(t, db, "CVE-2026-92728"); state != "" || !slices.Equal(advisories, []string{"RHSA-2026:120575"}) {
		t.Errorf("changed CVE: state %q, advisories %v, want only the fix RHSA-2026:120575", state, advisories)
	}
	if cve, err := db.GetCVE(context.Background(), "CVE-2025-10001"); err != nil || cve == nil {
		t.Errorf("late-added CVE with an old public date: %v, %v, want it stored", cve, err)
	}
	if cve, err := db.GetCVE(context.Background(), "CVE-2026-10002"); err != nil || cve != nil {
		t.Errorf("CVE the API answers 404 for: %v, %v, want none stored", cve, err)
	}
}

// storedRedHatCVE is what the store holds of a CVE that a merge of the same data
// must leave alone. rawPayloads counts the merges.
type storedRedHatCVE struct {
	cve         generated.CVE
	sources     []generated.CveSource
	enrichment  generated.CveVendorEnrichment
	rawPayloads int
}

// Each pass starts 48 hours before the newest change, so a run reads again CVEs
// that did not change. Their rows and times stay as they are, and with them the
// hashes and date_modified_canonical that alert evaluation goes by.
func TestFeedHandler_RedHatUnchangedCVEReadAgainKeepsItsRow(t *testing.T) {
	db := testutil.NewTestDB(t)
	testutil.CaptureDefaultLog(t, testutil.TextLog, nil)
	const id = "CVE-2026-92728"
	read := func() (s storedRedHatCVE) {
		t.Helper()
		ctx := context.Background()
		q := generated.New(db.DB())
		var err error
		if s.cve, err = q.GetCVE(ctx, id); err != nil {
			t.Fatalf("GetCVE: %v", err)
		}
		if s.sources, err = q.GetAllCVESources(ctx, id); err != nil {
			t.Fatalf("GetAllCVESources: %v", err)
		}
		if s.enrichment, err = q.GetVendorEnrichment(ctx, generated.GetVendorEnrichmentParams{CveID: id, SourceName: "redhat"}); err != nil {
			t.Fatalf("GetVendorEnrichment: %v", err)
		}
		if err = db.DB().QueryRowContext(ctx, "SELECT count(*) FROM cve_raw_payloads WHERE cve_id = $1", id).Scan(&s.rawPayloads); err != nil {
			t.Fatalf("count raw payloads: %v", err)
		}
		return s
	}

	upstream := &fakeRedHat{cves: map[string]fakeRedHatCVE{
		id: {publicDate: "2026-12-04", changed: time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC), advisory: "RHSA-2026:120575", inAPI: true},
	}}
	runRedHatFeed(t, db, upstream)
	first := read()
	runRedHatFeed(t, db, upstream)
	second := read()

	if second.rawPayloads != first.rawPayloads+1 {
		t.Fatalf("raw payloads = %d after %d, want one more: the CVE was not read again", second.rawPayloads, first.rawPayloads)
	}
	second.rawPayloads = first.rawPayloads
	if !reflect.DeepEqual(second, first) {
		t.Errorf("stored CVE after the second read = %+v\nwant it unchanged: %+v", second, first)
	}
}

// A stored cursor with no position in changes.csv says nothing about which
// stored CVEs are current, so the next run walks the full list again.
func TestFeedHandler_RedHatCursorWithoutAChangePositionWalksAgain(t *testing.T) {
	for _, cursor := range []string{
		`{"after_date":"2026-12-21","caught_up":true}`,
		`{"after_date":"2026-12-21","page":7,"caught_up":true}`,
		`{"after_date":"","page":7}`,
	} {
		t.Run(cursor, func(t *testing.T) {
			db := testutil.NewTestDB(t)
			testutil.CaptureDefaultLog(t, testutil.TextLog, nil)
			if err := db.UpsertFeedSyncState(context.Background(), store.FeedSyncState{
				FeedName: "redhat", CursorJSON: json.RawMessage(cursor),
			}); err != nil {
				t.Fatalf("store the cursor: %v", err)
			}
			upstream := &fakeRedHat{cves: map[string]fakeRedHatCVE{
				"CVE-2026-92728": {publicDate: "2026-12-04", changed: time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC), advisory: "RHSA-2026:120575", inAPI: true},
			}}
			runRedHatFeed(t, db, upstream)
			if _, advisories := redHatFixState(t, db, "CVE-2026-92728"); !slices.Equal(advisories, []string{"RHSA-2026:120575"}) {
				t.Errorf("advisories = %v, want RHSA-2026:120575", advisories)
			}
		})
	}
}
