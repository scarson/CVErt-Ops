// ABOUTME: Integration tests for watchlist item upkeep: audit entries and the duplicate problem type for
// ABOUTME: single-item writes, the item_type filter, the 413 for an oversized body, and PUT .../cve-items.
package api

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/audit"
	"github.com/scarson/cvert-ops/internal/auth"
	"github.com/scarson/cvert-ops/internal/testutil"
)

func doReplaceWatchlistCVEItems(t *testing.T, ctx context.Context, ts *httptest.Server, accessToken, orgID, watchlistID, body string) (int, []byte) {
	t.Helper()
	req, _ := http.NewRequestWithContext(ctx, http.MethodPut,
		ts.URL+"/api/v1/orgs/"+orgID+"/watchlists/"+watchlistID+"/cve-items",
		bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Cookie", "access_token="+accessToken)
	req.Header.Set("X-Requested-By", "CVErt-Ops")
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("replace watchlist cve items: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read cve items response: %v", err)
	}
	return resp.StatusCode, respBody
}

func mustReplaceCVEItems(t *testing.T, ctx context.Context, ts *httptest.Server, token, orgID, watchlistID, body string) replaceCounts {
	t.Helper()
	status, respBody := doReplaceWatchlistCVEItems(t, ctx, ts, token, orgID, watchlistID, body)
	if status != http.StatusOK {
		t.Fatalf("replace cve items: got %d, want 200 (body %s)", status, respBody)
	}
	var counts replaceCounts
	if err := json.Unmarshal(respBody, &counts); err != nil {
		t.Fatalf("decode cve items response: %v", err)
	}
	return counts
}

func cveIDsBody(ids ...string) string {
	quoted := make([]string, 0, len(ids))
	for _, id := range ids {
		quoted = append(quoted, fmt.Sprintf("%q", id))
	}
	return `{"cve_ids":[` + strings.Join(quoted, ",") + `]}`
}

// listedItems returns the raw entries on the first page of the watchlist, keyed by item ID.
func listedItems(t *testing.T, ctx context.Context, ts *httptest.Server, token, orgID, watchlistID string) map[string]json.RawMessage {
	t.Helper()
	resp := doListWatchlistItems(t, ctx, ts, token, orgID, watchlistID)
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("list items: got %d, want 200", resp.StatusCode)
	}
	var listed struct {
		Items []json.RawMessage `json:"items"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&listed); err != nil {
		t.Fatalf("decode items: %v", err)
	}
	byID := make(map[string]json.RawMessage, len(listed.Items))
	for _, raw := range listed.Items {
		var item struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(raw, &item); err != nil {
			t.Fatalf("decode item: %v", err)
		}
		byID[item.ID] = raw
	}
	return byID
}

// splitByType returns the listed CVE IDs, sorted, and the raw entries of every other item by ID.
func splitByType(t *testing.T, items map[string]json.RawMessage) (cveIDs []string, others map[string]string) {
	t.Helper()
	others = map[string]string{}
	for id, raw := range items {
		var item struct {
			ItemType string `json:"item_type"`
			CveID    string `json:"cve_id"`
		}
		if err := json.Unmarshal(raw, &item); err != nil {
			t.Fatalf("decode item: %v", err)
		}
		if item.ItemType == "cve" {
			cveIDs = append(cveIDs, item.CveID)
		} else {
			others[id] = string(raw)
		}
	}
	slices.Sort(cveIDs)
	return cveIDs, others
}

// busyWatchlistFixture is watchlistFixture for a test that sends more requests than the free
// tier's burst allows. It lifts the org's API rate limit before the first org request, which
// caches the org's tier, so no request is answered 429 before the checks under test.
func busyWatchlistFixture(t *testing.T, ctx context.Context, db *testutil.TestDB, ts *httptest.Server, email string) (token, orgID, watchlistID string) {
	t.Helper()
	reg := doRegister(t, ctx, ts, email, "test-password-1234")
	if _, err := db.DB().ExecContext(ctx,
		`UPDATE organizations SET tier_overrides = '{"api_rate_limit": 100000}' WHERE id = $1`, reg.OrgID); err != nil {
		t.Fatalf("raise rate limit: %v", err)
	}
	login := doLogin(t, ctx, ts, email, "test-password-1234")
	defer login.Body.Close() //nolint:errcheck,gosec // G104
	token = cookieValue(login, "access_token")

	create := doCreateWatchlist(t, ctx, ts, token, reg.OrgID, `{"name":"Scanner findings"}`)
	defer create.Body.Close() //nolint:errcheck,gosec // G104
	return token, reg.OrgID, decodeID(t, mustReadAll(t, create.Body))
}

// problemOf decodes a problem response body's type, status and error locations.
func problemOf(t *testing.T, body []byte) (problemType string, detail string, locations []string) {
	t.Helper()
	var problem struct {
		Type   string `json:"type"`
		Detail string `json:"detail"`
		Errors []struct {
			Location string `json:"location"`
		} `json:"errors"`
	}
	if err := json.Unmarshal(body, &problem); err != nil {
		t.Fatalf("decode problem %s: %v", body, err)
	}
	for _, e := range problem.Errors {
		locations = append(locations, e.Location)
	}
	return problem.Type, problem.Detail, locations
}

const mixedItemsBody = `{"items":[
	{"item_type":"cve","cve_id":"CVE-2024-0001"},
	{"item_type":"cve","cve_id":"CVE-2024-0002"},
	{"item_type":"package","ecosystem":"npm","package_name":"express","namespace":"@corp"},
	{"item_type":"cpe","cpe_normalized":"cpe:2.3:a:vendor:product:1.0:*:*:*:*:*:*:*"}]}`

// keyRequest sends one request with an API key and returns the status and body.
func keyRequest(t *testing.T, ctx context.Context, ts *httptest.Server, method, url, key, body string) (int, []byte) {
	t.Helper()
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req, _ := http.NewRequestWithContext(ctx, method, url, reader)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Authorization", "Bearer "+key)
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	return resp.StatusCode, mustReadAll(t, resp.Body)
}

// TestWatchlistItemWrites_Audited checks that a successful single add and a successful single
// remove each write one audit entry naming the acting API key, the watchlist, the item and its
// type, and nothing that describes the item; refused writes add no entry.
func TestWatchlistItemWrites_Audited(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts, aw := newAuditServer(t, db)
	const email = "audit-items@example.com"
	_, orgID, wlID := watchlistFixture(t, ctx, ts, email)

	user, err := db.GetUserByEmail(ctx, email)
	if err != nil || user == nil {
		t.Fatalf("get user: %v", err)
	}
	rawKey, keyHash, err := auth.GenerateAPIKey()
	if err != nil {
		t.Fatalf("generate api key: %v", err)
	}
	key, err := db.CreateAPIKey(ctx, uuid.MustParse(orgID), user.ID, keyHash, "scanner sync", "member", "watch", sql.NullTime{})
	if err != nil {
		t.Fatalf("create api key: %v", err)
	}

	items := ts.URL + "/api/v1/orgs/" + orgID + "/watchlists/" + wlID + "/items"
	const item = `{"item_type":"package","ecosystem":"npm","package_name":"internal-billing","namespace":"@corp"}`
	status, body := keyRequest(t, ctx, ts, http.MethodPost, items, rawKey, item)
	if status != http.StatusCreated {
		t.Fatalf("create item: got %d, want 201 (body %s)", status, body)
	}
	itemID := decodeID(t, body)

	// Refused writes: a duplicate add, and removes of an unknown and of an already removed item.
	if status, _ := keyRequest(t, ctx, ts, http.MethodPost, items, rawKey, item); status != http.StatusConflict {
		t.Errorf("duplicate add: got %d, want 409", status)
	}
	if status, _ := keyRequest(t, ctx, ts, http.MethodDelete, items+"/"+uuid.NewString(), rawKey, ""); status != http.StatusNotFound {
		t.Errorf("remove unknown item: got %d, want 404", status)
	}
	if status, _ := keyRequest(t, ctx, ts, http.MethodDelete, items+"/"+itemID, rawKey, ""); status != http.StatusNoContent {
		t.Fatalf("remove item: got %d, want 204", status)
	}
	if status, _ := keyRequest(t, ctx, ts, http.MethodDelete, items+"/"+itemID, rawKey, ""); status != http.StatusNotFound {
		t.Errorf("remove removed item: got %d, want 404", status)
	}

	aw.Flush()
	rows, err := db.DB().QueryContext(ctx, `
		SELECT action, success, entity_id, COALESCE(api_key_id::text, ''), COALESCE(metadata::text, ''), row_to_json(a)::text
		FROM audit_log a
		WHERE org_id = $1 AND entity_type = 'watchlist_item'`, orgID)
	if err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	defer rows.Close() //nolint:errcheck
	var actions []string
	for rows.Next() {
		var action, entityID, apiKeyID, metadata, rowText string
		var success bool
		if err := rows.Scan(&action, &success, &entityID, &apiKeyID, &metadata, &rowText); err != nil {
			t.Fatalf("scan audit entry: %v", err)
		}
		actions = append(actions, action)
		if !success || entityID != itemID || apiKeyID != key.ID.String() {
			t.Errorf("%s: success=%v entity_id=%s api_key_id=%s, want true, %s, %s", action, success, entityID, apiKeyID, itemID, key.ID)
		}
		var meta map[string]any
		if err := json.Unmarshal([]byte(metadata), &meta); err != nil {
			t.Fatalf("%s: decode metadata %q: %v", action, metadata, err)
		}
		if meta["watchlist_id"] != wlID || meta["item_type"] != "package" {
			t.Errorf("%s: metadata = %v, want watchlist_id %s and item_type package", action, meta, wlID)
		}
		for _, value := range []string{"internal-billing", "@corp", "npm"} {
			if strings.Contains(rowText, value) {
				t.Errorf("%s: audit entry records the item value %q: %s", action, value, rowText)
			}
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	slices.Sort(actions)
	if !slices.Equal(actions, []string{"create", "delete"}) {
		t.Errorf("audit actions = %v, want one create and one delete", actions)
	}
}

// TestDeleteWatchlistItem_DeletedWatchlist checks an item of a deleted watchlist cannot be
// removed through the item route, and that the refused remove writes no audit entry.
func TestDeleteWatchlistItem_DeletedWatchlist(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts, aw := newAuditServer(t, db)
	token, orgID, wlID := watchlistFixture(t, ctx, ts, "delete-gone@example.com")

	resp := doCreateWatchlistItem(t, ctx, ts, token, orgID, wlID, `{"item_type":"cve","cve_id":"CVE-2024-3094"}`)
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create item: got %d, want 201", resp.StatusCode)
	}
	itemID := decodeID(t, mustReadAll(t, resp.Body))
	if err := db.DeleteWatchlist(ctx, uuid.MustParse(orgID), uuid.MustParse(wlID)); err != nil {
		t.Fatalf("DeleteWatchlist: %v", err)
	}

	del := doDeleteWatchlistItem(t, ctx, ts, token, orgID, wlID, itemID)
	defer del.Body.Close() //nolint:errcheck,gosec // G104
	if del.StatusCode != http.StatusNotFound {
		t.Errorf("remove item of a deleted watchlist: got %d, want 404", del.StatusCode)
	}

	aw.Flush()
	var deletes int
	if err := db.DB().QueryRowContext(ctx, `
		SELECT count(*) FROM audit_log WHERE org_id = $1 AND entity_type = 'watchlist_item' AND action = 'delete'`,
		orgID).Scan(&deletes); err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	if deletes != 0 {
		t.Errorf("refused remove wrote %d audit entries, want 0", deletes)
	}
}

// TestCreateWatchlistItem_MissingWatchlist checks an add to an unknown or deleted watchlist is
// 404 and stores nothing.
func TestCreateWatchlistItem_MissingWatchlist(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")
	token, orgID, wlID := watchlistFixture(t, ctx, ts, "add-missing@example.com")
	if err := db.DeleteWatchlist(ctx, uuid.MustParse(orgID), uuid.MustParse(wlID)); err != nil {
		t.Fatalf("DeleteWatchlist: %v", err)
	}

	for label, id := range map[string]string{"unknown watchlist": uuid.NewString(), "deleted watchlist": wlID} {
		resp := doCreateWatchlistItem(t, ctx, ts, token, orgID, id, `{"item_type":"cve","cve_id":"CVE-2024-3094"}`)
		_ = resp.Body.Close() //nolint:errcheck,gosec // G104
		if resp.StatusCode != http.StatusNotFound {
			t.Errorf("%s: got %d, want 404", label, resp.StatusCode)
		}
	}
	var stored int
	if err := db.DB().QueryRowContext(ctx, `SELECT count(*) FROM watchlist_items WHERE org_id = $1`, orgID).Scan(&stored); err != nil {
		t.Fatalf("count items: %v", err)
	}
	if stored != 0 {
		t.Errorf("refused adds stored %d items, want 0", stored)
	}
}

// TestCreateWatchlistItem_DuplicateHasProblemType checks a client can tell "already present"
// from any other 409 by the problem type: only an add of an item identical to a live one
// carries it, and a package listed with another namespace does not.
func TestCreateWatchlistItem_DuplicateHasProblemType(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")
	token, orgID, wlID := busyWatchlistFixture(t, ctx, db, ts, "dup-item@example.com")

	add := func(item string) (int, string, string) {
		t.Helper()
		resp := doCreateWatchlistItem(t, ctx, ts, token, orgID, wlID, item)
		defer resp.Body.Close() //nolint:errcheck,gosec // G104
		body := mustReadAll(t, resp.Body)
		if resp.StatusCode == http.StatusCreated {
			return resp.StatusCode, "", ""
		}
		problemType, detail, _ := problemOf(t, body)
		return resp.StatusCode, problemType, detail
	}

	firsts := []string{
		`{"item_type":"cve","cve_id":"CVE-2024-3094"}`,
		`{"item_type":"cpe","cpe_normalized":"cpe:2.3:a:vendor:product:1.0:*:*:*:*:*:*:*"}`,
		`{"item_type":"package","ecosystem":"npm","package_name":"express","namespace":"@corp"}`,
		`{"item_type":"package","ecosystem":"PyPI","package_name":"requests"}`,
	}
	for _, item := range firsts {
		if status, _, _ := add(item); status != http.StatusCreated {
			t.Fatalf("first add of %s: got %d, want 201", item, status)
		}
	}

	identical := []string{
		`{"item_type":"cve","cve_id":"cve-2024-3094"}`,
		firsts[1],
		firsts[2],
		`{"item_type":"package","ecosystem":"PyPI","package_name":"requests","namespace":""}`,
	}
	for _, item := range identical {
		status, problemType, _ := add(item)
		if status != http.StatusConflict || problemType != problemTypeWatchlistItemExists {
			t.Errorf("identical add %s: got %d %q, want 409 %q", item, status, problemType, problemTypeWatchlistItemExists)
		}
	}

	otherNamespace := []string{
		`{"item_type":"package","ecosystem":"npm","package_name":"express","namespace":"@other"}`,
		`{"item_type":"package","ecosystem":"npm","package_name":"express"}`,
		`{"item_type":"package","ecosystem":"PyPI","package_name":"requests","namespace":"corp"}`,
	}
	for _, item := range otherNamespace {
		status, problemType, detail := add(item)
		if status != http.StatusConflict || problemType != "" || !strings.Contains(detail, "different namespace") {
			t.Errorf("add with another namespace %s: got %d %q %q, want 409 with no type naming the namespace", item, status, problemType, detail)
		}
	}

	if problemTypeWatchlistItemExists != "urn:cvert:error:watchlist_item_exists" {
		t.Errorf("problemTypeWatchlistItemExists = %q", problemTypeWatchlistItemExists)
	}
}

// TestListWatchlistItems_ItemTypeFilter checks the filter narrows the list for a known type and
// refuses any other value.
func TestListWatchlistItems_ItemTypeFilter(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")
	token, orgID, wlID := busyWatchlistFixture(t, ctx, db, ts, "filter-items@example.com")
	mustReplaceItems(t, ctx, ts, token, orgID, wlID, mixedItemsBody)

	list := func(itemType string) (int, []byte) {
		t.Helper()
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet,
			ts.URL+"/api/v1/orgs/"+orgID+"/watchlists/"+wlID+"/items?item_type="+itemType, nil)
		req.Header.Set("Cookie", "access_token="+token)
		resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive
		if err != nil {
			t.Fatalf("list items: %v", err)
		}
		defer resp.Body.Close() //nolint:errcheck,gosec // G104
		return resp.StatusCode, mustReadAll(t, resp.Body)
	}

	for itemType, want := range map[string]int{"cve": 2, "package": 1, "cpe": 1} {
		status, body := list(itemType)
		if status != http.StatusOK {
			t.Errorf("item_type=%s: got %d, want 200", itemType, status)
			continue
		}
		var listed struct {
			Items []struct {
				ItemType string `json:"item_type"`
			} `json:"items"`
		}
		if err := json.Unmarshal(body, &listed); err != nil {
			t.Fatalf("decode items: %v", err)
		}
		if len(listed.Items) != want {
			t.Errorf("item_type=%s: %d items, want %d", itemType, len(listed.Items), want)
		}
		for _, item := range listed.Items {
			if item.ItemType != itemType {
				t.Errorf("item_type=%s: listed a %s item", itemType, item.ItemType)
			}
		}
	}

	for _, bad := range []string{"vendor", "CVE", "cve,package", "", "cve&item_type=bogus", "cve&item_type=cve"} {
		status, body := list(bad)
		if status != http.StatusBadRequest {
			t.Errorf("item_type=%s: got %d, want 400", bad, status)
			continue
		}
		if _, detail, _ := problemOf(t, body); !strings.Contains(detail, "item_type") {
			t.Errorf("item_type=%s: detail = %q, want it to name item_type", bad, detail)
		}
	}
}

// TestReplaceWatchlistItemsAPI_OversizedBodyIs413 checks a body over the request limit is
// answered as too large, not as malformed JSON, and changes nothing.
func TestReplaceWatchlistItemsAPI_OversizedBodyIs413(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")
	token, orgID, wlID := watchlistFixture(t, ctx, ts, "oversized@example.com")
	mustReplaceItems(t, ctx, ts, token, orgID, wlID, cveItemsBody("CVE-2024-0001"))

	status, body := doReplaceWatchlistItems(t, ctx, ts, token, orgID, wlID, `{"items":[`+strings.Repeat(" ", 1<<20)+`]}`)
	if status != http.StatusRequestEntityTooLarge {
		t.Fatalf("got %d, want 413 (body %s)", status, body)
	}
	if _, detail, _ := problemOf(t, body); detail != fmt.Sprintf("request body is larger than %d bytes", 1<<20) {
		t.Errorf("detail = %q, want it to name the limit", detail)
	}
	if ids := listedCVEIDs(t, ctx, ts, token, orgID, wlID); !slices.Equal(ids, []string{"CVE-2024-0001"}) {
		t.Errorf("listed = %v, want the list untouched", ids)
	}
}

// TestReplaceWatchlistCVEItemsAPI_LeavesOtherItemTypes checks the CVE items become exactly the
// requested set, with counts for CVE items only, while package and CPE items keep their rows.
func TestReplaceWatchlistCVEItemsAPI_LeavesOtherItemTypes(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")
	token, orgID, wlID := busyWatchlistFixture(t, ctx, db, ts, "cve-scope@example.com")

	if got := mustReplaceItems(t, ctx, ts, token, orgID, wlID, mixedItemsBody); got != (replaceCounts{Added: 4}) {
		t.Fatalf("seed = %+v, want 4 added", got)
	}
	_, othersBefore := splitByType(t, listedItems(t, ctx, ts, token, orgID, wlID))
	if len(othersBefore) != 2 {
		t.Fatalf("seeded %d package and CPE items, want 2", len(othersBefore))
	}

	steps := []struct {
		label   string
		body    string
		want    replaceCounts
		wantIDs []string
	}{
		{"lower case and repeats", cveIDsBody("CVE-2024-0002", "cve-2024-0003", "CVE-2024-0003"),
			replaceCounts{Added: 1, Removed: 1, Unchanged: 1}, []string{"CVE-2024-0002", "CVE-2024-0003"}},
		{"same request again", cveIDsBody("CVE-2024-0002", "cve-2024-0003", "CVE-2024-0003"),
			replaceCounts{Unchanged: 2}, []string{"CVE-2024-0002", "CVE-2024-0003"}},
		{"empty array", `{"cve_ids":[]}`,
			replaceCounts{Removed: 2}, nil},
	}
	for _, step := range steps {
		if got := mustReplaceCVEItems(t, ctx, ts, token, orgID, wlID, step.body); got != step.want {
			t.Errorf("%s: counts = %+v, want %+v", step.label, got, step.want)
		}
		cveIDs, others := splitByType(t, listedItems(t, ctx, ts, token, orgID, wlID))
		if !slices.Equal(cveIDs, step.wantIDs) {
			t.Errorf("%s: CVE items = %v, want %v", step.label, cveIDs, step.wantIDs)
		}
		if len(others) != len(othersBefore) {
			t.Errorf("%s: %d package and CPE items, want %d", step.label, len(others), len(othersBefore))
		}
		for id, before := range othersBefore {
			if others[id] != before {
				t.Errorf("%s: item %s = %s, want it unchanged: %s", step.label, id, others[id], before)
			}
		}
	}
}

// TestReplaceWatchlistCVEItemsAPI_RefusesInvalidRequests checks every refused request leaves the
// list as it was, and that the error names the offending ID.
func TestReplaceWatchlistCVEItemsAPI_RefusesInvalidRequests(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")
	token, orgID, wlID := busyWatchlistFixture(t, ctx, db, ts, "cve-invalid@example.com")
	mustReplaceItems(t, ctx, ts, token, orgID, wlID, mixedItemsBody)
	before := listedItems(t, ctx, ts, token, orgID, wlID)

	status, body := doReplaceWatchlistCVEItems(t, ctx, ts, token, orgID, wlID, cveIDsBody("CVE-2024-0009", "GHSA-xxxx-xxxx-xxxx"))
	if status != http.StatusUnprocessableEntity {
		t.Fatalf("invalid ID: got %d, want 422", status)
	}
	if _, _, locations := problemOf(t, body); !slices.Equal(locations, []string{"body.cve_ids[1]"}) {
		t.Errorf("invalid ID: error locations = %v, want [body.cve_ids[1]]", locations)
	}

	overCap := make([]string, 0, maxReplaceWatchlistItems+1)
	for i := range maxReplaceWatchlistItems + 1 {
		overCap = append(overCap, fmt.Sprintf("CVE-2024-%07d", i))
	}
	refused := map[string]string{
		"missing cve_ids":    `{}`,
		"null cve_ids":       `{"cve_ids":null}`,
		"unknown member":     `{"cve_ids":[],"items":[]}`,
		"overlong ID":        cveIDsBody("CVE-2024-" + strings.Repeat("1", 40)),
		"too many IDs":       cveIDsBody(overCap...),
		"null element":       `{"cve_ids":["CVE-2024-0001",null]}`,
		"whole-list payload": `{"items":[{"item_type":"cve","cve_id":"CVE-2024-0001"}]}`,
	}
	for label, body := range refused {
		if status, respBody := doReplaceWatchlistCVEItems(t, ctx, ts, token, orgID, wlID, body); status != http.StatusUnprocessableEntity {
			t.Errorf("%s: got %d, want 422 (body %.200s)", label, status, respBody)
		}
	}
	if status, _ := doReplaceWatchlistCVEItems(t, ctx, ts, token, orgID, wlID, `{"cve_ids":[`); status != http.StatusBadRequest {
		t.Errorf("truncated JSON: got %d, want 400", status)
	}

	after := listedItems(t, ctx, ts, token, orgID, wlID)
	if len(after) != len(before) {
		t.Fatalf("refused requests changed the list: %d items, want %d", len(after), len(before))
	}
	for id, raw := range before {
		if string(after[id]) != string(raw) {
			t.Errorf("item %s = %s, want it unchanged: %s", id, after[id], raw)
		}
	}
}

// TestReplaceWatchlistCVEItemsAPI_KeysOrgsAndAudit sends API key requests through the full
// server: a viewer key is refused, a watch-scoped member key succeeds and is audited once per
// change, and a watchlist that is missing, deleted or in another org is 404.
func TestReplaceWatchlistCVEItemsAPI_KeysOrgsAndAudit(t *testing.T) {
	t.Parallel()
	f := newSecurityFixture(t)
	aw := audit.NewWriter(f.db.Store, slog.Default())
	f.api.auditWriter = aw
	ctx := context.Background()
	org := "/api/v1/orgs/" + f.orgID.String()

	_, memberSession := newFixtureMember(t, f, "cve-items-member@example.test")
	watchKey := createKeyThroughAPI(t, f, memberSession,
		`{"name":"scanner sync","role":"member","scope":"watch"}`, apiKeyScopeWatch)
	watchlistID := decodeID(t, mustScopeCall(t, f, http.MethodPost, org+"/watchlists", "", f.session,
		`{"name":"Scanner Findings"}`, http.StatusCreated))
	watchlist := org + "/watchlists/" + watchlistID

	status, body := scopeCall(t, f, http.MethodPut, watchlist+"/cve-items", f.keys["viewer"], "", cveIDsBody("CVE-2024-0001"))
	if status != http.StatusForbidden {
		t.Errorf("viewer key: got %d, want 403 (body %s)", status, body)
	}

	got := mustScopeCall(t, f, http.MethodPut, watchlist+"/cve-items", watchKey, "",
		cveIDsBody("CVE-2024-0001", "CVE-2024-0002"), http.StatusOK)
	var counts replaceCounts
	if err := json.Unmarshal(got, &counts); err != nil || counts != (replaceCounts{Added: 2}) {
		t.Errorf("watch key: counts = %s (%v), want 2 added", got, err)
	}
	// A repeat changes nothing and writes no second entry.
	mustScopeCall(t, f, http.MethodPut, watchlist+"/cve-items", watchKey, "",
		cveIDsBody("CVE-2024-0001", "CVE-2024-0002"), http.StatusOK)

	other := f.db.MustCreateOrg(t, ctx, "Other Org")
	otherList, err := f.db.CreateWatchlist(ctx, other.ID, uuid.NullUUID{}, "Other Findings", sql.NullString{})
	if err != nil {
		t.Fatalf("create other org's watchlist: %v", err)
	}
	deletedID := decodeID(t, mustScopeCall(t, f, http.MethodPost, org+"/watchlists", "", f.session,
		`{"name":"Deleted Findings"}`, http.StatusCreated))
	mustScopeCall(t, f, http.MethodDelete, org+"/watchlists/"+deletedID, "", f.session, "", http.StatusNoContent)
	for label, id := range map[string]string{
		"another org's watchlist": otherList.ID.String(),
		"unknown watchlist":       uuid.NewString(),
		"deleted watchlist":       deletedID,
	} {
		status, body := scopeCall(t, f, http.MethodPut, org+"/watchlists/"+id+"/cve-items", watchKey, "", cveIDsBody("CVE-2024-0003"))
		if status != http.StatusNotFound {
			t.Errorf("%s: got %d, want 404 (body %s)", label, status, body)
		}
	}
	if n, err := f.db.CountWatchlistItems(ctx, other.ID, otherList.ID); err != nil || n != 0 {
		t.Errorf("other org's watchlist holds %d items (%v), want 0", n, err)
	}

	// One entry in all: the refused calls and the repeat that changed nothing wrote none.
	aw.Flush()
	var count int
	var entityID, added, removed, itemType string
	var apiKeyID sql.NullString
	err = f.db.DB().QueryRowContext(ctx, `
		SELECT count(*), COALESCE(max(entity_id), ''), COALESCE(max(metadata->>'items_added'), ''),
		       COALESCE(max(metadata->>'items_removed'), ''), COALESCE(max(metadata->>'item_type'), ''), max(api_key_id::text)
		FROM audit_log
		WHERE org_id = $1 AND entity_type = 'watchlist' AND action = 'update'`,
		f.orgID).Scan(&count, &entityID, &added, &removed, &itemType, &apiKeyID)
	if err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	var watchKeyID string
	if err := f.db.DB().QueryRowContext(ctx, `SELECT id::text FROM api_keys WHERE org_id = $1 AND name = 'scanner sync'`,
		f.orgID).Scan(&watchKeyID); err != nil {
		t.Fatalf("read watch key ID: %v", err)
	}
	if count != 1 || entityID != watchlistID || added != "2" || removed != "0" || itemType != "cve" || apiKeyID.String != watchKeyID {
		t.Errorf("audit: count=%d entity_id=%s added=%s removed=%s item_type=%s api_key_id=%v, want 1, %s, 2, 0, cve and %s",
			count, entityID, added, removed, itemType, apiKeyID, watchlistID, watchKeyID)
	}
}

// TestOpenAPISpec_ReplaceCVEItemsCapMatchesHandler ties the cve_ids maxItems tag to the limit
// the handler enforces.
func TestOpenAPISpec_ReplaceCVEItemsCapMatchesHandler(t *testing.T) {
	t.Parallel()
	spec := fetchSpec(t, newOpenAPITestHandler(t), "/api/v1/openapi.json")
	schemas := spec["components"].(map[string]any)["schemas"].(map[string]any)
	body, ok := schemas["ReplaceWatchlistCVEItemsBody"].(map[string]any)
	if !ok {
		t.Fatal("spec has no ReplaceWatchlistCVEItemsBody schema")
	}
	ids, _ := body["properties"].(map[string]any)["cve_ids"].(map[string]any)
	if got := ids["maxItems"]; got != float64(maxReplaceWatchlistItems) {
		t.Errorf("spec maxItems = %v, handler cap = %d", got, maxReplaceWatchlistItems)
	}
}

func mustReadAll(t *testing.T, r io.Reader) []byte {
	t.Helper()
	b, err := io.ReadAll(r)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return b
}
