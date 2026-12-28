// ABOUTME: Unit tests for the refusal of watchlist item fields that apply to another item type.
// ABOUTME: Covers the single add's location and the whole-list replace's per-item location, without a database.
package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/danielgtaylor/huma/v2"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
)

// TestParseWatchlistItem_RefusesFieldsOfAnotherType checks that an item carrying a field
// of another item type is refused at that field, for each item type, at the location the
// single add (body) and the whole-list replace (body.items[i]) use.
func TestParseWatchlistItem_RefusesFieldsOfAnotherType(t *testing.T) {
	t.Parallel()
	str := func(s string) *string { return &s }
	const cpe = "cpe:2.3:a:vendor:product"

	cases := []struct {
		name      string
		item      createWatchlistItemBody
		wantField string
	}{
		{"cve with package_name", createWatchlistItemBody{ItemType: "cve", CveID: str("CVE-2024-3094"), PackageName: str("xz")}, "package_name"},
		{"cve with ecosystem", createWatchlistItemBody{ItemType: "cve", CveID: str("CVE-2024-3094"), Ecosystem: str("npm")}, "ecosystem"},
		{"cve with namespace", createWatchlistItemBody{ItemType: "cve", CveID: str("CVE-2024-3094"), Namespace: str("ns")}, "namespace"},
		{"cve with cpe_normalized", createWatchlistItemBody{ItemType: "cve", CveID: str("CVE-2024-3094"), CpeNormalized: str(cpe)}, "cpe_normalized"},
		{"package with cve_id", createWatchlistItemBody{ItemType: "package", Ecosystem: str("npm"), PackageName: str("a"), CveID: str("CVE-2024-3094")}, "cve_id"},
		{"package with cpe_normalized", createWatchlistItemBody{ItemType: "package", Ecosystem: str("npm"), PackageName: str("a"), CpeNormalized: str(cpe)}, "cpe_normalized"},
		{"package with an empty cve_id", createWatchlistItemBody{ItemType: "package", Ecosystem: str("npm"), PackageName: str("a"), CveID: str("")}, "cve_id"},
		{"cpe with package_name", createWatchlistItemBody{ItemType: "cpe", CpeNormalized: str(cpe), PackageName: str("a")}, "package_name"},
		{"cpe with cve_id", createWatchlistItemBody{ItemType: "cpe", CpeNormalized: str(cpe), CveID: str("CVE-2024-3094")}, "cve_id"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			for _, loc := range []string{"body", "body.items[3]"} {
				_, detail := parseWatchlistItem(tc.item, loc)
				if detail == nil {
					t.Errorf("%s: parseWatchlistItem accepted the item", loc)
					continue
				}
				if want := loc + "." + tc.wantField; detail.Location != want {
					t.Errorf("%s: location = %q, want %q (message %q)", loc, detail.Location, want, detail.Message)
				}
			}
		})
	}

	// Each type's own fields stay accepted.
	for name, item := range map[string]createWatchlistItemBody{
		"package with namespace": {ItemType: "package", Ecosystem: str("Maven"), PackageName: str("log4j-core"), Namespace: str("org.apache.logging.log4j")},
		"cpe":                    {ItemType: "cpe", CpeNormalized: str(cpe)},
		"cve":                    {ItemType: "cve", CveID: str("CVE-2024-3094")},
	} {
		if _, detail := parseWatchlistItem(item, "body"); detail != nil {
			t.Errorf("%s: refused at %s: %s", name, detail.Location, detail.Message)
		}
	}
}

// TestWatchlistItemRequests_NullAndEmptyForeignFields checks, from real JSON bodies, that a
// field of another item type sent as JSON null counts as absent, and one sent as the empty
// string counts as sent. The refusals run through the add and replace handlers, which answer
// before reading the store; the accepted bodies run through the handlers' decode and parse,
// since an accepted item goes on to the store.
func TestWatchlistItemRequests_NullAndEmptyForeignFields(t *testing.T) {
	t.Parallel()
	srv := &Server{}
	const cveWithNull = `{"item_type":"cve","cve_id":"CVE-2024-3094","package_name":null}`
	const cveWithEmpty = `{"item_type":"cve","cve_id":"CVE-2024-3094","package_name":""}`

	// Accepted: the decode and parse the handlers use, with null.
	var single createWatchlistItemBody
	if !decodeJSONBytes(httptest.NewRecorder(), []byte(cveWithNull), &single) {
		t.Fatal("decode of the single item failed")
	}
	if _, detail := parseWatchlistItem(single, "body"); detail != nil {
		t.Errorf("package_name null on a cve item: refused at %s: %s", detail.Location, detail.Message)
	}
	var list replaceWatchlistItemsBody
	if !decodeJSONBytes(httptest.NewRecorder(), []byte(`{"items":[`+cveWithNull+`]}`), &list) || len(list.Items) != 1 {
		t.Fatal("decode of the item list failed")
	}
	if _, detail := parseWatchlistItem(list.Items[0], "body.items[0]"); detail != nil {
		t.Errorf("package_name null on a replace item: refused at %s: %s", detail.Location, detail.Message)
	}

	// Refused: the empty string, through each handler.
	for _, tc := range []struct {
		name    string
		handler http.HandlerFunc
		method  string
		body    string
		wantAt  string
	}{
		{"add", srv.createWatchlistItemHandler, http.MethodPost, cveWithEmpty, "body.package_name"},
		{"replace", srv.replaceWatchlistItemsHandler, http.MethodPut, `{"items":[` + cveWithNull + `,` + cveWithEmpty + `]}`, "body.items[1].package_name"},
	} {
		refusedWatchlistItem(t, tc.name, tc.handler, tc.method, tc.body, tc.wantAt)
	}
}

// refusedWatchlistItem sends body to an item handler that answers before reading the store, and
// returns the message of its one error, which must be at wantAt.
func refusedWatchlistItem(t *testing.T, name string, handler http.HandlerFunc, method, body, wantAt string) string {
	t.Helper()
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("id", uuid.NewString())
	ctx := context.WithValue(t.Context(), ctxOrgID, uuid.New())
	ctx = context.WithValue(ctx, chi.RouteCtxKey, rctx)
	req := httptest.NewRequestWithContext(ctx, method, "/items", strings.NewReader(body))
	rec := httptest.NewRecorder()
	func() {
		defer func() {
			if p := recover(); p != nil {
				t.Fatalf("%s: the handler accepted the body and read the store (%v)", name, p)
			}
		}()
		handler(rec, req)
	}()
	var problem huma.ErrorModel
	if err := json.Unmarshal(rec.Body.Bytes(), &problem); err != nil {
		t.Fatalf("%s: decode problem (status %d): %v", name, rec.Code, err)
	}
	if rec.Code != http.StatusUnprocessableEntity || len(problem.Errors) != 1 || problem.Errors[0].Location != wantAt {
		t.Fatalf("%s: got %d with errors %+v, want 422 with one error at %s", name, rec.Code, problem.Errors, wantAt)
	}
	return problem.Errors[0].Message
}

// TestWatchlistItemRequests_SurroundingSpace requires white space around an item's text to be
// refused, as around a rule's value: package names compare exactly and a CPE is a prefix, so
// such an item matches nothing and says nothing.
func TestWatchlistItemRequests_SurroundingSpace(t *testing.T) {
	t.Parallel()
	srv := &Server{}
	const good = `{"item_type":"cve","cve_id":"CVE-2024-3094"}`
	for _, tc := range []struct{ item, field, message string }{
		{`{"item_type":"package","ecosystem":"npm","package_name":"lodash "}`, "package_name", `package_name "lodash " must not start or end with white space`},
		{`{"item_type":"package","ecosystem":"npm","package_name":"\u00a0lodash"}`, "package_name", `package_name "\u00a0lodash" must not start or end with white space`},
		{`{"item_type":"package","ecosystem":"npm","package_name":"lodash","namespace":"@corp\t"}`, "namespace", `namespace "@corp\t" must not start or end with white space`},
		{`{"item_type":"cpe","cpe_normalized":"cpe:2.3:a:acme:widget\n"}`, "cpe_normalized", `cpe_normalized "cpe:2.3:a:acme:widget\n" must not start or end with white space`},
		{`{"item_type":"package","ecosystem":"npm ","package_name":"lodash"}`, "ecosystem", ""},
		{`{"item_type":"cve","cve_id":"CVE-2024-3094 "}`, "cve_id", ""},
	} {
		add := refusedWatchlistItem(t, "add "+tc.item, srv.createWatchlistItemHandler, http.MethodPost, tc.item, "body."+tc.field)
		replace := refusedWatchlistItem(t, "replace "+tc.item, srv.replaceWatchlistItemsHandler, http.MethodPut,
			`{"items":[`+good+`,`+tc.item+`]}`, "body.items[1]."+tc.field)
		if tc.message != "" && (add != tc.message || replace != tc.message) {
			t.Errorf("%s: add says %q, replace says %q, want %q", tc.item, add, replace, tc.message)
		}
	}
	const cveIDs = `{"cve_ids":["CVE-2024-3094","CVE-2024-3095 "]}`
	refusedWatchlistItem(t, "replace CVE items", srv.replaceWatchlistCVEItemsHandler, http.MethodPut, cveIDs, "body.cve_ids[1]")

	inside := createWatchlistItemBody{ItemType: "package", Ecosystem: new("npm"), PackageName: new("some product")}
	if _, detail := parseWatchlistItem(inside, "body"); detail != nil {
		t.Errorf("a space inside a package name: refused: %s", detail.Message)
	}
}
