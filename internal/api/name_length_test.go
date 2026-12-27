// ABOUTME: Integration tests of the 255-character limit on names that resource_name_test.go does not cover.
// ABOUTME: People, organizations, API keys, SSO connections, and the users and groups SCIM provisions.
package api

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/scarson/cvert-ops/internal/testutil"
)

// The names hold a character of two bytes each, so a limit on bytes refuses longestName.
var (
	longestName = strings.Repeat("é", 255)
	tooLongName = strings.Repeat("é", 256)
)

// requireNameRefused fails the test unless the answer is a 422 with one field error, at
// location.
func requireNameRefused(t *testing.T, status int, body []byte, location string) {
	t.Helper()
	if status != http.StatusUnprocessableEntity {
		t.Errorf("status = %d, want 422 (body %.300s)", status, body)
		return
	}
	if got := problemLocations(t, body); !slices.Equal(got, []string{location}) {
		t.Errorf("error locations = %v, want [%s]", got, location)
	}
}

// member returns the string member of the JSON object in body.
func member(t *testing.T, body []byte, name string) string {
	t.Helper()
	var object map[string]any
	if err := json.Unmarshal(body, &object); err != nil {
		t.Fatalf("decode %.300s: %v", body, err)
	}
	value, _ := object[name].(string)
	return value
}

func TestNameLength_Organization(t *testing.T) {
	t.Parallel()
	o := newOrgAPI(t)
	create := func(name string) (int, []byte) {
		return sendAs(t, o, http.MethodPost, "/api/v1/orgs", `{"name":`+jsonString(name)+`}`)
	}
	status, body := create(tooLongName)
	requireNameRefused(t, status, body, "body.name")
	// 5000 different characters: more than a row of the name's index can hold, even compressed.
	var many strings.Builder
	for i := range 5000 {
		many.WriteRune(rune(0x4e00 + i*7%20000))
	}
	status, body = create(many.String())
	requireNameRefused(t, status, body, "body.name")
	if status, body = create(longestName); status != http.StatusCreated || member(t, body, "name") != longestName {
		t.Errorf("create with the longest name = %d %.300s, want 201 and the name sent", status, body)
	}

	status, body = o.call(t, o.owner, http.MethodPatch, "", `{"name":`+jsonString(tooLongName)+`}`)
	requireNameRefused(t, status, body, "body.name")
	if got := member(t, o.must(t, http.MethodPatch, "", `{"name":`+jsonString(longestName)+`}`, http.StatusOK), "name"); got != longestName {
		t.Errorf("renamed org has a name of %d bytes, want the %d sent", len(got), len(longestName))
	}
}

func TestNameLength_APIKey(t *testing.T) {
	t.Parallel()
	o := newOrgAPI(t)
	body := func(name string) string { return `{"name":` + jsonString(name) + `,"role":"viewer"}` }
	status, refused := o.call(t, o.owner, http.MethodPost, "/api-keys", body(tooLongName))
	requireNameRefused(t, status, refused, "body.name")
	if got := member(t, o.must(t, http.MethodPost, "/api-keys", body(longestName), http.StatusCreated), "name"); got != longestName {
		t.Errorf("key has a name of %d bytes, want the %d sent", len(got), len(longestName))
	}
}

func TestNameLength_SSOConnection(t *testing.T) {
	t.Parallel()
	o := newOrgAPI(t)
	body := func(name string) string {
		return `{"display_name":` + jsonString(name) + `,"issuer_url":"https://idp.example.com","client_id":"c","client_secret":"s"}`
	}
	status, refused := o.call(t, o.owner, http.MethodPost, "/sso", body(tooLongName))
	requireNameRefused(t, status, refused, "body.display_name")
	// The spaces around a name are not stored and do not count.
	if got := member(t, o.must(t, http.MethodPost, "/sso", body(" "+longestName+" "), http.StatusCreated), "display_name"); got != longestName {
		t.Errorf("connection has a name of %d bytes, want %d", len(got), len(longestName))
	}
	status, refused = o.call(t, o.owner, http.MethodPatch, "/sso", `{"display_name":`+jsonString(tooLongName)+`}`)
	requireNameRefused(t, status, refused, "body.display_name")
	o.must(t, http.MethodPatch, "/sso", `{"display_name":`+jsonString(strings.Repeat("ü", 255))+`}`, http.StatusOK)
}

// TestNameLength_StoredLongerName changes another field of a group and an SSO connection whose
// stored names are over the limit: the names stay, and only sending them again is refused.
func TestNameLength_StoredLongerName(t *testing.T) {
	t.Parallel()
	o := newOrgAPI(t)
	groupID := member(t, o.must(t, http.MethodPost, "/groups", `{"name":"g","description":""}`, http.StatusCreated), "id")
	o.must(t, http.MethodPost, "/sso", `{"display_name":"s","issuer_url":"https://idp.example.com","client_id":"c","client_secret":"s"}`, http.StatusCreated)
	for _, update := range []string{"UPDATE groups SET name = $1", "UPDATE sso_connections SET display_name = $1"} {
		if _, err := o.db.Pool().Exec(t.Context(), update, tooLongName); err != nil {
			t.Fatalf("%s: %v", update, err)
		}
	}
	if got := member(t, o.must(t, http.MethodPatch, "/groups/"+groupID, `{"description":"changed"}`, http.StatusOK), "name"); got != tooLongName {
		t.Errorf("group has a name of %d bytes, want the stored %d", len(got), len(tooLongName))
	}
	if got := member(t, o.must(t, http.MethodPatch, "/sso", `{"client_id":"changed"}`, http.StatusOK), "display_name"); got != tooLongName {
		t.Errorf("connection has a name of %d bytes, want the stored %d", len(got), len(tooLongName))
	}
	status, body := o.call(t, o.owner, http.MethodPatch, "/groups/"+groupID, `{"name":`+jsonString(tooLongName)+`,"description":"x"}`)
	requireNameRefused(t, status, body, "body.name")
}

// TestNameLength_Registration registers the installation's first user, whose organization is
// named after the display name.
func TestNameLength_Registration(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	_, ts := newRegisterServer(t, db, "open")
	o := &orgAPI{ts: ts}
	register := func(name string) (int, []byte) {
		return sendAs(t, o, http.MethodPost, "/api/v1/auth/register",
			`{"email":"first@example.com","password":"test-password-1234","display_name":`+jsonString(name)+`}`)
	}
	status, body := register(tooLongName)
	requireNameRefused(t, status, body, "body.display_name")
	if n, err := db.CountUsers(t.Context()); err != nil || n != 0 {
		t.Errorf("CountUsers after the refusal = %d, %v; want 0", n, err)
	}

	status, body = register(longestName)
	if status != http.StatusCreated {
		t.Fatalf("register with the longest name = %d %s, want 201", status, body)
	}
	user, err := db.GetUserByEmail(t.Context(), "first@example.com")
	if err != nil || user == nil || user.DisplayName != longestName {
		t.Errorf("GetUserByEmail = %+v, %v; want the user with the name sent", user, err)
	}
	org, err := db.GetOrgByID(t.Context(), mustParseUUID(t, member(t, body, "org_id")))
	if want := strings.Repeat("é", 240) + "'s Organization"; err != nil || org == nil || org.Name != want {
		t.Errorf("GetOrgByID = %+v, %v; want the name %q", org, err, want)
	}
}

// sendAs sends a request to path as o's owner and returns the status and the body.
func sendAs(t *testing.T, o *orgAPI, method, path, body string) (int, []byte) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, o.ts.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Cookie", "access_token="+o.owner)
	req.Header.Set("X-Requested-By", "CVErt-Ops")
	resp, err := o.ts.Client().Do(req) //nolint:gosec // G704: httptest server URL
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	return resp.StatusCode, readAll(t, resp)
}

// scimEnv is a test server whose SCIM routes take requests.
type scimEnv interface {
	scimRequest(t *testing.T, method, path string, body any) *http.Response
}

// requireSCIMRefused sends a request and fails the test unless the answer is a 400 invalidValue
// whose detail names attribute.
func requireSCIMRefused(t *testing.T, env scimEnv, method, path string, body any, label, attribute string) {
	t.Helper()
	resp := env.scimRequest(t, method, path, body)
	defer resp.Body.Close() //nolint:errcheck
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("%s with %s: status = %d, want 400", method, label, resp.StatusCode)
		return
	}
	if e := decodeSCIMErrorResponse(t, resp); e.SCIMType != "invalidValue" || !strings.HasPrefix(e.Detail, attribute+" ") {
		t.Errorf("%s with %s: error = %q %q, want invalidValue naming %s", method, label, e.SCIMType, e.Detail, attribute)
	}
}

// scimReplace returns the body of a PATCH that sets attribute to value.
func scimReplace(attribute string, value any) map[string]any {
	return map[string]any{
		"schemas":    []string{"urn:ietf:params:scim:api:messages:2.0:PatchOp"},
		"Operations": []map[string]any{{"op": "replace", "path": attribute, "value": value}},
	}
}

// scimPatchAttribute returns what the refusal of scimReplace's body names: the attribute, or for
// a NUL character, which is refused before the operation is read, the value's place in the body.
func scimPatchAttribute(attribute, value string) string {
	if strings.Contains(value, "\x00") {
		return "Operations[0].value"
	}
	return attribute
}

// TestSCIMUser_ValuesRefused covers the values of a user's attributes that cannot be stored or
// identify no one: every write refuses them and changes nothing.
func TestSCIMUser_ValuesRefused(t *testing.T) {
	t.Parallel()
	env := newSCIMUserTestEnv(t)
	valid := map[string]any{"userName": "kept@example.com", "displayName": "Kept", "externalId": "ext-kept", "active": true}
	created := env.scimRequest(t, http.MethodPost, "/Users", valid)
	if created.StatusCode != http.StatusCreated {
		t.Fatalf("create = %d, want 201", created.StatusCode)
	}
	id := decodeSCIMUser(t, created).ID
	created.Body.Close() //nolint:errcheck,gosec // G104

	for _, c := range []struct{ label, attribute, value string }{
		{"empty externalId", "externalId", ""},
		{"externalId of spaces", "externalId", "  \t"},
		{"externalId with NUL", "externalId", "ext\x001"},
		{"externalId too long", "externalId", tooLongName},
		{"displayName too long", "displayName", tooLongName},
		{"displayName with NUL", "displayName", "a\x00b"},
		{"userName with NUL", "userName", "a\x00@example.com"},
		{"userName too long", "userName", strings.Repeat("a", 243) + "@example.com"},
	} {
		body := map[string]any{"userName": "other@example.com", "displayName": "Other", "externalId": "ext-other", "active": true}
		body[c.attribute] = c.value
		requireSCIMRefused(t, env, http.MethodPost, "/Users", body, c.label, c.attribute)
		if c.value != "" { // PUT keeps the externalId when the body has none or an empty one
			requireSCIMRefused(t, env, http.MethodPut, "/Users/"+id, body, c.label, c.attribute)
		}
		requireSCIMRefused(t, env, http.MethodPatch, "/Users/"+id, scimReplace(c.attribute, c.value), c.label, scimPatchAttribute(c.attribute, c.value))
	}
	requireSCIMRefused(t, env, http.MethodPatch, "/Users/"+id, scimReplace("externalId", nil), "null externalId", "externalId")

	got := env.scimRequest(t, http.MethodGet, "/Users/"+id, nil)
	defer got.Body.Close() //nolint:errcheck
	if user := decodeSCIMUser(t, got); user.UserName != "kept@example.com" || user.DisplayName != "Kept" || user.ExternalID != "ext-kept" {
		t.Errorf("user after the refusals = %+v, want it unchanged", user)
	}
	var users, identities int
	if err := env.db.Pool().QueryRow(t.Context(), "SELECT (SELECT count(*) FROM users), (SELECT count(*) FROM user_identities)").Scan(&users, &identities); err != nil {
		t.Fatalf("count rows: %v", err)
	}
	if users != 1 || identities != 1 {
		t.Errorf("rows = %d users and %d identities, want 1 and 1", users, identities)
	}
}

// TestSCIMUser_LongestValues covers values of exactly the longest length.
func TestSCIMUser_LongestValues(t *testing.T) {
	t.Parallel()
	env := newSCIMUserTestEnv(t)
	email := strings.Repeat("a", 242) + "@example.com"
	resp := env.scimRequest(t, http.MethodPost, "/Users", map[string]any{"userName": email, "externalId": longestName})
	defer resp.Body.Close() //nolint:errcheck
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create = %d, want 201", resp.StatusCode)
	}
	user := decodeSCIMUser(t, resp)
	if user.UserName != email || user.DisplayName != email || user.ExternalID != longestName {
		t.Errorf("user = %+v, want the values sent, with userName for the display name", user)
	}
	patched := env.scimRequest(t, http.MethodPatch, "/Users/"+user.ID, scimReplace("displayName", longestName))
	defer patched.Body.Close() //nolint:errcheck
	if got := decodeSCIMUser(t, patched); got.DisplayName != longestName {
		t.Errorf("display name after PATCH has %d bytes, want %d", len(got.DisplayName), len(longestName))
	}
}

func TestSCIMGroup_ValuesRefused(t *testing.T) {
	t.Parallel()
	env := newSCIMGroupTestEnv(t)
	created := env.scimRequest(t, http.MethodPost, "/Groups", map[string]any{"displayName": longestName, "externalId": longestName})
	if created.StatusCode != http.StatusCreated {
		t.Fatalf("create with the longest values = %d, want 201", created.StatusCode)
	}
	var group SCIMGroup
	if err := json.NewDecoder(created.Body).Decode(&group); err != nil {
		t.Fatalf("decode group: %v", err)
	}
	created.Body.Close() //nolint:errcheck,gosec // G104

	for _, attribute := range []string{"displayName", "externalId"} {
		for label, value := range map[string]string{" too long": tooLongName, " with NUL": "a\x00b"} {
			body := map[string]any{"displayName": "Other", "externalId": "ext-other"}
			body[attribute] = value
			requireSCIMRefused(t, env, http.MethodPost, "/Groups", body, attribute+label, attribute)
			requireSCIMRefused(t, env, http.MethodPut, "/Groups/"+group.ID, body, attribute+label, attribute)
			requireSCIMRefused(t, env, http.MethodPatch, "/Groups/"+group.ID, scimReplace(attribute, value), attribute+label, scimPatchAttribute(attribute, value))
			withoutPath := map[string]any{"Operations": []map[string]any{{"op": "add", "value": map[string]any{attribute: value}}}}
			named := attribute
			if strings.Contains(value, "\x00") {
				named = "Operations[0].value." + attribute
			}
			requireSCIMRefused(t, env, http.MethodPatch, "/Groups/"+group.ID, withoutPath, attribute+label, named)
		}
	}
}
