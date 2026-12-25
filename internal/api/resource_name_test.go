// ABOUTME: Integration tests for the names of alert rules, channels, groups, reports, saved searches and watchlists.
// ABOUTME: Covers names already in use (409), and blank names and names longer than the limit (422), on create and patch.
package api

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
)

// namedResource is an org resource whose name the API stores and must be unique.
type namedResource struct {
	path string // under /orgs/{org_id}
	body string // create body; NAME stands for the JSON-encoded name
}

func (n namedResource) createBody(name string) string {
	return strings.Replace(n.body, "NAME", jsonString(name), 1)
}

func jsonString(s string) string {
	b, err := json.Marshal(s)
	if err != nil {
		panic(err)
	}
	return string(b)
}

var namedResources = map[string]namedResource{
	"alert rule": {
		path: "/alert-rules",
		body: `{"name":NAME,"logic":"and","conditions":[{"field":"severity","operator":"eq","value":"high"}],"watchlist_ids":[],"enabled":false}`,
	},
	"channel": {
		path: "/channels",
		body: `{"name":NAME,"type":"webhook","config":{"url":"https://hooks.example.com/a"}}`,
	},
	"group": {
		path: "/groups",
		body: `{"name":NAME,"description":"People"}`,
	},
	"report": {
		path: "/reports",
		body: `{"name":NAME,"scheduled_time":"08:00","timezone":"UTC","severity_threshold":null,"watchlist_ids":[],"send_on_empty":true,"ai_summary":false}`,
	},
	"saved search": {
		path: "/saved-searches",
		body: `{"name":NAME,"query_json":` + validDSLJSON + `,"is_shared":true}`,
	},
	"watchlist": {
		path: "/watchlists",
		body: `{"name":NAME}`,
	},
}

// decodeName returns the name member of a response body.
func decodeName(t *testing.T, body []byte) string {
	t.Helper()
	var out struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("decode name from %s: %v", body, err)
	}
	return out.Name
}

func TestResourceName_InUseIsConflict(t *testing.T) {
	t.Parallel()
	o := newOrgAPI(t)
	for label, res := range namedResources {
		t.Run(label, func(t *testing.T) {
			o.must(t, http.MethodPost, res.path, res.createBody("A"), http.StatusCreated)
			b := decodeID(t, o.must(t, http.MethodPost, res.path, res.createBody("B"), http.StatusCreated))

			o.must(t, http.MethodPost, res.path, res.createBody("A"), http.StatusConflict)
			o.must(t, http.MethodPatch, res.path+"/"+b, `{"name":"A"}`, http.StatusConflict)

			if got := decodeName(t, o.must(t, http.MethodGet, res.path+"/"+b, "", http.StatusOK)); got != "B" {
				t.Errorf("name after a refused rename = %q, want B", got)
			}
			// Sending a resource its own name is not a conflict.
			o.must(t, http.MethodPatch, res.path+"/"+b, `{"name":"B"}`, http.StatusOK)
		})
	}
}

// TestSavedSearchName_UniquePerCreator covers the owner of a saved search's name: two
// members may use one name, and an admin who renames another member's shared search is
// held to the names of that member's searches.
func TestSavedSearchName_UniquePerCreator(t *testing.T) {
	t.Parallel()
	o := newOrgAPI(t)
	ctx := context.Background()
	member := inviteAndLogin(t, ctx, o.db, o.ts, o.owner, o.orgID, "member@example.com", "member")
	res := namedResources["saved search"]

	o.must(t, http.MethodPost, res.path, res.createBody("Owner only"), http.StatusCreated)
	o.must(t, http.MethodPost, res.path, res.createBody("Common"), http.StatusCreated)
	ids := map[string]string{}
	for _, name := range []string{"Common", "Other"} {
		status, body := o.call(t, member, http.MethodPost, res.path, res.createBody(name))
		if status != http.StatusCreated {
			t.Fatalf("member creates %q: got %d, want 201 (body %s)", name, status, body)
		}
		ids[name] = decodeID(t, body)
	}

	o.must(t, http.MethodPatch, res.path+"/"+ids["Other"], `{"name":"Common"}`, http.StatusConflict)
	if got := decodeName(t, o.must(t, http.MethodGet, res.path+"/"+ids["Other"], "", http.StatusOK)); got != "Other" {
		t.Errorf("name after a refused rename = %q, want Other", got)
	}
	o.must(t, http.MethodPatch, res.path+"/"+ids["Other"], `{"name":"Owner only"}`, http.StatusOK)
}

// TestResourceName_Length covers the 255-character limit. The names hold a character of
// two bytes each, so a limit on bytes refuses the longest name the database accepts.
func TestResourceName_Length(t *testing.T) {
	t.Parallel()
	o := newOrgAPI(t)
	longest, tooLong := strings.Repeat("é", 255), strings.Repeat("é", 256)
	for label, res := range namedResources {
		t.Run(label, func(t *testing.T) {
			created := o.must(t, http.MethodPost, res.path, res.createBody(longest), http.StatusCreated)
			if got := decodeName(t, created); got != longest {
				t.Errorf("created name has %d bytes, want the %d sent", len(got), len(longest))
			}
			refused := o.must(t, http.MethodPost, res.path, res.createBody(tooLong), http.StatusUnprocessableEntity)
			if got := problemLocations(t, refused); !slices.Equal(got, []string{"body.name"}) {
				t.Errorf("create error locations = %v, want [body.name]", got)
			}

			id := decodeID(t, o.must(t, http.MethodPost, res.path, res.createBody("Short"), http.StatusCreated))
			refused = o.must(t, http.MethodPatch, res.path+"/"+id, `{"name":`+jsonString(tooLong)+`}`, http.StatusUnprocessableEntity)
			if got := problemLocations(t, refused); !slices.Equal(got, []string{"body.name"}) {
				t.Errorf("patch error locations = %v, want [body.name]", got)
			}
			patched := strings.Repeat("ü", 255)
			o.must(t, http.MethodPatch, res.path+"/"+id, `{"name":`+jsonString(patched)+`}`, http.StatusOK)
		})
	}
}

// TestResourceName_Blank covers a name with no visible character, which would leave
// nothing to read or select in a list.
func TestResourceName_Blank(t *testing.T) {
	t.Parallel()
	o := newOrgAPI(t)
	for label, res := range namedResources {
		t.Run(label, func(t *testing.T) {
			id := decodeID(t, o.must(t, http.MethodPost, res.path, res.createBody("Kept"), http.StatusCreated))
			for _, blank := range []string{"", "  \t"} {
				for _, raw := range [][]byte{
					o.must(t, http.MethodPost, res.path, res.createBody(blank), http.StatusUnprocessableEntity),
					o.must(t, http.MethodPatch, res.path+"/"+id, `{"name":`+jsonString(blank)+`}`, http.StatusUnprocessableEntity),
				} {
					if got := problemLocations(t, raw); !slices.Equal(got, []string{"body.name"}) {
						t.Errorf("name %q: error locations = %v, want [body.name]", blank, got)
					}
				}
			}
			if got := decodeName(t, o.must(t, http.MethodGet, res.path+"/"+id, "", http.StatusOK)); got != "Kept" {
				t.Errorf("name after refused renames = %q, want Kept", got)
			}
		})
	}
}
