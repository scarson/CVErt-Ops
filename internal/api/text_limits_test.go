// ABOUTME: Tests of the text limits in PATCH requests: a stored value over a limit does not block a change of the rest.
// ABOUTME: Also of the limits that are not a field's length: the count of scopes, header names, a search and cursors.
package api

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
)

// TestTextLimits_StoredLongerText changes resources whose stored texts are over the limits:
// another field, with the long text sent along unchanged or left out, and the long text itself.
func TestTextLimits_StoredLongerText(t *testing.T) {
	t.Parallel()
	o := newOrgAPI(t)
	long := strings.Repeat("é", 9000)
	groupID := member(t, o.must(t, http.MethodPost, "/groups", `{"name":"g"}`, http.StatusCreated), "id")
	watchlistID := member(t, o.must(t, http.MethodPost, "/watchlists", `{"name":"w"}`, http.StatusCreated), "id")
	o.must(t, http.MethodPost, "/sso", `{"display_name":"s","issuer_url":"https://idp.example.com","client_id":"c","client_secret":"s"}`, http.StatusCreated)
	webhookID := member(t, o.must(t, http.MethodPost, "/channels", `{"name":"hook","type":"webhook","config":{"url":"https://hooks.example.com/x"}}`, http.StatusCreated), "id")
	mailID := member(t, o.must(t, http.MethodPost, "/channels", `{"name":"mail","type":"email","config":{"recipients":["a@example.com"]}}`, http.StatusCreated), "id")
	longURL := "https://hooks.example.com/" + strings.Repeat("a", 5000)
	longAddress := strings.Repeat("a", 300) + "@example.com"
	for _, update := range []struct{ sql, value string }{
		{"UPDATE groups SET description = $1", long},
		{"UPDATE watchlists SET description = $1", long},
		{"UPDATE sso_connections SET issuer_url = $1", "https://idp.example.com/" + strings.Repeat("a", 5000)},
		{"UPDATE sso_connections SET client_id = $1", long},
		{"UPDATE sso_connections SET scopes = ARRAY[$1, 'openid']", long},
		{"UPDATE notification_channels SET config = $1::jsonb WHERE type = 'webhook'", `{"url":"` + longURL + `","custom_headers":{"X-A":"` + long + `"},"format":"json"}`},
		{"UPDATE notification_channels SET config = $1::jsonb WHERE type = 'email'", `{"recipients":["` + longAddress + `"]}`},
	} {
		if _, err := o.db.Pool().Exec(t.Context(), update.sql, update.value); err != nil {
			t.Fatalf("%s: %v", update.sql, err)
		}
	}

	issuer := `"issuer_url":"https://idp.example.com/` + strings.Repeat("a", 5000) + `"`
	for _, req := range []struct{ path, body string }{
		{"/groups/" + groupID, `{"name":"g2"}`},
		{"/groups/" + groupID, `{"name":"g3","description":"` + long + `"}`},
		{"/watchlists/" + watchlistID, `{"name":"w2"}`},
		{"/watchlists/" + watchlistID, `{"name":"w3","description":"` + long + `"}`},
		{"/sso", `{"display_name":"s2"}`},
		{"/sso", `{"display_name":"s3",` + issuer + `,"client_id":"` + long + `","scopes":["` + long + `","openid"]}`},
		{"/channels/" + webhookID, `{"name":"hook2"}`},
		{"/channels/" + webhookID, `{"config":{"url":"` + longURL + `","custom_headers":{"X-A":"[REDACTED]","X-B":"b"}}}`},
		{"/channels/" + webhookID, `{"config":{"url":"` + longURL + `","custom_headers":{"X-A":"` + long + `"}}}`},
		{"/channels/" + mailID, `{"config":{"recipients":["` + longAddress + `","b@example.com"]}}`},
	} {
		if status, body := o.call(t, o.owner, http.MethodPatch, req.path, req.body); status != http.StatusOK {
			t.Errorf("PATCH %s %.60s: got %d %.300s, want 200", req.path, req.body, status, body)
		}
	}
	for _, req := range []struct{ path, body, location string }{
		{"/groups/" + groupID, `{"description":"x` + long + `"}`, "body.description"},
		{"/watchlists/" + watchlistID, `{"description":"x` + long + `"}`, "body.description"},
		{"/sso", `{"client_id":"x` + long + `"}`, "body.client_id"},
		{"/sso", `{"scopes":["` + long + `"]}`, "body.scopes"},
		{"/channels/" + webhookID, `{"config":{"url":"` + longURL + `b"}}`, "body.config.url"},
		{"/channels/" + webhookID, `{"config":{"url":"` + longURL + `","custom_headers":{"X-A":"x` + long + `"}}}`, "body.config.custom_headers.X-A"},
		{"/channels/" + webhookID, `{"config":{"url":"` + longURL + `","custom_headers":{"X-C":"` + long + `"}}}`, "body.config.custom_headers.X-C"},
		{"/channels/" + mailID, `{"config":{"recipients":["b` + longAddress + `"]}}`, "body.config.recipients"},
	} {
		status, body := o.call(t, o.owner, http.MethodPatch, req.path, req.body)
		requireNameRefused(t, status, body, req.location)
	}
}

func TestTextLimits_ScopesAndHeaderNames(t *testing.T) {
	t.Parallel()
	o := newOrgAPI(t)
	scopes := func(n int) string {
		return `{"display_name":"s","issuer_url":"https://idp.example.com","client_id":"c","client_secret":"s","scopes":["openid"` + strings.Repeat(`,"s"`, n-1) + `]}`
	}
	status, body := o.call(t, o.owner, http.MethodPost, "/sso", scopes(maxScopes+1))
	requireNameRefused(t, status, body, "body.scopes")
	o.must(t, http.MethodPost, "/sso", scopes(maxScopes), http.StatusCreated)

	header := func(n int) string {
		return fmt.Sprintf(`{"name":"c%d","type":"webhook","config":{"url":"https://hooks.example.com/x","custom_headers":{"%s":"v"}}}`, n, strings.Repeat("a", n))
	}
	status, body = o.call(t, o.owner, http.MethodPost, "/channels", header(maxHeaderNameLength+1))
	requireNameRefused(t, status, body, "body.config.custom_headers")
	o.must(t, http.MethodPost, "/channels", header(maxHeaderNameLength), http.StatusCreated)
}

// TestTextLimits_CVESearch counts the characters of a search text, not its bytes.
func TestTextLimits_CVESearch(t *testing.T) {
	t.Parallel()
	o := newOrgAPI(t)
	search := func(q string) (int, []byte) {
		return sendAs(t, o, http.MethodGet, "/api/v1/cves?q="+url.QueryEscape(q), "")
	}
	if status, body := search(strings.Repeat("é", 1000)); status != http.StatusOK {
		t.Errorf("1000 characters: got %d %s, want 200", status, body)
	}
	status, body := search(strings.Repeat("é", 1001))
	requireNameRefused(t, status, body, "query.q")
}

// TestCursors_NullCharacter sends list cursors whose text holds a NUL character: each is
// answered as any cursor that the API did not issue.
func TestCursors_NullCharacter(t *testing.T) {
	t.Parallel()
	o := newOrgAPI(t)
	const search = `{"name":"s","query_json":{"logic":"and","conditions":[{"field":"severity","operator":"eq","value":"high"}]}}`
	searchID := member(t, o.must(t, http.MethodPost, "/saved-searches", search, http.StatusCreated), "id")
	cursor := func(encoding *base64.Encoding, idMember string) string {
		return url.QueryEscape(encoding.EncodeToString([]byte(`{"d":"2026-01-01T00:00:00Z","` + idMember + `":"CVE-2026-1\u0000"}`)))
	}
	for _, req := range []struct{ method, path string }{
		{http.MethodGet, "/cves?cursor=" + cursor(base64.RawURLEncoding, "id")},
		{http.MethodPost, "/orgs/" + o.orgID + "/saved-searches/" + searchID + "/execute?cursor=" + cursor(base64.URLEncoding, "c")},
	} {
		status, body := sendAs(t, o, req.method, "/api/v1"+req.path, "")
		if status != http.StatusBadRequest || !strings.Contains(string(body), "cursor") {
			t.Errorf("%s %s: got %d %s, want 400 naming the cursor", req.method, req.path, status, body)
		}
	}
	var page struct{ T, ID string }
	if err := decodePageCursor(base64.RawURLEncoding.EncodeToString([]byte(`{"T":"a\u0000"}`)), &page); err == nil {
		t.Error("decodePageCursor took a NUL character")
	}
}

// TestTextLimits_SeverityList sends the CVE search as many severities as it takes, and one more.
func TestTextLimits_SeverityList(t *testing.T) {
	t.Parallel()
	o := newOrgAPI(t)
	search := func(count int) (int, []byte) {
		return sendAs(t, o, http.MethodGet, "/api/v1/cves?severity="+strings.Repeat("high,", count-1)+"low", "")
	}
	if status, body := search(50); status != http.StatusOK {
		t.Errorf("50 severities: got %d %.300s, want 200", status, body)
	}
	for _, count := range []int{51, 70000} {
		if status, body := search(count); status != http.StatusUnprocessableEntity || !slices.Equal(problemLocations(t, body), []string{"query.severity"}) {
			t.Errorf("%d severities: got %d %.300s, want 422 at query.severity", count, status, body)
		}
	}
}

// TestTextLimits_ReceiversHeader stores a header value as long as web servers take by default,
// 8 KiB: a signed token with many claims is longer than 4,096 characters.
func TestTextLimits_ReceiversHeader(t *testing.T) {
	t.Parallel()
	o := newOrgAPI(t)
	token := "Bearer " + strings.Repeat("a", 8<<10-len("Bearer "))
	o.must(t, http.MethodPost, "/channels",
		`{"name":"hook","type":"webhook","config":{"url":"https://hooks.example.com/x","custom_headers":{"Authorization":"`+token+`"}}}`, http.StatusCreated)
}

// TestTextLimits_EmptyDescription sends an empty description to a watchlist that has none.
func TestTextLimits_EmptyDescription(t *testing.T) {
	t.Parallel()
	o := newOrgAPI(t)
	watchlistID := member(t, o.must(t, http.MethodPost, "/watchlists", `{"name":"w"}`, http.StatusCreated), "id")
	var watchlist struct{ Description *string }
	if err := json.Unmarshal(o.must(t, http.MethodPatch, "/watchlists/"+watchlistID, `{"description":""}`, http.StatusOK), &watchlist); err != nil {
		t.Fatalf("decode the watchlist: %v", err)
	}
	if watchlist.Description == nil || *watchlist.Description != "" {
		t.Errorf("description = %v, want the empty text that was sent", watchlist.Description)
	}
}
