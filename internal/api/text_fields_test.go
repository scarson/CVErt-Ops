// ABOUTME: Sends every text field of every JSON request body values the API must refuse: a null character, and too long a text.
// ABOUTME: The bodies are checked against the served spec, so a text field added to one needs a value and a limit here.
package api

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/scarson/cvert-ops/internal/ai"
	"github.com/scarson/cvert-ops/internal/alert"
)

// textRequest is a request of an operation whose body holds every text field the body can have.
type textRequest struct {
	operation string // the operation's ID in the spec
	method    string
	path      string // below /api/v1
	body      string
}

// textRequests returns a request for each operation with a JSON body, against resources of o.
func textRequests(t *testing.T, o *orgAPI) []textRequest {
	t.Helper()
	created := func(path, body string) string {
		return member(t, o.must(t, http.MethodPost, path, body, http.StatusCreated), "id")
	}
	org := "/orgs/" + o.orgID
	conditions := `[{"field":"description_primary","operator":"contains","value":"overflow"}]`
	rule := `"logic":"and","conditions":` + conditions + `,"watchlist_ids":[%q]`
	watchlistID := created("/watchlists", `{"name":"w"}`)
	groupID := created("/groups", `{"name":"g"}`)
	ruleID := created("/alert-rules", fmt.Sprintf(`{"name":"r","enabled":false,`+rule+`}`, watchlistID))
	channelID := created("/channels", `{"name":"c","type":"webhook","config":{"url":"https://hooks.example.com/x"}}`)
	reportID := created("/reports", `{"name":"p","scheduled_time":"08:00"}`)
	searchID := created("/saved-searches", `{"name":"s","query_json":{"logic":"and","conditions":`+conditions+`}}`)
	userID := member(t, mustAs(t, o, http.MethodGet, "/api/v1/auth/me", "", http.StatusOK), "user_id")
	o.must(t, http.MethodPost, "/sso", `{"display_name":"d","issuer_url":"https://idp.example.com","client_id":"c","client_secret":"s"}`, http.StatusCreated)
	o.must(t, http.MethodPost, "/sso/scim", "", http.StatusCreated)
	scimGroup, err := o.db.CreateSCIMGroup(t.Context(), mustParseUUID(t, o.orgID), nil, "sg")
	if err != nil {
		t.Fatalf("CreateSCIMGroup: %v", err)
	}

	item := `{"item_type":"package","ecosystem":"npm","package_name":"left-pad","namespace":"n"}`
	const (
		email    = `"email":"person@example.com"`
		password = `"password":"test-password-1234"`
		current  = `"current_password":"test-password-1234"`
		renewed  = `"new_password":"test-password-5678"`
		webhook  = `"config":{"url":"https://hooks.example.com/y","custom_headers":{"X-A":"v"},"format":"json"}`
		sso      = `{"display_name":"D","issuer_url":"https://idp2.example.com","client_id":"C","client_secret":"S","scopes":["openid"]}`
		report   = `"scheduled_time":"09:00","timezone":"UTC","frequency":"weekly","weekday":"monday","severity_threshold":"high"`
	)
	query := `"query_json":{"logic":"and","conditions":` + conditions + `},"nl_query":"q"`
	ruled := fmt.Sprintf(rule, watchlistID)
	const byPurl = `{"item_type":"package","purl":"pkg:npm/left-pad@1.0.0"}`
	return []textRequest{
		{"admin-patch-org", http.MethodPatch, "/admin" + org, `{"tier":"enterprise"}`},
		{"discover-sso", http.MethodPost, "/auth/discover", `{` + email + `}`},
		{"forgot-password", http.MethodPost, "/auth/forgot-password", `{` + email + `}`},
		{"login", http.MethodPost, "/auth/login", `{` + email + `,` + password + `}`},
		{"mfa-challenge", http.MethodPost, "/auth/mfa/challenge", `{"method":"totp"}`},
		{"mfa-email-otp-confirm", http.MethodPost, "/auth/mfa/email-otp/confirm", `{"code":"123456"}`},
		{"mfa-email-otp-setup", http.MethodPost, "/auth/mfa/email-otp/setup", `{` + current + `}`},
		{"mfa-method-remove", http.MethodDelete, "/auth/mfa/methods/totp", `{` + current + `}`},
		{"mfa-recovery-codes-regenerate", http.MethodPost, "/auth/mfa/recovery-codes/regenerate", `{` + current + `}`},
		{"mfa-totp-confirm", http.MethodPost, "/auth/mfa/totp/confirm", `{"code":"123456"}`},
		{"mfa-totp-setup", http.MethodPost, "/auth/mfa/totp/setup", `{` + current + `}`},
		{"mfa-verify", http.MethodPost, "/auth/mfa/verify", `{"method":"totp","code":"123456"}`},
		{"register", http.MethodPost, "/auth/register", `{` + email + `,` + password + `,"display_name":"P"}`},
		{"reset-password", http.MethodPost, "/auth/reset-password", `{"token":"t",` + renewed + `}`},
		{"verify-email", http.MethodPost, "/auth/verify-email", `{"token":"t"}`},
		{"create-org", http.MethodPost, "/orgs", `{"name":"O"}`},
		{"update-org", http.MethodPatch, org, `{"name":"O"}`},
		{"nl-search", http.MethodPost, org + "/ai/nl-search", `{"query":"critical"}`},
		{"create-alert-rule", http.MethodPost, org + "/alert-rules", `{"name":"R",` + ruled + `}`},
		{"dry-run-unsaved-alert-rule", http.MethodPost, org + "/alert-rules/dry-run", `{` + ruled + `}`},
		{"validate-alert-rule", http.MethodPost, org + "/alert-rules/validate", `{` + ruled + `}`},
		{"update-alert-rule", http.MethodPatch, org + "/alert-rules/" + ruleID, `{"name":"R",` + ruled + `}`},
		{"create-api-key", http.MethodPost, org + "/api-keys", `{"name":"K","role":"viewer","scope":"full","expires_at":"2099-01-01T00:00:00Z"}`},
		{"create-channel", http.MethodPost, org + "/channels", `{"name":"C","type":"webhook",` + webhook + `}`},
		{"create-channel", http.MethodPost, org + "/channels", `{"name":"C","type":"email","config":{"recipients":["a@example.com"]}}`},
		{"update-channel", http.MethodPatch, org + "/channels/" + channelID, `{"name":"C",` + webhook + `}`},
		{"check-components", http.MethodPost, org + "/check", `{"target_id":"T","items":[{"id":"i","ecosystem":"npm","name":"left-pad","version":"1.0.0"},{"purl":"pkg:npm/a@1"},{"cpe":"cpe:2.3:a:b:c:1:*:*:*:*:*:*:*"}]}`},
		{"create-group", http.MethodPost, org + "/groups", `{"name":"G","description":"D"}`},
		{"update-group", http.MethodPatch, org + "/groups/" + groupID, `{"name":"G","description":"D"}`},
		{"add-group-member", http.MethodPost, org + "/groups/" + groupID + "/members", `{"user_id":"` + userID + `"}`},
		{"ingest-cves", http.MethodPost, org + "/ingest", `{"source_name":"scanner","patches":[{"cve_id":"CVE-2026-1234","description":"D","severity":"HIGH",` +
			`"cvss_v3_vector":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H","cvss_v4_vector":"CVSS:4.0/AV:N","date_published":"2026-01-01T00:00:00Z","date_modified":"2026-01-01T00:00:00Z",` +
			`"references":[{"url":"https://example.com/a","tags":["patch"]}],"raw_payload":{"k":"v"}}]}`},
		{"create-invitation", http.MethodPost, org + "/invitations", `{` + email + `,"role":"member"}`},
		{"update-member-role", http.MethodPatch, org + "/members/" + userID, `{"role":"admin"}`},
		{"create-report", http.MethodPost, org + "/reports", `{"name":"P",` + report + `,"watchlist_ids":["` + watchlistID + `"]}`},
		{"update-report", http.MethodPatch, org + "/reports/" + reportID, `{"name":"P",` + report + `,"watchlist_ids":["` + watchlistID + `"],"status":"active"}`},
		{"create-saved-search", http.MethodPost, org + "/saved-searches", `{"name":"S",` + query + `}`},
		{"update-saved-search", http.MethodPatch, org + "/saved-searches/" + searchID, `{"name":"S",` + query + `}`},
		{"patch-sso", http.MethodPatch, org + "/sso", sso},
		{"start-sso-link", http.MethodPost, org + "/sso/link", `{"issuer_url":"https://idp.example.com",` + current + `}`},
		{"put-sso-domains", http.MethodPut, org + "/sso/domains", `{"domains":["example.com"]}`},
		{"patch-scim-config", http.MethodPatch, org + "/sso/scim", `{"default_role":"viewer"}`},
		{"patch-scim-group-mapping", http.MethodPatch, org + "/sso/scim/groups/" + scimGroup.ID.String() + "/mapping", `{"mapped_role":"viewer","mapped_group_id":"` + groupID + `"}`},
		{"create-watchlist", http.MethodPost, org + "/watchlists", `{"name":"W","description":"D","group_id":"` + groupID + `"}`},
		{"update-watchlist", http.MethodPatch, org + "/watchlists/" + watchlistID, `{"name":"W","description":"D","group_id":"` + groupID + `"}`},
		{"replace-watchlist-cve-items", http.MethodPut, org + "/watchlists/" + watchlistID + "/cve-items", `{"cve_ids":["CVE-2026-1"]}`},
		{"create-watchlist-item", http.MethodPost, org + "/watchlists/" + watchlistID + "/items", item},
		{"create-watchlist-item", http.MethodPost, org + "/watchlists/" + watchlistID + "/items", item[:len(item)-1] + `,"version":"1.0.0"}`},
		{"create-watchlist-item", http.MethodPost, org + "/watchlists/" + watchlistID + "/items", byPurl},
		{"create-watchlist-item", http.MethodPost, org + "/watchlists/" + watchlistID + "/items", `{"item_type":"cpe","cpe_normalized":"cpe:2.3:a:b:c:*:*:*:*:*:*:*:*"}`},
		{"create-watchlist-item", http.MethodPost, org + "/watchlists/" + watchlistID + "/items", `{"item_type":"cve","cve_id":"CVE-2026-1"}`},
		{"replace-watchlist-items", http.MethodPut, org + "/watchlists/" + watchlistID + "/items",
			`{"items":[` + item[:len(item)-1] + `,"version":"1.0.0"},` + byPurl + `,{"item_type":"cpe","cpe_normalized":"cpe:2.3:a:b:c:*:*:*:*:*:*:*:*"},{"item_type":"cve","cve_id":"CVE-2026-1"}]}`},
		{"create-sso", http.MethodPost, org + "/sso", sso},
		// Last: a changed password ends the owner's session.
		{"change-password", http.MethodPost, "/auth/change-password", `{` + current + `,` + renewed + `}`},
	}
}

// mustAs is sendAs that fails the test unless the status is want.
func mustAs(t *testing.T, o *orgAPI, method, path, body string, want int) []byte {
	t.Helper()
	status, respBody := sendAs(t, o, method, path, body)
	if status != want {
		t.Fatalf("%s %s: got %d, want %d (body %s)", method, path, status, want, respBody)
	}
	return respBody
}

// textLocations returns the location of each string value in the JSON value, in order.
func textLocations(value any, at string) []string {
	var found []string
	switch v := value.(type) {
	case string:
		return []string{at}
	case []any:
		for i, element := range v {
			found = append(found, textLocations(element, at+"["+strconv.Itoa(i)+"]")...)
		}
	case map[string]any:
		for _, key := range slices.Sorted(maps.Keys(v)) {
			found = append(found, textLocations(v[key], at+"."+key)...)
		}
	}
	return found
}

// withText returns value with replace applied to the string at location.
func withText(value any, at, location string, replace func(string) string) any {
	switch v := value.(type) {
	case string:
		if at == location {
			return replace(v)
		}
	case []any:
		out := make([]any, len(v))
		for i, element := range v {
			out[i] = withText(element, at+"["+strconv.Itoa(i)+"]", location, replace)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(v))
		for key, element := range v {
			out[key] = withText(element, at+"."+key, location, replace)
		}
		return out
	}
	return value
}

// newTextFieldAPI returns an API that answers every request of textRequests, however many of
// them a test sends.
func newTextFieldAPI(t *testing.T) *orgAPI {
	t.Helper()
	o := newOrgAPI(t)
	// Each request finds the org's rate limit bucket full again.
	var minutes atomic.Int64
	o.srv.orgRL.Stop()
	o.srv.orgRL = newOrgRateLimiter(func() time.Time { return time.Unix(minutes.Add(10)*60, 0) }, time.Hour)
	o.srv.llm = ai.NewMockClient()
	log := slog.New(slog.DiscardHandler)
	o.srv.alertEvaluator = alert.New(o.db.DB(), o.db.Store, alert.NewRuleCache(), log, 0)
	return o
}

// specTextField is a text field of a request body, as the served spec declares it.
type specTextField struct {
	location  string // with [] for an array index, such as body.items[].name
	maxLength int    // 0 when the spec declares none
	bounded   bool   // whether an enum or a format bounds its length
	untyped   bool   // whether the spec leaves open what the member holds
}

// specTextFields returns the text fields of each operation's request body in the served spec.
func specTextFields(t *testing.T) map[string][]specTextField {
	t.Helper()
	type schema struct {
		Ref                  string `json:"$ref"`
		Type                 any
		Format               string
		Enum                 []any
		MaxLength            int
		Properties           map[string]json.RawMessage
		Items                json.RawMessage
		AdditionalProperties json.RawMessage
	}
	var spec struct {
		Paths map[string]map[string]struct {
			OperationID string
			RequestBody *struct {
				Content map[string]struct{ Schema json.RawMessage }
			}
		}
		Components struct{ Schemas map[string]json.RawMessage }
	}
	if err := json.Unmarshal(mustJSON(buildOpenAPISpec(t)), &spec); err != nil {
		t.Fatalf("decode the spec: %v", err)
	}
	var walk func(raw json.RawMessage, at string) []specTextField
	walk = func(raw json.RawMessage, at string) []specTextField {
		var s schema
		if err := json.Unmarshal(raw, &s); err != nil {
			t.Fatalf("decode the schema of %s: %v", at, err)
		}
		if s.Ref != "" {
			return walk(spec.Components.Schemas[s.Ref[strings.LastIndex(s.Ref, "/")+1:]], at)
		}
		types := fmt.Sprint(s.Type) // a nullable member has a list of types
		var fields []specTextField
		switch {
		case s.Type == nil:
			fields = append(fields, specTextField{location: at, untyped: true})
		case strings.Contains(types, "string"):
			bounded := len(s.Enum) > 0 || s.Format == "uuid" || s.Format == "date-time" || s.Format == "date"
			fields = append(fields, specTextField{location: at, maxLength: s.MaxLength, bounded: bounded})
		case strings.Contains(types, "array"):
			fields = walk(s.Items, at+"[]")
		case strings.Contains(types, "object"):
			for _, name := range slices.Sorted(maps.Keys(s.Properties)) {
				if name != "$schema" {
					fields = append(fields, walk(s.Properties[name], at+"."+name)...)
				}
			}
			if len(s.AdditionalProperties) > 0 && s.AdditionalProperties[0] == '{' {
				fields = append(fields, walk(s.AdditionalProperties, at+".*")...)
			}
		}
		return fields
	}
	operations := map[string][]specTextField{}
	for _, item := range spec.Paths {
		for _, operation := range item {
			if operation.RequestBody != nil {
				operations[operation.OperationID] = walk(operation.RequestBody.Content["application/json"].Schema, "body")
			}
		}
	}
	if len(operations) < 40 {
		t.Fatalf("the spec has %d operations with a request body, want at least 40", len(operations))
	}
	return operations
}

// arrayIndex matches the index of an array element in a location.
var arrayIndex = regexp.MustCompile(`\[\d+\]`)

// inSpec returns location as specTextField writes it.
func inSpec(location string) string { return arrayIndex.ReplaceAllString(location, "[]") }

// textFieldsWithoutLimit are the text fields whose length the spec does not limit, by operation,
// or "*" for every operation, and why each is safe.
var textFieldsWithoutLimit = map[string]map[string]string{
	"*": {
		"body.watchlist_ids[]": "parsed as a UUID",
		"body.group_id":        "parsed as a UUID",
		"body.role":            "one of the roles",
		"body.logic":           "and or or",
	},
	"add-group-member":         {"body.user_id": "parsed as a UUID"},
	"admin-patch-org":          {"body.tier": "one of the tiers"},
	"create-api-key":           {"body.expires_at": "parsed as a time"},
	"create-channel":           {"body.type": "webhook or email"},
	"create-report":            {"body.scheduled_time": "parsed as a time of day", "body.severity_threshold": "one of the severities"},
	"update-report":            {"body.scheduled_time": "parsed as a time of day", "body.severity_threshold": "one of the severities", "body.status": "active or paused"},
	"start-sso-link":           {"body.issuer_url": "compared with the connection's"},
	"patch-scim-config":        {"body.default_role": "viewer or member"},
	"patch-scim-group-mapping": {"body.mapped_role": "one of the roles", "body.mapped_group_id": "parsed as a UUID"},
	"check-components": {
		// Nothing of a check is stored. An item over a limit gets the status invalid in the answer.
		"body.items[].cpe": "answered per item", "body.items[].ecosystem": "answered per item", "body.items[].id": "answered per item",
		"body.items[].name": "answered per item", "body.items[].purl": "answered per item", "body.items[].version": "answered per item",
	},
	"ingest-cves": {
		// A vulnerability record is a feed's text: the merge bounds what an index holds.
		"body.patches[].cve_id": "refused per record", "body.patches[].description": "a feed's text", "body.patches[].severity": "bounded by the merge",
		"body.patches[].cvss_v3_vector": "a feed's text", "body.patches[].cvss_v4_vector": "a feed's text",
		"body.patches[].date_modified": "parsed as a time", "body.patches[].date_published": "parsed as a time",
		"body.patches[].references[].url": "bounded by the merge", "body.patches[].references[].tags[]": "a feed's text",
	},
}

// TestRequestSpec_TextFieldsHaveALimit fails for a text field of a request body that declares
// neither maxLength, an enum nor a format of bounded length, and is not listed above.
func TestRequestSpec_TextFieldsHaveALimit(t *testing.T) {
	t.Parallel()
	used := map[string]bool{}
	for operation, fields := range specTextFields(t) {
		for _, field := range fields {
			if field.untyped {
				continue // conditions, query_json, config and raw_payload have rules of their own
			}
			listed := false
			for _, key := range []string{"*", operation} {
				if textFieldsWithoutLimit[key][field.location] != "" {
					listed, used[key+" "+field.location] = true, true
				}
			}
			switch limited := field.maxLength > 0 || field.bounded; {
			case !limited && !listed:
				t.Errorf("%s: %s has no maxLength. Give its struct field one and enforce it (text_limits.go), or list it in textFieldsWithoutLimit with the reason", operation, field.location)
			case limited && listed && textFieldsWithoutLimit[operation][field.location] != "":
				t.Errorf("%s: %s has a limit and is listed as having none", operation, field.location)
			}
		}
	}
	for operation, fields := range textFieldsWithoutLimit {
		for location := range fields {
			if !used[operation+" "+location] {
				t.Errorf("textFieldsWithoutLimit lists %s %s, which the spec does not have", operation, location)
			}
		}
	}
}

// forEachTextField calls check for each text field of each request body, with a function that
// sends the body with the field's text replaced and returns the answer.
func forEachTextField(t *testing.T, check func(t *testing.T, req textRequest, location string, send func(replace func(string) string) (int, []byte))) {
	t.Helper()
	o := newTextFieldAPI(t)
	for _, req := range textRequests(t, o) {
		var body any
		if err := json.Unmarshal([]byte(req.body), &body); err != nil {
			t.Fatalf("decode the body of %s: %v", req.operation, err)
		}
		for _, location := range textLocations(body, "body") {
			t.Run(req.operation+" "+location, func(t *testing.T) {
				check(t, req, location, func(replace func(string) string) (int, []byte) {
					sent, err := json.Marshal(withText(body, "body", location, replace))
					if err != nil {
						t.Fatalf("encode the body: %v", err)
					}
					return sendAs(t, o, req.method, "/api/v1"+req.path, string(sent))
				})
			})
		}
	}
}

// TestTextFields_Covered checks that the requests of this file hold every text field of every
// request body in the spec.
func TestTextFields_Covered(t *testing.T) {
	t.Parallel()
	sent := map[string]bool{}
	for _, req := range textRequests(t, newTextFieldAPI(t)) {
		var body any
		if err := json.Unmarshal([]byte(req.body), &body); err != nil {
			t.Fatalf("decode the body of %s: %v", req.operation, err)
		}
		for _, location := range textLocations(body, "body") {
			sent[req.operation+" "+inSpec(location)] = true
		}
	}
	for operation, fields := range specTextFields(t) {
		for _, field := range fields {
			holds := func(key string) bool {
				return key == operation+" "+field.location || field.untyped && strings.HasPrefix(key, operation+" "+field.location+".") ||
					field.untyped && strings.HasPrefix(key, operation+" "+field.location+"[]")
			}
			if !slices.ContainsFunc(slices.Collect(maps.Keys(sent)), holds) {
				t.Errorf("no request of %s holds %s", operation, field.location)
			}
		}
	}
}

// TestTextFields_NullCharacter adds a null character to each text field in turn. Every one is
// refused at the field, but for passwords, which are only hashed; the components of a check, which
// are answered one by one; and the records of an ingest, which are cleaned as a feed's are.
func TestTextFields_NullCharacter(t *testing.T) {
	t.Parallel()
	forEachTextField(t, func(t *testing.T, req textRequest, location string, send func(func(string) string) (int, []byte)) {
		status, body := send(func(s string) string { return s + "\x00" })
		member := location[strings.LastIndex(location, ".")+1:]
		switch {
		case strings.HasSuffix(member, "password"):
			if status == http.StatusUnprocessableEntity || status >= http.StatusInternalServerError {
				t.Errorf("status = %d, want the null character taken as part of the password (body %.300s)", status, body)
			}
			return
		case req.operation == "check-components" && location != "body.target_id":
			if status != http.StatusOK || !strings.Contains(string(body), `"status":"invalid"`) {
				t.Errorf("answer = %d %.300s, want 200 with an invalid item", status, body)
			}
			return
		case req.operation == "ingest-cves" && location == "body.patches[0].cve_id":
			if status != http.StatusBadRequest || !strings.Contains(string(body), "cve_id must match") {
				t.Errorf("answer = %d %.300s, want 400 with the record refused", status, body)
			}
			return
		case req.operation == "ingest-cves" && location != "body.source_name":
			if status != http.StatusAccepted {
				t.Errorf("status = %d, want 202 with the null character removed (body %.300s)", status, body)
			}
			return
		}
		if location == "body.mapped_group_id" { // decoded as a UUID
			if status != http.StatusBadRequest || !slices.Equal(problemLocations(t, body), []string{"body"}) {
				t.Errorf("answer = %d %.300s, want 400 at body", status, body)
			}
			return
		}
		if req.operation == "validate-alert-rule" && strings.HasPrefix(location, "body.conditions") {
			if status != http.StatusOK || !strings.Contains(string(body), `"valid":false`) {
				t.Errorf("answer = %d %.300s, want 200 with an invalid rule", status, body)
			}
			return
		}
		// The rule language names a condition's value by the field it is for.
		at := location
		if condition, inValue := strings.CutSuffix(location, "].value"); inValue {
			at = condition + "].description_primary"
		} else if condition, inOperator := strings.CutSuffix(location, "].operator"); inOperator {
			at = condition + "].description_primary"
		} else if condition, inField := strings.CutSuffix(location, "].field"); inField {
			at = condition + "].description_primary\x00"
		}
		requireNameRefused(t, status, body, at)
		if !strings.Contains(location, "].") && !strings.Contains(location, "query_json.logic") && !strings.Contains(string(body), holdsNullCharacter) {
			t.Errorf("body = %.300s, want it to name the NUL character", body)
		}
	})
}

// TestTextFields_LengthLimit sends each text field with a limit in the spec a text of one
// character more, which is refused at the field, and one of exactly that length, which is not
// refused for its length. The characters added have two bytes each.
func TestTextFields_LengthLimit(t *testing.T) {
	t.Parallel()
	limits := map[string]int{}
	for operation, fields := range specTextFields(t) {
		for _, field := range fields {
			limits[operation+" "+field.location] = field.maxLength
		}
	}
	// The spec does not type these. The limits are those of text_limits.go.
	for _, operation := range []string{"create-channel ", "update-channel "} {
		limits[operation+"body.config.url"] = maxURLLength
		limits[operation+"body.config.custom_headers.X-A"] = maxHeaderValueLength
		limits[operation+"body.config.recipients[]"] = maxEmailLength
	}
	pad := func(limit int) func(string) string {
		return func(s string) string { return s + strings.Repeat("é", limit-utf8.RuneCountInString(s)) }
	}
	checked := 0
	forEachTextField(t, func(t *testing.T, req textRequest, location string, send func(func(string) string) (int, []byte)) {
		limit := limits[req.operation+" "+inSpec(location)]
		if limit == 0 {
			t.Skip("the spec has no limit: see textFieldsWithoutLimit")
		}
		checked++
		// A list that its handler checks as a whole is refused as a whole.
		at := location
		for _, list := range []string{"body.domains", "body.scopes", "body.config.recipients"} {
			if strings.HasPrefix(location, list+"[") {
				at = list
			}
		}
		status, body := send(pad(limit + 1))
		if status != http.StatusUnprocessableEntity || !slices.Equal(slices.Compact(problemLocations(t, body)), []string{at}) {
			t.Errorf("text of %d characters: answer = %d %.300s, want 422 at %s", limit+1, status, body, at)
		}
		if location == "body.source_name" {
			return // its limit is one of bytes, which the characters added pass
		}
		status, body = send(pad(limit))
		if status >= http.StatusInternalServerError || strings.Contains(string(body), "must not exceed") || strings.Contains(string(body), "expected length") {
			t.Errorf("text of %d characters: answer = %d %.300s, want no refusal for its length", limit, status, body)
		}
	})
	if checked < 50 {
		t.Errorf("checked %d fields with a limit, want at least 50", checked)
	}
}

// TestTextFields_Undecodable sends each text field bytes that are not UTF-8, and half of a
// surrogate pair: neither is JSON the API reads.
func TestTextFields_Undecodable(t *testing.T) {
	t.Parallel()
	o := newTextFieldAPI(t)
	for _, req := range textRequests(t, o) {
		var body any
		if err := json.Unmarshal([]byte(req.body), &body); err != nil {
			t.Fatalf("decode the body of %s: %v", req.operation, err)
		}
		for _, location := range textLocations(body, "body") {
			marked, err := json.Marshal(withText(body, "body", location, func(s string) string { return s + "MARK" }))
			if err != nil {
				t.Fatalf("encode the body of %s: %v", req.operation, err)
			}
			for name, text := range map[string]string{"invalid UTF-8": "\xff", "a lone surrogate": `\ud800`} {
				status, answer := sendAs(t, o, req.method, "/api/v1"+req.path, strings.Replace(string(marked), "MARK", text, 1))
				if status != http.StatusBadRequest || !slices.Equal(problemLocations(t, answer), []string{"body"}) {
					t.Errorf("%s with %s at %s: answer = %d %.300s, want 400 at body", req.operation, name, location, status, answer)
				}
			}
		}
	}
}
