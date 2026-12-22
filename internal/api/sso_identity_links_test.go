// ABOUTME: Tests that SSO identity links belong to the issuer they were made under.
// ABOUTME: Covers PATCH of the issuer and callbacks that overlap with such a PATCH.
package api

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"testing"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/audit"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// identityLinks returns the user of each identity link of provider, by subject.
func identityLinks(t *testing.T, ctx context.Context, db *testutil.TestDB, provider string) map[string]uuid.UUID {
	t.Helper()
	rows, err := db.DB().QueryContext(ctx, "SELECT provider_user_id, user_id FROM user_identities WHERE provider = $1", provider)
	if err != nil {
		t.Fatalf("read identity links: %v", err)
	}
	defer rows.Close() //nolint:errcheck // read-only
	links := map[string]uuid.UUID{}
	for rows.Next() {
		var subject string
		var userID uuid.UUID
		if err := rows.Scan(&subject, &userID); err != nil {
			t.Fatalf("scan identity link: %v", err)
		}
		links[subject] = userID
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("read identity links: %v", err)
	}
	return links
}

// TestPatchSSO_IssuerChangeRemovesIdentityLinks verifies that a PATCH that changes the
// stored issuer removes the connection's identity links, and only those, and records how
// many. Any other PATCH keeps them.
func TestPatchSSO_IssuerChangeRemovesIdentityLinks(t *testing.T) {
	t.Parallel()
	const issuer = "https://idp.example.com/realm"
	for _, tc := range []struct {
		name    string
		body    string
		removes bool
	}{
		{"another host", `{"issuer_url":"https://other.example.com/realm","client_secret":"s"}`, true},
		{"another path", `{"issuer_url":"https://idp.example.com/realm2"}`, true},
		{"trailing slash", `{"issuer_url":"` + issuer + `/"}`, true},
		{"same issuer", `{"issuer_url":"` + issuer + `"}`, false},
		{"same issuer with spaces around it", `{"issuer_url":" ` + issuer + ` "}`, false},
		{"every other field", `{"display_name":"Renamed","client_id":"other-client","client_secret":"other-secret","scopes":["openid"],"enabled":false}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			db := testutil.NewTestDB(t)
			ctx := context.Background()
			srv, ts := newSSOServer(t, db)
			aw := audit.NewWriter(db.Store, slog.Default())
			srv.auditWriter = aw
			orgID, token := signInAdmin(t, ctx, ts)
			orgUUID := mustParseUUID(t, orgID)
			if err := db.UpdateOrgTier(ctx, orgUUID, "enterprise"); err != nil {
				t.Fatalf("UpdateOrgTier: %v", err)
			}
			created := doCreateSSO(t, ctx, ts, token, orgID, `{"display_name":"IdP","issuer_url":"`+issuer+`","client_id":"client","client_secret":"secret","enabled":true}`)
			defer created.Body.Close() //nolint:errcheck,gosec // G104
			if created.StatusCode != http.StatusCreated {
				t.Fatalf("create SSO = %d, want 201", created.StatusCode)
			}
			conn, err := db.GetSSOConnection(ctx, orgUUID)
			if err != nil || conn == nil {
				t.Fatalf("GetSSOConnection = (%v, %v)", conn, err)
			}
			provider := "oidc:" + conn.ID.String()
			otherProviders := []string{"oidc:" + uuid.NewString(), "scim:" + conn.ID.String(), "google"}
			for i := range 2 {
				user := db.MustCreateUser(t, ctx, fmt.Sprintf("linked-%d@example.com", i), "Linked", "", 0)
				for _, p := range append([]string{provider}, otherProviders...) {
					if err := db.UpsertUserIdentity(ctx, user.ID, p, fmt.Sprintf("subject-%d", i), user.Email); err != nil {
						t.Fatalf("UpsertUserIdentity(%s): %v", p, err)
					}
				}
			}

			resp := doPatchSSO(t, ctx, ts, token, orgID, tc.body)
			defer resp.Body.Close() //nolint:errcheck,gosec // G104
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("PATCH = %d, want 200", resp.StatusCode)
			}

			want := 2
			if tc.removes {
				want = 0
			}
			if got := len(identityLinks(t, ctx, db, provider)); got != want {
				t.Errorf("links of the connection = %d, want %d", got, want)
			}
			for _, p := range otherProviders {
				if got := len(identityLinks(t, ctx, db, p)); got != 2 {
					t.Errorf("links of %s = %d, want 2", p, got)
				}
			}
			aw.Flush()
			entry := findAuditEntry(t, db, orgUUID, "sso_connection", "update")
			if entry == nil {
				t.Fatal("no audit entry for the update")
			}
			var state map[string]any
			if err := json.Unmarshal(entry.NewState, &state); err != nil {
				t.Fatalf("decode new state: %v", err)
			}
			removed, recorded := state["identity_links_removed"]
			if recorded != tc.removes || (tc.removes && removed != float64(2)) {
				t.Errorf("identity_links_removed = %v (recorded %v), want recorded %v with 2", removed, recorded, tc.removes)
			}
		})
	}
}

// TestOIDCCallbacks_IssuerChangedMeanwhile changes the connection's issuer while a callback
// exchanges its code with the provider it started with. The identity that provider vouched
// for neither signs a user in nor is linked.
func TestOIDCCallbacks_IssuerChangedMeanwhile(t *testing.T) {
	t.Parallel()

	// newCallback returns a server and its connection's provider. The provider answers the
	// callback's token request only after onExchange has run.
	newCallback := func(t *testing.T, onExchange func(ts *httptest.Server, orgID, connID string)) (db *testutil.TestDB, ts *httptest.Server, mock *testutil.MockOIDC, orgID, connID string) {
		t.Helper()
		db = testutil.NewTestDB(t)
		mock = testutil.NewMockOIDC(t, testutil.WithSharedKey())
		mockURL, err := url.Parse(mock.Server.URL)
		if err != nil {
			t.Fatalf("parse provider URL: %v", err)
		}
		toMock := &httputil.ReverseProxy{Rewrite: func(r *httputil.ProxyRequest) { r.SetURL(mockURL) }}
		gate := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			onExchange(ts, orgID, connID)
			toMock.ServeHTTP(w, r)
		}))
		t.Cleanup(gate.Close)
		mock.SetTokenEndpoint(gate.URL + "/token")
		srv, server := newOIDCTestServer(t, db, mock, &testutil.MockOIDC{Server: gate})
		ts = server
		orgID, connID = setupOIDCConnection(t, db, srv, ts, mock, "issuer-owner@example.com", nil, true)
		return db, ts, mock, orgID, connID
	}
	changeIssuer := func(t *testing.T, ts *httptest.Server, orgID string) {
		t.Helper()
		ctx := context.Background()
		login := doLogin(t, ctx, ts, "issuer-owner@example.com", "test-password-1234")
		defer login.Body.Close() //nolint:errcheck,gosec // G104
		resp := doPatchSSO(t, ctx, ts, cookieValue(login, "access_token"), orgID, `{"issuer_url":"https://other.example.com","client_secret":"other-secret"}`)
		defer resp.Body.Close() //nolint:errcheck,gosec // G104
		if resp.StatusCode != http.StatusOK {
			t.Errorf("PATCH of the issuer = %d, want 200", resp.StatusCode)
		}
	}

	t.Run("sign-in", func(t *testing.T) {
		t.Parallel()
		ctx := context.Background()
		var db *testutil.TestDB
		var mock *testutil.MockOIDC
		var linkSubject func(connID string)
		db, ts, mock, _, connID := newCallback(t, func(ts *httptest.Server, orgID, connID string) {
			changeIssuer(t, ts, orgID)
			linkSubject(connID)
		})
		// The subject belongs to a user under the issuer the connection changes to.
		user := db.MustCreateUser(t, ctx, "linked@example.com", "Linked", "", 0)
		linkSubject = func(connID string) {
			if err := db.UpsertUserIdentity(ctx, user.ID, "oidc:"+connID, mock.Sub, user.Email); err != nil {
				t.Errorf("UpsertUserIdentity: %v", err)
			}
		}
		status, header := runOIDCCallbackAnswer(t, ts, mock, connID)
		if status != http.StatusForbidden {
			t.Errorf("callback = %d, want 403", status)
		}
		if cookieValue(&http.Response{Header: header}, "access_token") != "" {
			t.Error("the callback signed a user in")
		}
	})

	t.Run("link", func(t *testing.T) {
		t.Parallel()
		ctx := context.Background()
		db, ts, mock, orgID, connID := newCallback(t, func(ts *httptest.Server, orgID, _ string) {
			changeIssuer(t, ts, orgID)
		})
		login := doLogin(t, ctx, ts, "issuer-owner@example.com", "test-password-1234")
		defer login.Body.Close() //nolint:errcheck,gosec // G104
		token := cookieValue(login, "access_token")
		state, nonce := doLinkInit(t, ctx, ts, orgID, token)
		mock.SetNonce(nonce.Value)
		req := authedRequest(t, ctx, http.MethodGet, ts.URL+"/api/v1/auth/oidc/link-callback?code=mock-code&state="+url.QueryEscape(state.Value), "",
			[]*http.Cookie{state, nonce, requestCookie("access_token", token)})
		resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive: ts.URL is httptest.Server
		if err != nil {
			t.Fatalf("link callback: %v", err)
		}
		defer resp.Body.Close() //nolint:errcheck,gosec // G104
		if resp.StatusCode != http.StatusConflict {
			t.Errorf("link callback = %d, want 409", resp.StatusCode)
		}
		if links := identityLinks(t, ctx, db, "oidc:"+connID); len(links) != 0 {
			t.Errorf("links of the connection = %v, want none", links)
		}
	})
}
