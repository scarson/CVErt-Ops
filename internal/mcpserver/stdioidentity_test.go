// ABOUTME: Tests of the stdio process's identity: which whoami answers are an identity it can serve, and the
// ABOUTME: startup lookup's lane, its own deadline, and a late answer that is never taken.
package mcpserver

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/apiclient"
)

// stdioKeyID is the key ID of the stdio tests' whoami answers.
const stdioKeyID = "4c1d8f8e-0f3a-4f6c-8e0e-6d5b3a2c1f0e"

// identityFields are the members of a whoami answer the stdio identity depends on.
type identityFields struct {
	principal, keyID, orgID, keyRole, scope, orgRole string
	suspended                                        bool
}

// usableFields is a full-scope member key of testOrgID.
func usableFields() identityFields {
	return identityFields{principal: "api_key", keyID: stdioKeyID, orgID: testOrgID.String(), keyRole: "member", scope: "full", orgRole: "member"}
}

// identityBody is a whoami answer with f.
func identityBody(f identityFields) string {
	return fmt.Sprintf(`{"principal":%q,"user_id":"0b7ab0c4-2b0e-4a5d-9b7e-2f6b1f3c4d5e",`+
		`"api_key":{"id":%q,"name":"ci","role":%q,"scope":%q,"expires_at":null},`+
		`"org":{"id":%q,"name":"Acme","role":%q,"tier":"pro","suspended":%v,`+
		`"rate_limit":{"scope":"org","requests_per_minute":120,"burst":20}},`+
		`"server":{"version":"v1.2.3"}}`, f.principal, f.keyID, f.keyRole, f.scope, f.orgID, f.orgRole, f.suspended)
}

// stdioTestServer returns a stdio server whose client's requests go to rt; its streams are unused.
func stdioTestServer(t *testing.T, c *Catalog, rt http.RoundTripper) *StdioServer {
	t.Helper()
	return NewStdioServer(StdioConfig{Catalog: c, Client: newTestClient(t, rt)})
}

func TestStdioIdentity(t *testing.T) {
	t.Parallel()

	t.Run("the whoami answers an identity is taken from", func(t *testing.T) {
		t.Parallel()
		with := func(change func(f *identityFields)) identityFields {
			f := usableFields()
			change(&f)
			return f
		}
		for _, tc := range []struct {
			name   string
			status int
			fields identityFields
			want   *Caller
		}{
			{"a full-scope member key", 200, usableFields(), &Caller{OrgID: testOrgID, Role: "member", KeyScope: "full"}},
			{"a viewer key", 200, with(func(f *identityFields) { f.keyRole, f.orgRole = "viewer", "viewer" }),
				&Caller{OrgID: testOrgID, Role: "viewer", KeyScope: "full"}},
			{"an admin key lowered to member", 200, with(func(f *identityFields) { f.keyRole = "admin" }),
				&Caller{OrgID: testOrgID, Role: "member", KeyScope: "full"}},
			{"a watch key", 200, with(func(f *identityFields) { f.scope = "watch" }),
				&Caller{OrgID: testOrgID, Role: "member", KeyScope: "watch"}},
			{"a watch key whose creator is a viewer", 200, with(func(f *identityFields) { f.scope, f.orgRole = "watch", "viewer" }),
				&Caller{OrgID: testOrgID, Role: "viewer", KeyScope: "watch"}},
			{"a success other than 200", 201, usableFields(), nil},
			{"a session principal", 200, with(func(f *identityFields) { f.principal = "session" }), nil},
			{"a nil key ID", 200, with(func(f *identityFields) { f.keyID = uuid.Nil.String() }), nil},
			{"a nil org ID", 200, with(func(f *identityFields) { f.orgID = uuid.Nil.String() }), nil},
			{"a suspended org", 200, with(func(f *identityFields) { f.suspended = true }), nil},
			{"an owner key", 200, with(func(f *identityFields) { f.keyRole, f.orgRole = "owner", "owner" }), nil},
			{"an unknown key role", 200, with(func(f *identityFields) { f.keyRole = "superuser" }), nil},
			{"an unknown scope", 200, with(func(f *identityFields) { f.scope = "admin" }), nil},
			{"a watch key issued as admin", 200, with(func(f *identityFields) { f.scope, f.keyRole, f.orgRole = "watch", "admin", "admin" }), nil},
			{"an effective role above the issued one", 200, with(func(f *identityFields) { f.orgRole = "admin" }), nil},
			{"an effective owner role", 200, with(func(f *identityFields) { f.keyRole, f.orgRole = "admin", "owner" }), nil},
			{"an unknown effective role", 200, with(func(f *identityFields) { f.orgRole = "superuser" }), nil},
		} {
			s := stdioTestServer(t, newTestCatalogOnly(t), answerWith(jsonResponse(tc.status, identityBody(tc.fields))))
			got, err := s.LookupIdentity(t.Context())
			if tc.want == nil {
				var idErr *IdentityError
				if !errors.As(err, &idErr) {
					t.Errorf("%s: identity %+v, error %v; want an *IdentityError", tc.name, got, err)
				}
				continue
			}
			if err != nil || got.Caller != *tc.want || got.KeyID != stdioKeyID {
				t.Errorf("%s: identity %+v, error %v; want caller %+v and key ID %s", tc.name, got, err, *tc.want, stdioKeyID)
			}
		}
	})

	t.Run("API refusals come back as the wrapper's errors", func(t *testing.T) {
		t.Parallel()
		s := stdioTestServer(t, newTestCatalogOnly(t), answerWith(jsonResponse(401, `{"title":"Unauthorized","status":401}`)))
		_, err := s.LookupIdentity(t.Context())
		var p *apiclient.Problem
		if !errors.As(err, &p) || p.Status != 401 {
			t.Errorf("error %v, want the 401 problem", err)
		}
	})

	t.Run("the lookup waits in the lane", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			d := &dispatches{answer: answerWith(jsonResponse(200, identityBody(usableFields())))}
			s := stdioTestServer(t, newTestCatalogOnly(t), d)
			release, _ := s.lane.acquire(t.Context())
			done := make(chan error, 1)
			go func() {
				_, err := s.LookupIdentity(t.Context())
				done <- err
			}()
			synctest.Wait()
			if n := d.count(); n != 0 {
				t.Fatalf("%d requests sent while the lane was held", n)
			}
			release()
			if err := <-done; err != nil {
				t.Errorf("lookup after the lane was released: %v", err)
			}
		})
	})

	t.Run("the lookup has its own deadline and never takes a late answer, a refusal included", func(t *testing.T) {
		for name, answer := range map[string]http.Handler{
			"an identity": jsonResponse(200, identityBody(usableFields())),
			"a refusal":   jsonResponse(401, `{"title":"Unauthorized","status":401}`),
		} {
			synctest.Test(t, func(t *testing.T) {
				late := roundTripFunc(func(r *http.Request) (*http.Response, error) {
					time.Sleep(StartupLookupTimeout + time.Second)
					return answerWith(answer)(r)
				})
				s := stdioTestServer(t, newTestCatalogOnly(t), late)
				start := time.Now()
				id, err := s.LookupIdentity(t.Context())
				if !errors.Is(err, context.DeadlineExceeded) {
					t.Errorf("%s after the deadline: identity %+v, error %v; want context.DeadlineExceeded", name, id, err)
				}
				if elapsed := time.Since(start); elapsed < StartupLookupTimeout {
					t.Errorf("%s: the lookup ended after %v, before its deadline", name, elapsed)
				}
			})
		}
	})
}

// newTestCatalogOnly is newTestCatalog without its log buffer.
func newTestCatalogOnly(t *testing.T) *Catalog {
	t.Helper()
	c, _ := newTestCatalog(t)
	return c
}
