// ABOUTME: Integration tests for SSO connection PATCH requests that run at the same time.
// ABOUTME: Holds the connection's row lock so that both requests are in progress, then checks what is stored.
package api

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/scarson/cvert-ops/internal/crypto"
)

// pendingPatch is a PATCH of the org's SSO connection sent in the background. Its
// fields can be read once done is closed.
type pendingPatch struct {
	done   chan struct{}
	status int
	body   []byte
	err    error
}

func (o *orgAPI) startSSOPatch(ctx context.Context, body string) *pendingPatch {
	p := &pendingPatch{done: make(chan struct{})} //nolint:exhaustruct // set by the goroutine
	go func() {
		defer close(p.done)
		req, err := http.NewRequestWithContext(ctx, http.MethodPatch, o.ts.URL+"/api/v1/orgs/"+o.orgID+"/sso", strings.NewReader(body))
		if err != nil {
			p.err = err
			return
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Cookie", "access_token="+o.owner)
		req.Header.Set("X-Requested-By", "CVErt-Ops")
		resp, err := o.ts.Client().Do(req) //nolint:gosec // G704: httptest server URL
		if err != nil {
			p.err = err
			return
		}
		defer resp.Body.Close() //nolint:errcheck
		p.status = resp.StatusCode
		p.body, p.err = io.ReadAll(resp.Body)
	}()
	return p
}

func (p *pendingPatch) wait(t *testing.T, wantStatus int) []byte {
	t.Helper()
	<-p.done
	if p.err != nil || p.status != wantStatus {
		t.Fatalf("PATCH /sso = (%d, %v), want %d (body %s)", p.status, p.err, wantStatus, p.body)
	}
	return p.body
}

// encryptSSOSecret encrypts a client secret as the server stores it for the org.
func (o *orgAPI) encryptSSOSecret(t *testing.T, secret string) []byte {
	t.Helper()
	key, err := o.srv.ssoEncryptionKey()
	if err != nil {
		t.Fatalf("ssoEncryptionKey: %v", err)
	}
	orgID := mustParseUUID(t, o.orgID)
	enc, err := crypto.Encrypt(key, []byte(secret), orgID[:])
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	return enc
}

const ssoConnectionBody = `{"display_name":"IdP","issuer_url":"https://idp.example.com/a","client_id":"c","client_secret":"first-secret"}`

// TestPatchSSO_ConcurrentPatchesKeepEachOthersFields sends two PATCHes of different fields
// while the row is locked. Both are applied, whichever runs first.
func TestPatchSSO_ConcurrentPatchesKeepEachOthersFields(t *testing.T) {
	t.Parallel()
	o := newOrgAPI(t)
	ctx := t.Context()
	orgID := mustParseUUID(t, o.orgID)
	o.must(t, http.MethodPost, "/sso", ssoConnectionBody, http.StatusCreated)

	tx, err := o.db.DB().BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer tx.Rollback() //nolint:errcheck // no-op after commit
	if _, err := tx.ExecContext(ctx, "SELECT 1 FROM sso_connections WHERE org_id = $1 FOR UPDATE", orgID); err != nil {
		t.Fatalf("lock connection: %v", err)
	}
	moved := o.startSSOPatch(ctx, `{"issuer_url":"https://idp.example.net/b","client_secret":"second-secret"}`)
	renamed := o.startSSOPatch(ctx, `{"display_name":"Renamed"}`)
	o.db.WaitForLockWaiters(t, ctx, "SSOConnection", 2, moved.done, renamed.done)
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit: %v", err)
	}
	moved.wait(t, http.StatusOK)
	renamed.wait(t, http.StatusOK)

	got, err := o.db.GetSSOConnection(ctx, orgID)
	if err != nil || got == nil {
		t.Fatalf("GetSSOConnection = (%v, %v)", got, err)
	}
	if got.IssuerUrl != "https://idp.example.net/b" || got.DisplayName != "Renamed" {
		t.Errorf("stored (issuer, name) = (%q, %q), want both changes", got.IssuerUrl, got.DisplayName)
	}
	key, err := o.srv.ssoEncryptionKey()
	if err != nil {
		t.Fatalf("ssoEncryptionKey: %v", err)
	}
	if secret, err := crypto.Decrypt(key, got.ClientSecretEnc, orgID[:]); err != nil || string(secret) != "second-secret" {
		t.Errorf("stored secret = (%q, %v), want second-secret", secret, err)
	}
}

// TestPatchSSO_ChecksTheIssuerStoredWhenItWrites covers a PATCH of the issuer's path, with no
// client secret, that waits for a writer moving the connection to another host with a secret of
// its own. Storing the PATCH's issuer would send that secret to the host it was not saved for.
func TestPatchSSO_ChecksTheIssuerStoredWhenItWrites(t *testing.T) {
	t.Parallel()
	o := newOrgAPI(t)
	ctx := t.Context()
	orgID := mustParseUUID(t, o.orgID)
	o.must(t, http.MethodPost, "/sso", ssoConnectionBody, http.StatusCreated)
	movedSecret := o.encryptSSOSecret(t, "second-secret")

	tx, err := o.db.DB().BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer tx.Rollback() //nolint:errcheck // no-op after commit
	if _, err := tx.ExecContext(ctx, "UPDATE sso_connections SET issuer_url = $1, client_secret_enc = $2 WHERE org_id = $3",
		"https://idp.example.net/a", movedSecret, orgID); err != nil {
		t.Fatalf("move connection: %v", err)
	}
	patch := o.startSSOPatch(ctx, `{"issuer_url":"https://idp.example.com/b"}`)
	o.db.WaitForLockWait(t, ctx, "SSOConnection", patch.done)
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit: %v", err)
	}

	refused := patch.wait(t, http.StatusUnprocessableEntity)
	if got := problemLocations(t, refused); !slices.Equal(got, []string{"body.client_secret"}) {
		t.Errorf("error locations = %v, want [body.client_secret]", got)
	}
	got, err := o.db.GetSSOConnection(ctx, orgID)
	if err != nil || got == nil {
		t.Fatalf("GetSSOConnection = (%v, %v)", got, err)
	}
	if got.IssuerUrl != "https://idp.example.net/a" || !bytes.Equal(got.ClientSecretEnc, movedSecret) {
		t.Errorf("a refused PATCH changed the connection: issuer %q", got.IssuerUrl)
	}
}
