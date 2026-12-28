// ABOUTME: Integration tests for SSO connection and email domain store methods.
// ABOUTME: Uses testutil.NewTestDB; each test runs in its own container (t.Parallel).
package store_test

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
)

func TestSSOConnection_CreateAndGet(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	org := db.MustCreateOrg(t, ctx, "SSOOrg1")

	conn, err := db.CreateSSOConnection(ctx, org.ID, "Acme IdP", "https://idp.example.com", "my-client-id", []byte("encrypted-secret"), []string{"openid", "profile"}, false)
	if err != nil {
		t.Fatalf("CreateSSOConnection: %v", err)
	}
	if conn.DisplayName != "Acme IdP" {
		t.Errorf("DisplayName = %q, want %q", conn.DisplayName, "Acme IdP")
	}
	if conn.IssuerUrl != "https://idp.example.com" {
		t.Errorf("IssuerUrl = %q, want %q", conn.IssuerUrl, "https://idp.example.com")
	}
	if conn.ClientID != "my-client-id" {
		t.Errorf("ClientID = %q, want %q", conn.ClientID, "my-client-id")
	}
	if string(conn.ClientSecretEnc) != "encrypted-secret" {
		t.Errorf("ClientSecretEnc mismatch")
	}
	if conn.Enabled {
		t.Error("expected Enabled = false")
	}

	// Get by org ID.
	got, err := db.GetSSOConnection(ctx, org.ID)
	if err != nil {
		t.Fatalf("GetSSOConnection: %v", err)
	}
	if got == nil {
		t.Fatal("GetSSOConnection returned nil")
	}
	if got.ID != conn.ID {
		t.Errorf("ID mismatch: got %v, want %v", got.ID, conn.ID)
	}
	if got.DisplayName != "Acme IdP" {
		t.Errorf("DisplayName = %q, want %q", got.DisplayName, "Acme IdP")
	}
}

func TestSSOConnection_UniquePerOrg(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	org := db.MustCreateOrg(t, ctx, "SSOUniqueOrg")

	_, err := db.CreateSSOConnection(ctx, org.ID, "First", "https://idp1.example.com", "client1", []byte("enc1"), nil, false)
	if err != nil {
		t.Fatalf("first create: %v", err)
	}

	_, err = db.CreateSSOConnection(ctx, org.ID, "Second", "https://idp2.example.com", "client2", []byte("enc2"), nil, false)
	if err == nil {
		t.Fatal("expected error creating second SSO connection for same org, got nil")
	}
}

func TestSSOConnection_Update(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	org := db.MustCreateOrg(t, ctx, "SSOUpdateOrg")

	_, err := db.CreateSSOConnection(ctx, org.ID, "Original", "https://idp.example.com", "client1", []byte("enc1"), nil, false)
	if err != nil {
		t.Fatalf("create: %v", err)
	}

	before, after, _, err := db.UpdateSSOConnection(ctx, org.ID, func(conn *store.SSOConnectionRow) error {
		conn.DisplayName, conn.IssuerUrl, conn.ClientID = "Updated", "https://new-idp.example.com", "new-client"
		conn.ClientSecretEnc, conn.Scopes, conn.Enabled = []byte("enc2"), []string{"openid"}, true
		return nil
	})
	if err != nil {
		t.Fatalf("UpdateSSOConnection: %v", err)
	}
	if before.DisplayName != "Original" || after.DisplayName != "Updated" {
		t.Errorf("returned names = (%q, %q), want (Original, Updated)", before.DisplayName, after.DisplayName)
	}

	got, err := db.GetSSOConnection(ctx, org.ID)
	if err != nil {
		t.Fatalf("GetSSOConnection: %v", err)
	}
	if got.DisplayName != "Updated" {
		t.Errorf("DisplayName = %q, want %q", got.DisplayName, "Updated")
	}
	if got.IssuerUrl != "https://new-idp.example.com" {
		t.Errorf("IssuerUrl = %q, want %q", got.IssuerUrl, "https://new-idp.example.com")
	}
	if got.ClientID != "new-client" {
		t.Errorf("ClientID = %q, want %q", got.ClientID, "new-client")
	}
	if !got.Enabled {
		t.Error("expected Enabled = true after update")
	}
	if string(got.ClientSecretEnc) != "enc2" {
		t.Errorf("ClientSecretEnc = %q, want %q", got.ClientSecretEnc, "enc2")
	}
}

// TestSSOConnection_UpdateRefusedByEditStoresNothing covers an edit that changes a field
// and then fails: its error reaches the caller and the stored connection is unchanged.
func TestSSOConnection_UpdateRefusedByEditStoresNothing(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	org := db.MustCreateOrg(t, ctx, "SSORefusedEditOrg")
	if _, err := db.CreateSSOConnection(ctx, org.ID, "Original", "https://idp.example.com", "client1", []byte("enc1"), nil, false); err != nil {
		t.Fatalf("create: %v", err)
	}

	refused := errors.New("refused")
	before, after, _, err := db.UpdateSSOConnection(ctx, org.ID, func(conn *store.SSOConnectionRow) error {
		conn.DisplayName = "Changed"
		return refused
	})
	if !errors.Is(err, refused) || before != nil || after != nil {
		t.Errorf("UpdateSSOConnection = (%v, %v, %v), want (nil, nil, refused)", before, after, err)
	}
	got, err := db.GetSSOConnection(ctx, org.ID)
	if err != nil || got == nil || got.DisplayName != "Original" {
		t.Errorf("stored connection = (%v, %v), want the name Original", got, err)
	}
}

// TestSSOConnection_UpdateWithoutConnection covers an org with no connection: edit is not
// called, and there is neither a result nor an error.
func TestSSOConnection_UpdateWithoutConnection(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	org := db.MustCreateOrg(t, ctx, "SSONoConnectionOrg")

	before, after, _, err := db.UpdateSSOConnection(ctx, org.ID, func(*store.SSOConnectionRow) error {
		t.Error("edit was called")
		return nil
	})
	if before != nil || after != nil || err != nil {
		t.Errorf("UpdateSSOConnection = (%v, %v, %v), want no result", before, after, err)
	}
}

// TestSSOConnection_MetadataUpdateKeepsStoredSecret covers an edit that leaves the secret
// alone: client_secret_enc stays as the database holds it when the edit runs, whichever
// writer stored it.
func TestSSOConnection_MetadataUpdateKeepsStoredSecret(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	org := db.MustCreateOrg(t, ctx, "SSONilSecretOrg")

	if _, err := db.CreateSSOConnection(ctx, org.ID, "Original", "https://idp.example.com", "client1", []byte("enc1"), nil, false); err != nil {
		t.Fatalf("create: %v", err)
	}
	// A writer that is not the update (key rotation, for example) replaces the
	// ciphertext.
	if _, err := db.Pool().Exec(ctx,
		"UPDATE sso_connections SET client_secret_enc = 'enc-rotated' WHERE org_id = $1", org.ID); err != nil {
		t.Fatalf("replace ciphertext: %v", err)
	}

	if _, _, _, err := db.UpdateSSOConnection(ctx, org.ID, func(conn *store.SSOConnectionRow) error {
		conn.DisplayName, conn.Enabled = "Renamed", true
		return nil
	}); err != nil {
		t.Fatalf("UpdateSSOConnection: %v", err)
	}

	got, err := db.GetSSOConnection(ctx, org.ID)
	if err != nil {
		t.Fatalf("GetSSOConnection: %v", err)
	}
	if got.DisplayName != "Renamed" || !got.Enabled {
		t.Errorf("metadata = (%q, %v), want (%q, true)", got.DisplayName, got.Enabled, "Renamed")
	}
	if string(got.ClientSecretEnc) != "enc-rotated" {
		t.Errorf("ClientSecretEnc = %q, want the stored %q", got.ClientSecretEnc, "enc-rotated")
	}
}

func TestSSOConnection_Delete(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	org := db.MustCreateOrg(t, ctx, "SSODeleteOrg")

	_, err := db.CreateSSOConnection(ctx, org.ID, "ToDelete", "https://idp.example.com", "client1", []byte("enc1"), nil, false)
	if err != nil {
		t.Fatalf("create: %v", err)
	}

	_, err = db.DeleteSSOConnection(ctx, org.ID)
	if err != nil {
		t.Fatalf("DeleteSSOConnection: %v", err)
	}

	got, err := db.GetSSOConnection(ctx, org.ID)
	if err != nil {
		t.Fatalf("GetSSOConnection after delete: %v", err)
	}
	if got != nil {
		t.Error("expected nil after delete, got non-nil")
	}
}

func TestSSOEmailDomain_CRUD(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	org := db.MustCreateOrg(t, ctx, "SSO_DomainOrg")

	conn, err := db.CreateSSOConnection(ctx, org.ID, "DomainTest", "https://idp.example.com", "client1", []byte("enc1"), nil, true)
	if err != nil {
		t.Fatalf("create connection: %v", err)
	}

	// Add domains.
	if err := db.SetSSOEmailDomains(ctx, conn.ID, org.ID, []string{"acme.com", "acme.org"}); err != nil {
		t.Fatalf("SetSSOEmailDomains: %v", err)
	}

	// List domains.
	stored, err := db.ListSSOEmailDomains(ctx, org.ID, conn.ID)
	if err != nil {
		t.Fatalf("ListSSOEmailDomains: %v", err)
	}
	domains := ssoDomainNames(stored)
	if len(domains) != 2 {
		t.Fatalf("domains count = %d, want 2", len(domains))
	}
	if domains[0] != "acme.com" || domains[1] != "acme.org" {
		t.Errorf("domains = %v, want [acme.com acme.org]", domains)
	}

	// Replace domains (bulk replace pattern: delete all, then insert new).
	if err := db.SetSSOEmailDomains(ctx, conn.ID, org.ID, []string{"newacme.com"}); err != nil {
		t.Fatalf("SetSSOEmailDomains (replace): %v", err)
	}
	stored, err = db.ListSSOEmailDomains(ctx, org.ID, conn.ID)
	if err != nil {
		t.Fatalf("ListSSOEmailDomains after replace: %v", err)
	}
	domains = ssoDomainNames(stored)
	if len(domains) != 1 || domains[0] != "newacme.com" {
		t.Errorf("domains after replace = %v, want [newacme.com]", domains)
	}
}

func TestSSOEmailDomain_Uniqueness(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	org1 := db.MustCreateOrg(t, ctx, "SSODomainUniq1")
	org2 := db.MustCreateOrg(t, ctx, "SSODomainUniq2")

	conn1, err := db.CreateSSOConnection(ctx, org1.ID, "Conn1", "https://idp1.example.com", "c1", []byte("e1"), nil, true)
	if err != nil {
		t.Fatalf("setup: CreateSSOConnection(Conn1): %v", err)
	}
	conn2, err := db.CreateSSOConnection(ctx, org2.ID, "Conn2", "https://idp2.example.com", "c2", []byte("e2"), nil, true)
	if err != nil {
		t.Fatalf("setup: CreateSSOConnection(Conn2): %v", err)
	}

	// Org1 claims "shared.com".
	if err := db.SetSSOEmailDomains(ctx, conn1.ID, org1.ID, []string{"shared.com"}); err != nil {
		t.Fatalf("org1 set domain: %v", err)
	}

	// Org2 can list the same domain: listing it proves nothing.
	if err := db.SetSSOEmailDomains(ctx, conn2.ID, org2.ID, []string{"shared.com"}); err != nil {
		t.Fatalf("org2 set domain: %v", err)
	}

	// Only one of them can have it verified.
	verifySSODomain(t, ctx, db, org2.ID, conn2.ID, "shared.com")
	token := ssoDomainToken(t, ctx, db, org1.ID, conn1.ID, "shared.com")
	if _, err := db.MarkSSOEmailDomainVerified(ctx, org1.ID, conn1.ID, "shared.com", token); !errors.Is(err, store.ErrSSODomainTaken) {
		t.Fatalf("org1 verifies the domain org2 has verified: error %v, want ErrSSODomainTaken", err)
	}

	// Once org2 no longer has it, org1 can.
	if err := db.SetSSOEmailDomains(ctx, conn2.ID, org2.ID, nil); err != nil {
		t.Fatalf("org2 removes the domain: %v", err)
	}
	verifySSODomain(t, ctx, db, org1.ID, conn1.ID, "shared.com")
}

func ssoDomainNames(domains []store.SSOEmailDomain) []string {
	names := make([]string, 0, len(domains))
	for _, d := range domains {
		names = append(names, d.Domain)
	}
	return names
}

// ssoDomainToken returns the verification token of a connection's domain.
func ssoDomainToken(t *testing.T, ctx context.Context, db *testutil.TestDB, orgID, connID uuid.UUID, domain string) string {
	t.Helper()
	domains, err := db.ListSSOEmailDomains(ctx, orgID, connID)
	if err != nil {
		t.Fatalf("ListSSOEmailDomains: %v", err)
	}
	for _, d := range domains {
		if d.Domain == domain {
			return d.VerificationToken
		}
	}
	t.Fatalf("the connection has no domain %s", domain)
	return ""
}

func verifySSODomain(t *testing.T, ctx context.Context, db *testutil.TestDB, orgID, connID uuid.UUID, domain string) {
	t.Helper()
	token := ssoDomainToken(t, ctx, db, orgID, connID, domain)
	if found, err := db.MarkSSOEmailDomainVerified(ctx, orgID, connID, domain, token); err != nil || !found {
		t.Fatalf("MarkSSOEmailDomainVerified(%s) = (%v, %v), want true", domain, found, err)
	}
}

// TestSSOEmailDomain_VerificationBelongsToTheListing checks that a verification lasts while the
// domain stays listed, and that a domain removed and added again needs another token.
func TestSSOEmailDomain_VerificationBelongsToTheListing(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	org := db.MustCreateOrg(t, ctx, "SSODomainListing")
	conn, err := db.CreateSSOConnection(ctx, org.ID, "Conn", "https://idp.example.com", "c", []byte("e"), nil, true)
	if err != nil {
		t.Fatalf("CreateSSOConnection: %v", err)
	}
	set := func(domains ...string) {
		t.Helper()
		if err := db.SetSSOEmailDomains(ctx, conn.ID, org.ID, domains); err != nil {
			t.Fatalf("SetSSOEmailDomains(%v): %v", domains, err)
		}
	}
	verified := func(domain string) bool {
		t.Helper()
		row, err := db.LookupSSOByDomain(ctx, domain, false)
		if err != nil {
			t.Fatalf("LookupSSOByDomain: %v", err)
		}
		return row != nil
	}

	set("a.example.com", "b.example.com")
	first := ssoDomainToken(t, ctx, db, org.ID, conn.ID, "a.example.com")
	if other := ssoDomainToken(t, ctx, db, org.ID, conn.ID, "b.example.com"); len(first) != 64 || first == other {
		t.Errorf("tokens %q and %q, want two different ones of 64 characters", first, other)
	}
	if found, err := db.MarkSSOEmailDomainVerified(ctx, org.ID, conn.ID, "a.example.com", "another token"); err != nil || found {
		t.Errorf("verify with another token = (%v, %v), want false", found, err)
	}
	verifySSODomain(t, ctx, db, org.ID, conn.ID, "a.example.com")
	verifySSODomain(t, ctx, db, org.ID, conn.ID, "a.example.com") // again changes nothing

	set("a.example.com", "c.example.com")
	if !verified("a.example.com") || verified("c.example.com") {
		t.Error("after another domain was added: want a.example.com verified and c.example.com not")
	}

	set("c.example.com")
	set("a.example.com", "c.example.com")
	if verified("a.example.com") {
		t.Error("a.example.com is verified after it was removed and added again")
	}
	if again := ssoDomainToken(t, ctx, db, org.ID, conn.ID, "a.example.com"); again == first {
		t.Error("a.example.com has the token of its earlier listing")
	}
}

// TestSSOEmailDomain_OtherOrgCannotVerify checks tenant isolation of the verification.
func TestSSOEmailDomain_OtherOrgCannotVerify(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	org := db.MustCreateOrg(t, ctx, "SSODomainOwner")
	other := db.MustCreateOrg(t, ctx, "SSODomainOther")
	conn, err := db.CreateSSOConnection(ctx, org.ID, "Conn", "https://idp.example.com", "c", []byte("e"), nil, true)
	if err != nil {
		t.Fatalf("CreateSSOConnection: %v", err)
	}
	if err := db.SetSSOEmailDomains(ctx, conn.ID, org.ID, []string{"example.com"}); err != nil {
		t.Fatalf("SetSSOEmailDomains: %v", err)
	}
	token := ssoDomainToken(t, ctx, db, org.ID, conn.ID, "example.com")

	appStore := db.AppStore
	if found, err := appStore.MarkSSOEmailDomainVerified(ctx, other.ID, conn.ID, "example.com", token); err != nil || found {
		t.Errorf("another org verifies the domain = (%v, %v), want false", found, err)
	}
	if found, err := appStore.MarkSSOEmailDomainVerified(ctx, org.ID, conn.ID, "example.com", token); err != nil || !found {
		t.Errorf("the org verifies its domain = (%v, %v), want true", found, err)
	}
}

// TestSSOLookupByDomain_Unverified checks which connection a domain leads to when several list it.
func TestSSOLookupByDomain_Unverified(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	var orgs, conns []uuid.UUID
	for _, name := range []string{"First", "Second"} {
		org := db.MustCreateOrg(t, ctx, "SSOUnverified"+name)
		conn, err := db.CreateSSOConnection(ctx, org.ID, name, "https://idp.example.com", "c", []byte("e"), nil, true)
		if err != nil {
			t.Fatalf("CreateSSOConnection: %v", err)
		}
		if err := db.SetSSOEmailDomains(ctx, conn.ID, org.ID, []string{"example.com"}); err != nil {
			t.Fatalf("SetSSOEmailDomains: %v", err)
		}
		orgs, conns = append(orgs, org.ID), append(conns, conn.ID)
	}
	lookup := func(includeUnverified bool) uuid.UUID {
		t.Helper()
		row, err := db.LookupSSOByDomain(ctx, "example.com", includeUnverified)
		if err != nil {
			t.Fatalf("LookupSSOByDomain: %v", err)
		}
		if row == nil {
			return uuid.Nil
		}
		return row.ID
	}

	if got := lookup(false); got != uuid.Nil {
		t.Errorf("verified only: connection %v, want none", got)
	}
	if got := lookup(true); got != conns[0] {
		t.Errorf("unverified too: connection %v, want the older one, %v", got, conns[0])
	}
	verifySSODomain(t, ctx, db, orgs[1], conns[1], "example.com")
	for _, includeUnverified := range []bool{false, true} {
		if got := lookup(includeUnverified); got != conns[1] {
			t.Errorf("includeUnverified=%v: connection %v, want the verified one, %v", includeUnverified, got, conns[1])
		}
	}
}

func TestSSOEmailDomain_CascadeDelete(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	org := db.MustCreateOrg(t, ctx, "SSOCascadeOrg")

	conn, err := db.CreateSSOConnection(ctx, org.ID, "Cascade", "https://idp.example.com", "c1", []byte("e1"), nil, true)
	if err != nil {
		t.Fatalf("setup: CreateSSOConnection(Cascade): %v", err)
	}
	if err := db.SetSSOEmailDomains(ctx, conn.ID, org.ID, []string{"cascade.com"}); err != nil {
		t.Fatalf("set domains: %v", err)
	}

	// Delete the connection — domains should cascade.
	if _, err := db.DeleteSSOConnection(ctx, org.ID); err != nil {
		t.Fatalf("delete connection: %v", err)
	}

	// Verify domains are gone by checking if another org can now claim it.
	org2 := db.MustCreateOrg(t, ctx, "SSOCascadeOrg2")
	conn2, err := db.CreateSSOConnection(ctx, org2.ID, "After", "https://idp2.example.com", "c2", []byte("e2"), nil, true)
	if err != nil {
		t.Fatalf("setup: CreateSSOConnection(After): %v", err)
	}
	if err := db.SetSSOEmailDomains(ctx, conn2.ID, org2.ID, []string{"cascade.com"}); err != nil {
		t.Fatalf("expected cascade.com to be available after cascade delete: %v", err)
	}
}

func TestSSOLookupByDomain(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	org := db.MustCreateOrg(t, ctx, "SSOLookupOrg")

	conn, err := db.CreateSSOConnection(ctx, org.ID, "Lookup", "https://idp.example.com", "c1", []byte("e1"), nil, true)
	if err != nil {
		t.Fatalf("setup: CreateSSOConnection(Lookup): %v", err)
	}
	if err := db.SetSSOEmailDomains(ctx, conn.ID, org.ID, []string{"lookup.com"}); err != nil {
		t.Fatalf("set domains: %v", err)
	}

	verifySSODomain(t, ctx, db, org.ID, conn.ID, "lookup.com")

	// Lookup existing domain.
	result, err := db.LookupSSOByDomain(ctx, "lookup.com", false)
	if err != nil {
		t.Fatalf("LookupSSOByDomain: %v", err)
	}
	if result == nil {
		t.Fatal("expected non-nil result for existing domain")
	}
	if result.ID != conn.ID {
		t.Errorf("ID = %v, want %v", result.ID, conn.ID)
	}
	if result.DisplayName != "Lookup" {
		t.Errorf("DisplayName = %q, want %q", result.DisplayName, "Lookup")
	}

	// Lookup non-existent domain.
	result, err = db.LookupSSOByDomain(ctx, "nonexistent.com", false)
	if err != nil {
		t.Fatalf("LookupSSOByDomain (nonexistent): %v", err)
	}
	if result != nil {
		t.Error("expected nil for nonexistent domain")
	}
}

func TestSSOLookupByDomain_DisabledConnection(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	org := db.MustCreateOrg(t, ctx, "SSODisabledOrg")

	// Create disabled connection.
	conn, err := db.CreateSSOConnection(ctx, org.ID, "Disabled", "https://idp.example.com", "c1", []byte("e1"), nil, false)
	if err != nil {
		t.Fatalf("setup: CreateSSOConnection(Disabled): %v", err)
	}
	if err := db.SetSSOEmailDomains(ctx, conn.ID, org.ID, []string{"disabled.com"}); err != nil {
		t.Fatalf("set domains: %v", err)
	}

	verifySSODomain(t, ctx, db, org.ID, conn.ID, "disabled.com")

	// Lookup should return nil because connection is disabled.
	result, err := db.LookupSSOByDomain(ctx, "disabled.com", false)
	if err != nil {
		t.Fatalf("LookupSSOByDomain: %v", err)
	}
	if result != nil {
		t.Error("expected nil for disabled connection domain")
	}
}

func TestSSOGetConnectionByID(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	org := db.MustCreateOrg(t, ctx, "SSOGetByIDOrg")

	conn, err := db.CreateSSOConnection(ctx, org.ID, "ByID", "https://idp.example.com", "c1", []byte("e1"), nil, true)
	if err != nil {
		t.Fatalf("setup: CreateSSOConnection(ByID): %v", err)
	}

	got, err := db.GetSSOConnectionByID(ctx, conn.ID)
	if err != nil {
		t.Fatalf("GetSSOConnectionByID: %v", err)
	}
	if got == nil {
		t.Fatal("expected non-nil result")
	}
	if got.DisplayName != "ByID" {
		t.Errorf("DisplayName = %q, want %q", got.DisplayName, "ByID")
	}
}
