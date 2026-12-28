// ABOUTME: Applies migration 000082 to SSO email domains on real Postgres, down then up.
// ABOUTME: Checks that domains come out unverified with a value each, and which row the way down keeps.
package migrations_test

import (
	"context"
	"testing"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/testutil"
)

func TestSSOEmailDomainVerificationMigrationRoundTrip(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tdb := testutil.NewTestDB(t)

	var conns []uuid.UUID
	for _, name := range []string{"First", "Second", "Third"} {
		org := tdb.MustCreateOrg(t, ctx, "DomainMigration"+name)
		conn, err := tdb.CreateSSOConnection(ctx, org.ID, name, "https://idp.example.com", "c", []byte("e"), nil, true)
		if err != nil {
			t.Fatalf("CreateSSOConnection: %v", err)
		}
		if err := tdb.SetSSOEmailDomains(ctx, conn.ID, org.ID, []string{"shared.example.com", name + ".example.com"}); err != nil {
			t.Fatalf("SetSSOEmailDomains: %v", err)
		}
		conns = append(conns, conn.ID)
	}
	if _, err := tdb.DB().ExecContext(ctx,
		`UPDATE sso_email_domains SET verified_at = now() WHERE domain = 'shared.example.com' AND sso_connection_id = $1`, conns[1]); err != nil {
		t.Fatalf("verify a domain: %v", err)
	}

	m := newMigrator(t, tdb)
	if err := m.Migrate(81); err != nil {
		t.Fatalf("migrate down to 000081: %v", err)
	}
	var kept uuid.UUID
	var rows int
	if err := tdb.DB().QueryRowContext(ctx, `SELECT
		(SELECT sso_connection_id FROM sso_email_domains WHERE domain = 'shared.example.com'),
		(SELECT count(*) FROM sso_email_domains)`).Scan(&kept, &rows); err != nil {
		t.Fatalf("read the domains after down: %v", err)
	}
	if kept != conns[1] || rows != 4 {
		t.Errorf("after down: %d domains, the shared one of connection %v; want 4 and the verified one's, %v", rows, kept, conns[1])
	}

	if err := m.Migrate(82); err != nil {
		t.Fatalf("migrate up to 000082: %v", err)
	}
	requireSchemaVersion(t, ctx, tdb, 82)
	var verified, tokens int
	if err := tdb.DB().QueryRowContext(ctx,
		`SELECT count(verified_at), count(DISTINCT verification_token) FROM sso_email_domains WHERE length(verification_token) = 64`).Scan(&verified, &tokens); err != nil {
		t.Fatalf("read the domains after up: %v", err)
	}
	if verified != 0 || tokens != 4 {
		t.Errorf("after up: %d verified domains and %d values, want none and 4", verified, tokens)
	}
}
