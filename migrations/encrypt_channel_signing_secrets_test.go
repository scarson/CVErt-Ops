// ABOUTME: Applies the signing secret encryption migration to a database holding a webhook channel with both secrets.
// ABOUTME: Checks the plaintext columns are gone, the ciphertext columns start empty and survive a rerun, and down restores empty columns.
package migrations_test

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/golang-migrate/migrate/v4"
	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/testutil"
	"github.com/scarson/cvert-ops/migrations"
)

// channelColumns returns which of the four signing secret columns
// notification_channels has.
func channelColumns(t *testing.T, ctx context.Context, tdb *testutil.TestDB) map[string]bool {
	t.Helper()
	rows, err := tdb.DB().QueryContext(ctx, `SELECT column_name FROM information_schema.columns
		WHERE table_name = 'notification_channels'
		  AND column_name IN ('signing_secret', 'signing_secret_secondary', 'signing_secret_enc', 'signing_secret_secondary_enc')`)
	if err != nil {
		t.Fatalf("read notification_channels columns: %v", err)
	}
	defer rows.Close() //nolint:errcheck // read-only query
	got := map[string]bool{}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatalf("scan column name: %v", err)
		}
		got[name] = true
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate columns: %v", err)
	}
	return got
}

func TestEncryptChannelSigningSecretsMigration(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tdb := testutil.NewTestDB(t)
	org := tdb.MustCreateOrg(t, ctx, "SigningSecretMigrationOrg")

	m := newMigrator(t, tdb)
	if err := m.Migrate(69); err != nil {
		t.Fatalf("migrate down to 000069: %v", err)
	}
	requireSchemaVersion(t, ctx, tdb, 69)

	channelID := uuid.New()
	if _, err := tdb.DB().ExecContext(ctx, `INSERT INTO notification_channels
		(id, org_id, name, type, config, signing_secret, signing_secret_secondary)
		VALUES ($1, $2, 'Hook', 'webhook', '{"url":"https://hooks.example.com/x"}', 'plain-primary', 'plain-secondary')`,
		channelID, org.ID); err != nil {
		t.Fatalf("insert webhook channel with plaintext secrets: %v", err)
	}

	if err := m.Migrate(70); err != nil {
		t.Fatalf("migrate up to 000070: %v", err)
	}
	requireSchemaVersion(t, ctx, tdb, 70)
	cols := channelColumns(t, ctx, tdb)
	if cols["signing_secret"] || cols["signing_secret_secondary"] {
		t.Errorf("after up: plaintext columns remain: %v", cols)
	}
	if !cols["signing_secret_enc"] || !cols["signing_secret_secondary_enc"] {
		t.Fatalf("after up: ciphertext columns missing: %v", cols)
	}
	requireChannelWithoutCiphertext(t, ctx, tdb, channelID)

	// The up file is safe to run again, as a retried deploy would: secrets stored
	// after the first run survive the second.
	primaryEnc, secondaryEnc := []byte("stored-primary-ciphertext"), []byte("stored-secondary-ciphertext")
	if _, err := tdb.DB().ExecContext(ctx, `UPDATE notification_channels
		SET signing_secret_enc = $1, signing_secret_secondary_enc = $2 WHERE id = $3`,
		primaryEnc, secondaryEnc, channelID); err != nil {
		t.Fatalf("store ciphertexts: %v", err)
	}
	runMigrationFile(t, ctx, tdb.DB(), "000070_encrypt_channel_signing_secrets.up.sql")
	var gotPrimary, gotSecondary []byte
	if err := tdb.DB().QueryRowContext(ctx, `SELECT signing_secret_enc, signing_secret_secondary_enc FROM notification_channels WHERE id = $1`,
		channelID).Scan(&gotPrimary, &gotSecondary); err != nil {
		t.Fatalf("read ciphertexts after rerun: %v", err)
	}
	if !bytes.Equal(gotPrimary, primaryEnc) || !bytes.Equal(gotSecondary, secondaryEnc) {
		t.Errorf("after rerun: ciphertexts = %q, %q; want %q, %q", gotPrimary, gotSecondary, primaryEnc, secondaryEnc)
	}

	if err := m.Migrate(69); err != nil {
		t.Fatalf("migrate down to 000069: %v", err)
	}
	cols = channelColumns(t, ctx, tdb)
	if cols["signing_secret_enc"] || cols["signing_secret_secondary_enc"] {
		t.Errorf("after down: ciphertext columns remain: %v", cols)
	}
	if !cols["signing_secret"] || !cols["signing_secret_secondary"] {
		t.Fatalf("after down: plaintext columns missing: %v", cols)
	}
	var primary, secondary *string
	if err := tdb.DB().QueryRowContext(ctx, `SELECT signing_secret, signing_secret_secondary FROM notification_channels WHERE id = $1`, channelID).Scan(&primary, &secondary); err != nil {
		t.Fatalf("read channel after down: %v", err)
	}
	if primary != nil || secondary != nil {
		t.Errorf("after down: secrets = %v, %v; want both NULL", primary, secondary)
	}

	latest, err := migrations.LatestVersion()
	if err != nil {
		t.Fatalf("latest migration version: %v", err)
	}
	if err := m.Migrate(uint(latest)); err != nil && !errors.Is(err, migrate.ErrNoChange) { //nolint:gosec // G115: migration versions are small positive numbers
		t.Fatalf("migrate up to %d: %v", latest, err)
	}
}

// requireChannelWithoutCiphertext fails the test unless the channel still exists
// with both ciphertext columns NULL.
func requireChannelWithoutCiphertext(t *testing.T, ctx context.Context, tdb *testutil.TestDB, channelID uuid.UUID) {
	t.Helper()
	var primary, secondary []byte
	var name string
	if err := tdb.DB().QueryRowContext(ctx, `SELECT name, signing_secret_enc, signing_secret_secondary_enc FROM notification_channels WHERE id = $1`, channelID).Scan(&name, &primary, &secondary); err != nil {
		t.Fatalf("read channel: %v", err)
	}
	if name != "Hook" {
		t.Errorf("channel name = %q, want Hook", name)
	}
	if primary != nil || secondary != nil {
		t.Errorf("ciphertexts = %x, %x; want both NULL", primary, secondary)
	}
}
