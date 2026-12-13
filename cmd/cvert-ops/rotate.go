// ABOUTME: CLI subcommand that re-encrypts every encrypted DB column with the current key.
// ABOUTME: Covers SSO client secrets, TOTP secrets, webhook signing secrets and the encryption key sentinel in one transaction.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/spf13/cobra"

	"github.com/scarson/cvert-ops/internal/config"
	"github.com/scarson/cvert-ops/internal/crypto"
	"github.com/scarson/cvert-ops/internal/notify"
	"github.com/scarson/cvert-ops/internal/store"
)

func rotateEncryptionKeyCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "rotate-encryption-key",
		Short: "Re-encrypt all encrypted values with the current SSO_ENCRYPTION_KEY",
		Long: `Re-encrypts every encrypted value in the database with SSO_ENCRYPTION_KEY, so
that SSO_ENCRYPTION_KEY_PREVIOUS can be removed. The columns covered:

  sso_connections.client_secret_enc                   SSO client secrets
  mfa_credentials.secret_enc                          TOTP secrets
  notification_channels.signing_secret_enc            webhook signing secrets,
  notification_channels.signing_secret_secondary_enc  soft-deleted channels included
  system_settings.value, key encryption_sentinel      the encryption key sentinel
                                                      (written by serve and worker
                                                      at startup, read by doctor)

Each value is decrypted with SSO_ENCRYPTION_KEY or, failing that,
SSO_ENCRYPTION_KEY_PREVIOUS, and encrypted again with SSO_ENCRYPTION_KEY. All rows
are updated in one transaction, which locks each row (FOR NO KEY UPDATE) from its
read to the commit, so a concurrent change to a row waits and then applies to the
re-encrypted row. Inserts of rows that only reference a locked row, such as
deliveries for a channel, do not wait.

A value that decrypts with neither key fails the run and changes nothing; the
error names the table, the row and the column. Replace the value, then run the
command again (running it again is always safe):
  - Live webhook channel, secondary secret: clear it
    (POST /api/v1/orgs/{org_id}/channels/{id}/clear-secondary).
  - Live webhook channel, primary secret: rotate the secret
    (POST /api/v1/orgs/{org_id}/channels/{id}/rotate-secret), give the new
    secret to the receiving system, then clear the secondary as above.
  - Soft-deleted webhook channel: the endpoints above do not reach it; set the
    named column of that row to NULL in the database.
  - SSO connection: send a new client secret
    (PATCH /api/v1/orgs/{org_id}/sso with client_secret).
  - TOTP secret: the user removes TOTP (DELETE /api/v1/auth/mfa/methods/totp)
    and enrolls again, or an org admin resets the user's MFA
    (POST /api/v1/orgs/{org_id}/members/{user_id}/reset-mfa).
  - Encryption sentinel ("system_settings row encryption_sentinel: decrypt
    value"): it holds no secret and is decrypted after every other value, so
    this error means every other value decrypted. Connected as the migration
    role (DATABASE_URL_MIGRATE), run
      DELETE FROM system_settings WHERE key = 'encryption_sentinel'
    then start a serve or worker, which writes a new one under
    SSO_ENCRYPTION_KEY, and run this command again. Its system_settings count is
    0 when no sentinel is stored.

Requires both SSO_ENCRYPTION_KEY and SSO_ENCRYPTION_KEY_PREVIOUS to be set.

Procedure for a key change:
  1. Give every serve and worker process the new key as SSO_ENCRYPTION_KEY and
     the old key as SSO_ENCRYPTION_KEY_PREVIOUS, and restart them. With more
     than one serve or worker process, stop them all before starting any with
     the new keys: a process still on the old key cannot decrypt a secret that
     a restarted one wrote under the new key, and fails those deliveries
     permanently. Under Docker Compose (one app service, running serve), set
     both in .env and recreate the service:
       docker compose -f docker/compose.yml -f docker/compose.prod.yml \
         --profile app --env-file .env up -d
     ("docker compose restart" does not apply changed environment variables.)
  2. Run this command with the same two variables. Under Compose, run it in the
     app container, which has them after step 1:
       docker compose -f docker/compose.yml -f docker/compose.prod.yml \
         --profile app --env-file .env exec app /cvert-ops rotate-encryption-key
  3. Wait at least five minutes. A TOTP enrollment token carries a secret
     encrypted under the key in use when it was issued, and lives five minutes.
  4. Remove SSO_ENCRYPTION_KEY_PREVIOUS and restart (under Compose, recreate as
     in step 1) every serve and worker process.

Under Compose, a variable exported in the shell overrides --env-file .env.
Unset SSO_ENCRYPTION_KEY and SSO_ENCRYPTION_KEY_PREVIOUS in the shell before
the Compose commands, or keep them in step with the file.

If CVERTOPS_SECRETS_FILE holds the keys, change the file in the same steps as
the environment: a later reload sets each key the file gives a non-empty value,
so a file still holding the old key as SSO_ENCRYPTION_KEY would bring it back.

After step 4, a value left under the old key shows as a decryption failure, not
as a rejected credential: for a webhook channel's primary secret, the channel
test answers 409 and deliveries fail with "signing secret cannot be decrypted
with the configured keys" (an undecryptable secondary secret is only left out
of the signature, with a warning in the log); a TOTP verification answers 500 and the log has "mfa-verify:
verification error" with "decrypt TOTP secret" (a wrong or expired code is a
plain rejection). If putting the previous key back restores access, run this
command again with both keys before removing it.

A config reload (SIGHUP or the admin reload endpoint) is not used for a key
change: a request that read the old key before the reload still writes with it
after the reload, and a reload does not remove a loaded key.`,
		RunE: runRotateEncryptionKey,
	}
}

func runRotateEncryptionKey(cmd *cobra.Command, _ []string) error {
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("config: %w", err)
	}

	// Both keys are required here: the command re-encrypts from the previous key
	// to the current one.
	currentKey, err := config.DecodeEncryptionKey(cfg.SSOEncryptionKey, "SSO_ENCRYPTION_KEY")
	if err != nil {
		return err
	}

	previousKey, err := config.DecodeEncryptionKey(cfg.SSOEncryptionKeyPrevious, "SSO_ENCRYPTION_KEY_PREVIOUS")
	if err != nil {
		return err
	}

	ctx := cmd.Context()
	pool, err := newPool(ctx, cfg)
	if err != nil {
		return fmt.Errorf("database: %w", err)
	}
	defer pool.Close()

	counts, err := reEncryptAllEncryptedColumns(ctx, pool, currentKey, previousKey, nil)
	if err != nil {
		return err
	}

	slog.Info("encryption key rotation complete",
		"sso_connections", counts.SSOConnections,
		"mfa_credentials", counts.MFACredentials,
		"notification_channels", counts.NotificationChannels,
		"system_settings", counts.EncryptionSentinel)
	fmt.Println("Done. Rows re-encrypted:")
	fmt.Printf("  sso_connections:       %d\n", counts.SSOConnections)
	fmt.Printf("  mfa_credentials:       %d\n", counts.MFACredentials)
	fmt.Printf("  notification_channels: %d\n", counts.NotificationChannels)
	fmt.Printf("  system_settings:       %d (encryption sentinel)\n", counts.EncryptionSentinel)
	return nil
}

// reEncryptedCounts is the number of rows re-encrypted in each table.
type reEncryptedCounts struct {
	SSOConnections       int
	MFACredentials       int
	NotificationChannels int
	// EncryptionSentinel is 1 when the system_settings row of the encryption
	// sentinel was re-encrypted, 0 when there is none.
	EncryptionSentinel int
}

// encryptedTable names a table, the encrypted columns that reEncryptRows writes,
// and the query that reads and locks its rows: id, the ID of the row's owner (org
// or user), then the columns in the same order.
//
// The query locks with FOR NO KEY UPDATE, the lock the UPDATE of non-key columns
// takes anyway. It blocks other writers of the row but not the key-share lock of
// a foreign-key check, so rows referencing a locked row (deliveries, rule and
// report bindings, SSO email domains) can still be inserted during the run.
type encryptedTable struct {
	name       string
	columns    []string
	selectRows string
	// aad returns the associated data a row's values are encrypted with.
	aad func(id, ownerID uuid.UUID) []byte
	// count returns the field of reEncryptedCounts that counts this table's rows.
	count func(c *reEncryptedCounts) *int
}

var (
	ssoConnectionsTable = encryptedTable{
		name:    "sso_connections",
		columns: []string{"client_secret_enc"},
		selectRows: `SELECT id, org_id, client_secret_enc FROM sso_connections
			ORDER BY id FOR NO KEY UPDATE`,
		aad:   func(_, orgID uuid.UUID) []byte { return orgID[:] },
		count: func(c *reEncryptedCounts) *int { return &c.SSOConnections },
	}
	// Email-OTP credentials have no secret.
	mfaCredentialsTable = encryptedTable{
		name:    "mfa_credentials",
		columns: []string{"secret_enc"},
		selectRows: `SELECT id, user_id, secret_enc FROM mfa_credentials
			WHERE secret_enc IS NOT NULL ORDER BY id FOR NO KEY UPDATE`,
		aad:   func(_, userID uuid.UUID) []byte { return userID[:] },
		count: func(c *reEncryptedCounts) *int { return &c.MFACredentials },
	}
	// Soft-deleted channels are included: their secrets are under the old key
	// too, and a receiving system may still accept them.
	notificationChannelsTable = encryptedTable{
		name:    "notification_channels",
		columns: []string{"signing_secret_enc", "signing_secret_secondary_enc"},
		selectRows: `SELECT id, org_id, signing_secret_enc, signing_secret_secondary_enc FROM notification_channels
			WHERE signing_secret_enc IS NOT NULL OR signing_secret_secondary_enc IS NOT NULL
			ORDER BY id FOR NO KEY UPDATE`,
		aad:   func(id, _ uuid.UUID) []byte { return notify.SigningSecretAAD(id) },
		count: func(c *reEncryptedCounts) *int { return &c.NotificationChannels },
	}
)

// encryptedRow is one locked row of an encryptedTable: its id, its associated data,
// and the value of each encrypted column, nil where the column is NULL.
type encryptedRow struct {
	id     uuid.UUID
	aad    []byte
	values [][]byte
}

// reEncryptAllEncryptedColumns re-encrypts every encrypted column with currentKey:
// SSO client secrets, TOTP secrets and webhook signing secrets (primary and
// secondary). Each value is decrypted with currentKey or previousKey. One
// transaction reads every row with SELECT ... FOR NO KEY UPDATE, then updates each,
// so a concurrent writer of a row waits for the commit and applies to the
// re-encrypted row. A value that decrypts with neither key fails the run and rolls
// everything back.
//
// afterReads, when not nil, is called after the reads and before the updates, with
// the row locks held. Production passes nil; tests use it to hold the transaction
// open.
func reEncryptAllEncryptedColumns(ctx context.Context, pool *pgxpool.Pool, currentKey, previousKey [32]byte, afterReads func()) (reEncryptedCounts, error) {
	if currentKey == [32]byte{} {
		return reEncryptedCounts{}, fmt.Errorf("current encryption key is required for rotation")
	}
	if previousKey == [32]byte{} {
		return reEncryptedCounts{}, fmt.Errorf("previous encryption key is required for rotation")
	}

	tx, err := pool.Begin(ctx)
	if err != nil {
		return reEncryptedCounts{}, fmt.Errorf("begin transaction: %w", err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck

	// Bypass RLS so the CLI can access every org's rows.
	if _, err := tx.Exec(ctx, "SET LOCAL app.bypass_rls = 'on'"); err != nil {
		return reEncryptedCounts{}, fmt.Errorf("set bypass_rls: %w", err)
	}

	tables := []encryptedTable{ssoConnectionsTable, mfaCredentialsTable, notificationChannelsTable}
	rowsByTable := make([][]encryptedRow, len(tables))
	for i, table := range tables {
		rows, err := readEncryptedRows(ctx, tx, table)
		if err != nil {
			return reEncryptedCounts{}, err
		}
		rowsByTable[i] = rows
	}
	sentinel, err := readEncryptionSentinel(ctx, tx)
	if err != nil {
		return reEncryptedCounts{}, err
	}

	if afterReads != nil {
		afterReads()
	}

	var counts reEncryptedCounts
	for i, table := range tables {
		if err := reEncryptRows(ctx, tx, table, rowsByTable[i], currentKey, previousKey); err != nil {
			return reEncryptedCounts{}, err
		}
		*table.count(&counts) = len(rowsByTable[i])
	}
	if sentinel != nil {
		if err := reEncryptSentinel(ctx, tx, sentinel, currentKey, previousKey); err != nil {
			return reEncryptedCounts{}, err
		}
		counts.EncryptionSentinel = 1
	}

	if err := tx.Commit(ctx); err != nil {
		return reEncryptedCounts{}, fmt.Errorf("commit: %w", err)
	}

	return counts, nil
}

// readEncryptionSentinel reads and locks the encryption sentinel's system_settings
// row. It returns nil when there is none: serve and worker write it at startup.
func readEncryptionSentinel(ctx context.Context, tx pgx.Tx) ([]byte, error) {
	var value []byte
	err := tx.QueryRow(ctx,
		"SELECT value FROM system_settings WHERE key = $1 FOR NO KEY UPDATE",
		store.EncryptionSentinelSetting,
	).Scan(&value)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("query system_settings row %s: %w", store.EncryptionSentinelSetting, err)
	}
	return value, nil
}

// reEncryptSentinel decrypts the sentinel with currentKey or previousKey and
// writes a new encryption of it under currentKey.
func reEncryptSentinel(ctx context.Context, tx pgx.Tx, sentinel []byte, currentKey, previousKey [32]byte) error {
	row := "system_settings row " + store.EncryptionSentinelSetting
	if err := crypto.DecryptSentinel(currentKey, previousKey, sentinel); err != nil {
		return fmt.Errorf("%s: decrypt value: %w", row, err)
	}
	newSentinel, err := crypto.EncryptSentinel(currentKey)
	if err != nil {
		return fmt.Errorf("%s: re-encrypt value: %w", row, err)
	}
	tag, err := tx.Exec(ctx,
		"UPDATE system_settings SET value = $1, updated_at = now() WHERE key = $2",
		newSentinel, store.EncryptionSentinelSetting)
	if err != nil {
		return fmt.Errorf("%s: update: %w", row, err)
	}
	if tag.RowsAffected() != 1 {
		return fmt.Errorf("%s: update: expected 1 row affected, got %d", row, tag.RowsAffected())
	}
	return nil
}

// readEncryptedRows reads and locks every row of table that holds an encrypted value.
func readEncryptedRows(ctx context.Context, tx pgx.Tx, table encryptedTable) ([]encryptedRow, error) {
	rows, err := tx.Query(ctx, table.selectRows)
	if err != nil {
		return nil, fmt.Errorf("query %s: %w", table.name, err)
	}
	defer rows.Close()

	var result []encryptedRow
	for rows.Next() {
		var id, ownerID uuid.UUID
		values := make([][]byte, len(table.columns))
		dest := []any{&id, &ownerID}
		for j := range values {
			dest = append(dest, &values[j])
		}
		if err := rows.Scan(dest...); err != nil {
			return nil, fmt.Errorf("scan %s row: %w", table.name, err)
		}
		result = append(result, encryptedRow{id: id, aad: table.aad(id, ownerID), values: values})
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate %s rows: %w", table.name, err)
	}
	return result, nil
}

// reEncryptRows re-encrypts each row's values with currentKey and writes them back,
// requiring exactly one updated row each. A NULL column stays NULL.
func reEncryptRows(ctx context.Context, tx pgx.Tx, table encryptedTable, rows []encryptedRow, currentKey, previousKey [32]byte) error {
	update := "UPDATE " + table.name + " SET "
	for j, column := range table.columns {
		if j > 0 {
			update += ", "
		}
		update += fmt.Sprintf("%s = $%d", column, j+1)
	}
	update += fmt.Sprintf(" WHERE id = $%d", len(table.columns)+1)

	for _, row := range rows {
		args := make([]any, 0, len(table.columns)+1)
		for j, enc := range row.values {
			if enc == nil {
				args = append(args, nil)
				continue
			}
			plaintext, err := crypto.DecryptWithFallback(currentKey, previousKey, enc, row.aad)
			if err != nil {
				return fmt.Errorf("%s row %s: decrypt %s: %w", table.name, row.id, table.columns[j], err)
			}
			newEnc, err := crypto.Encrypt(currentKey, plaintext, row.aad)
			if err != nil {
				return fmt.Errorf("%s row %s: re-encrypt %s: %w", table.name, row.id, table.columns[j], err)
			}
			args = append(args, newEnc)
		}
		args = append(args, row.id)

		tag, err := tx.Exec(ctx, update, args...)
		if err != nil {
			return fmt.Errorf("%s row %s: update: %w", table.name, row.id, err)
		}
		if tag.RowsAffected() != 1 {
			return fmt.Errorf("%s row %s: update: expected 1 row affected, got %d", table.name, row.id, tag.RowsAffected())
		}
	}
	return nil
}
