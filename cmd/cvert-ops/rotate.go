// ABOUTME: CLI subcommand that re-encrypts every encrypted DB column with the current key.
// ABOUTME: Covers SSO client secrets, TOTP secrets and webhook signing secrets in one transaction.
package main

import (
	"context"
	"encoding/hex"
	"fmt"
	"log/slog"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/spf13/cobra"

	"github.com/scarson/cvert-ops/internal/config"
	"github.com/scarson/cvert-ops/internal/crypto"
	"github.com/scarson/cvert-ops/internal/notify"
)

func rotateEncryptionKeyCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "rotate-encryption-key",
		Short: "Re-encrypt all secrets with the current SSO_ENCRYPTION_KEY",
		Long: `Re-encrypts every encrypted value in the database with SSO_ENCRYPTION_KEY, so
that SSO_ENCRYPTION_KEY_PREVIOUS can be removed. The columns covered:

  sso_connections.client_secret_enc                   SSO client secrets
  mfa_credentials.secret_enc                          TOTP secrets
  notification_channels.signing_secret_enc            webhook signing secrets,
  notification_channels.signing_secret_secondary_enc  soft-deleted channels included

Each value is decrypted with SSO_ENCRYPTION_KEY or, failing that,
SSO_ENCRYPTION_KEY_PREVIOUS, and encrypted again with SSO_ENCRYPTION_KEY. All rows
are updated in one transaction, which locks each row from its read to the commit,
so a concurrent change to a row waits and then applies to the re-encrypted row.
A value that decrypts with neither key fails the run and changes nothing; the
error names the table, the row and the column. For a webhook channel's secondary
secret, clear it (POST /api/v1/orgs/{org_id}/channels/{id}/clear-secondary) and
run the command again. Running it again is always safe.

Requires both SSO_ENCRYPTION_KEY and SSO_ENCRYPTION_KEY_PREVIOUS to be set.

Procedure for a key change:
  1. Give every serve and worker process the new key as SSO_ENCRYPTION_KEY and
     the old key as SSO_ENCRYPTION_KEY_PREVIOUS, and restart them. Under Docker
     Compose, recreate the services with "docker compose up -d": "docker compose
     restart" does not apply changed environment variables.
  2. Run this command with the same two variables.
  3. Wait at least five minutes. A TOTP enrollment token carries a secret
     encrypted under the key in use when it was issued, and lives five minutes.
  4. Remove SSO_ENCRYPTION_KEY_PREVIOUS and restart (under Compose, recreate)
     every serve and worker process.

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

	currentKey, err := parseHexKey(cfg.SSOEncryptionKey, "SSO_ENCRYPTION_KEY")
	if err != nil {
		return err
	}

	previousKey, err := parseHexKey(cfg.SSOEncryptionKeyPrevious, "SSO_ENCRYPTION_KEY_PREVIOUS")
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
		"notification_channels", counts.NotificationChannels)
	fmt.Println("Done. Rows re-encrypted:")
	fmt.Printf("  sso_connections:       %d\n", counts.SSOConnections)
	fmt.Printf("  mfa_credentials:       %d\n", counts.MFACredentials)
	fmt.Printf("  notification_channels: %d\n", counts.NotificationChannels)
	return nil
}

// parseHexKey decodes a hex-encoded 32-byte key, returning a descriptive error
// that names the environment variable on failure.
func parseHexKey(hexStr, envVar string) ([32]byte, error) {
	var key [32]byte
	if hexStr == "" {
		return key, fmt.Errorf("%s is not set", envVar)
	}
	// The decoder's error quotes the offending character of the key, so it is
	// not wrapped.
	raw, err := hex.DecodeString(hexStr)
	if err != nil {
		return key, fmt.Errorf("%s: invalid hex", envVar)
	}
	if len(raw) != 32 {
		return key, fmt.Errorf("%s: need 32 bytes, got %d", envVar, len(raw))
	}
	copy(key[:], raw)
	return key, nil
}

// reEncryptedCounts is the number of rows re-encrypted in each table.
type reEncryptedCounts struct {
	SSOConnections       int
	MFACredentials       int
	NotificationChannels int
}

// encryptedTable names a table, the encrypted columns that reEncryptRows writes,
// and the query that reads and locks its rows: id, the ID of the row's owner (org
// or user), then the columns in the same order.
type encryptedTable struct {
	name       string
	columns    []string
	selectRows string
	// aad returns the associated data a row's values are encrypted with.
	aad func(id, ownerID uuid.UUID) []byte
}

var (
	ssoConnectionsTable = encryptedTable{
		name:    "sso_connections",
		columns: []string{"client_secret_enc"},
		selectRows: `SELECT id, org_id, client_secret_enc FROM sso_connections
			ORDER BY id FOR UPDATE`,
		aad: func(_, orgID uuid.UUID) []byte { return orgID[:] },
	}
	// Email-OTP credentials have no secret.
	mfaCredentialsTable = encryptedTable{
		name:    "mfa_credentials",
		columns: []string{"secret_enc"},
		selectRows: `SELECT id, user_id, secret_enc FROM mfa_credentials
			WHERE secret_enc IS NOT NULL ORDER BY id FOR UPDATE`,
		aad: func(_, userID uuid.UUID) []byte { return userID[:] },
	}
	// Soft-deleted channels are included: their secrets are under the old key
	// too, and a receiving system may still accept them.
	notificationChannelsTable = encryptedTable{
		name:    "notification_channels",
		columns: []string{"signing_secret_enc", "signing_secret_secondary_enc"},
		selectRows: `SELECT id, org_id, signing_secret_enc, signing_secret_secondary_enc FROM notification_channels
			WHERE signing_secret_enc IS NOT NULL OR signing_secret_secondary_enc IS NOT NULL
			ORDER BY id FOR UPDATE`,
		aad: func(id, _ uuid.UUID) []byte { return notify.SigningSecretAAD(id) },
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
// transaction reads every row with SELECT ... FOR UPDATE, then updates each, so a
// concurrent writer waits for the commit and applies to the re-encrypted row. A
// value that decrypts with neither key fails the run and rolls everything back.
//
// afterReads, when not nil, is called after the reads and before the updates, with
// the row locks held. Production passes nil; tests use it to hold the transaction
// open.
func reEncryptAllEncryptedColumns(ctx context.Context, pool *pgxpool.Pool, currentKey, previousKey [32]byte, afterReads func()) (reEncryptedCounts, error) {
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

	if afterReads != nil {
		afterReads()
	}

	for i, table := range tables {
		if err := reEncryptRows(ctx, tx, table, rowsByTable[i], currentKey, previousKey); err != nil {
			return reEncryptedCounts{}, err
		}
	}

	if err := tx.Commit(ctx); err != nil {
		return reEncryptedCounts{}, fmt.Errorf("commit: %w", err)
	}

	return reEncryptedCounts{
		SSOConnections:       len(rowsByTable[0]),
		MFACredentials:       len(rowsByTable[1]),
		NotificationChannels: len(rowsByTable[2]),
	}, nil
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
