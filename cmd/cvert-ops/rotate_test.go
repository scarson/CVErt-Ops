// ABOUTME: Tests for the rotate-encryption-key command's re-encryption of every encrypted column.
// ABOUTME: Covers SSO, TOTP and webhook secrets, rollback, concurrent writers, and key refusal.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/crypto"
	"github.com/scarson/cvert-ops/internal/notify"
	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// rotationFixture holds the encrypted values seedRotationFixture stores, all under
// one key, with the plaintext each one holds.
type rotationFixture struct {
	orgID  uuid.UUID
	userID uuid.UUID

	ssoID     uuid.UUID
	ssoSecret string

	totpID     uuid.UUID
	totpSecret string
	emailOTPID uuid.UUID

	// liveChannelID has a primary and a secondary secret; deletedChannelID is a
	// soft-deleted webhook channel with a primary secret; emailChannelID has neither.
	liveChannelID    uuid.UUID
	livePrimary      string
	liveSecondary    string
	deletedChannelID uuid.UUID
	deletedPrimary   string
	emailChannelID   uuid.UUID
}

// seedRotationFixture stores an SSO connection, a TOTP credential, an email-OTP
// credential (no secret), a webhook channel with primary and secondary secrets, a
// soft-deleted webhook channel and an email channel, with every secret encrypted
// under key.
func seedRotationFixture(t *testing.T, ctx context.Context, db *testutil.TestDB, key [32]byte) rotationFixture {
	t.Helper()
	f := rotationFixture{ //nolint:gosec // G101: test plaintexts, never real credentials
		ssoSecret:      "sso-client-secret",
		totpSecret:     "JBSWY3DPEHPK3PXP",
		livePrimary:    "live-primary-secret",
		liveSecondary:  "live-secondary-secret",
		deletedPrimary: "deleted-primary-secret",
	}

	org := db.MustCreateOrg(t, ctx, "rotate-test-org")
	f.orgID = org.ID
	user := db.MustCreateUser(t, ctx, "rotate-test@example.com", "Rotate Test", "hash", 1)
	f.userID = user.ID

	conn, err := db.CreateSSOConnection(ctx, f.orgID, "Test IDP", "https://idp.example.com", "client123",
		mustEncrypt(t, key, f.ssoSecret, f.orgID[:]), []string{"openid"}, true)
	if err != nil {
		t.Fatalf("create SSO connection: %v", err)
	}
	f.ssoID = conn.ID

	totp, err := db.CreateMFACredential(ctx, f.userID, "totp", mustEncrypt(t, key, f.totpSecret, f.userID[:]))
	if err != nil {
		t.Fatalf("create TOTP credential: %v", err)
	}
	f.totpID = totp.ID
	emailOTP, err := db.CreateMFACredential(ctx, f.userID, "email_otp", nil)
	if err != nil {
		t.Fatalf("create email-OTP credential: %v", err)
	}
	f.emailOTPID = emailOTP.ID

	webhookConfig := json.RawMessage(`{"url":"https://hooks.example.com/rotate"}`)
	f.liveChannelID = uuid.New()
	if _, err := db.CreateNotificationChannel(ctx, f.orgID, f.liveChannelID, "live-hook", "webhook", webhookConfig,
		mustEncrypt(t, key, f.liveSecondary, notify.SigningSecretAAD(f.liveChannelID))); err != nil {
		t.Fatalf("create live channel: %v", err)
	}
	// Rotation moves the first secret to the secondary slot.
	if ok, err := db.RotateSigningSecret(ctx, f.orgID, f.liveChannelID,
		mustEncrypt(t, key, f.livePrimary, notify.SigningSecretAAD(f.liveChannelID))); err != nil || !ok {
		t.Fatalf("rotate live channel secret = (%v, %v), want (true, nil)", ok, err)
	}

	f.deletedChannelID = uuid.New()
	if _, err := db.CreateNotificationChannel(ctx, f.orgID, f.deletedChannelID, "deleted-hook", "webhook", webhookConfig,
		mustEncrypt(t, key, f.deletedPrimary, notify.SigningSecretAAD(f.deletedChannelID))); err != nil {
		t.Fatalf("create deleted channel: %v", err)
	}
	if err := db.SoftDeleteNotificationChannel(ctx, f.orgID, f.deletedChannelID); err != nil {
		t.Fatalf("soft-delete channel: %v", err)
	}

	f.emailChannelID = uuid.New()
	if _, err := db.CreateNotificationChannel(ctx, f.orgID, f.emailChannelID, "email-channel", "email",
		json.RawMessage(`{"recipients":["a@example.com"]}`), nil); err != nil {
		t.Fatalf("create email channel: %v", err)
	}

	// serve and worker write the sentinel at startup.
	if err := db.AppStore.EnsureEncryptionSentinel(ctx, key, [32]byte{}); err != nil {
		t.Fatalf("write encryption sentinel: %v", err)
	}
	return f
}

// readSentinel returns the stored encryption sentinel.
func readSentinel(t *testing.T, ctx context.Context, db *testutil.TestDB) []byte {
	t.Helper()
	var b []byte
	if err := db.Pool().QueryRow(ctx,
		"SELECT value FROM system_settings WHERE key = $1", store.EncryptionSentinelSetting,
	).Scan(&b); err != nil {
		t.Fatalf("read encryption sentinel: %v", err)
	}
	return b
}

// encryptedValue is one encrypted column of one row, with the associated data it is
// bound to and the plaintext it holds.
type encryptedValue struct {
	name      string
	query     string
	id        uuid.UUID
	aad       []byte
	plaintext string
}

// encryptedValues lists every encrypted value the fixture stores.
func (f rotationFixture) encryptedValues() []encryptedValue {
	return []encryptedValue{
		{"sso client secret", "SELECT client_secret_enc FROM sso_connections WHERE id = $1", f.ssoID, f.orgID[:], f.ssoSecret},
		{"TOTP secret", "SELECT secret_enc FROM mfa_credentials WHERE id = $1", f.totpID, f.userID[:], f.totpSecret},
		{"live primary", "SELECT signing_secret_enc FROM notification_channels WHERE id = $1", f.liveChannelID, notify.SigningSecretAAD(f.liveChannelID), f.livePrimary},
		{"live secondary", "SELECT signing_secret_secondary_enc FROM notification_channels WHERE id = $1", f.liveChannelID, notify.SigningSecretAAD(f.liveChannelID), f.liveSecondary},
		{"deleted primary", "SELECT signing_secret_enc FROM notification_channels WHERE id = $1", f.deletedChannelID, notify.SigningSecretAAD(f.deletedChannelID), f.deletedPrimary},
	}
}

// readBytes returns the single bytea value that query selects for id.
func readBytes(t *testing.T, ctx context.Context, db *testutil.TestDB, query string, id uuid.UUID) []byte {
	t.Helper()
	var b []byte
	if err := db.Pool().QueryRow(ctx, query, id).Scan(&b); err != nil {
		t.Fatalf("%s [%s]: %v", query, id, err)
	}
	return b
}

// assertUnderKeyAlone checks that every encrypted value of the fixture decrypts with
// key, to its plaintext, and does not decrypt with otherKey.
func assertUnderKeyAlone(t *testing.T, ctx context.Context, db *testutil.TestDB, f rotationFixture, key, otherKey [32]byte) {
	t.Helper()
	for _, v := range f.encryptedValues() {
		enc := readBytes(t, ctx, db, v.query, v.id)
		plain, err := crypto.Decrypt(key, enc, v.aad)
		if err != nil {
			t.Errorf("%s: decrypt with expected key: %v", v.name, err)
			continue
		}
		if string(plain) != v.plaintext {
			t.Errorf("%s: plaintext = %q, want %q", v.name, plain, v.plaintext)
		}
		if _, err := crypto.Decrypt(otherKey, enc, v.aad); err == nil {
			t.Errorf("%s: also decrypts with the other key", v.name)
		}
	}

	sentinel := readSentinel(t, ctx, db)
	if err := crypto.DecryptSentinel(key, [32]byte{}, sentinel); err != nil {
		t.Errorf("encryption sentinel: decrypt with expected key: %v", err)
	}
	if err := crypto.DecryptSentinel(otherKey, [32]byte{}, sentinel); err == nil {
		t.Error("encryption sentinel: also decrypts with the other key")
	}
}

func TestRotateEncryptionKey_ReEncryptsEveryEncryptedColumn(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	oldKey := generateTestKey(t)
	newKey := generateTestKey(t)
	f := seedRotationFixture(t, ctx, db, oldKey)

	// The command connects as the application role, which RLS restricts.
	counts, err := reEncryptAllEncryptedColumns(ctx, db.AppStore.Pool(), newKey, oldKey, nil)
	if err != nil {
		t.Fatalf("reEncryptAllEncryptedColumns: %v", err)
	}

	want := reEncryptedCounts{SSOConnections: 1, MFACredentials: 1, NotificationChannels: 2, EncryptionSentinel: 1}
	if counts != want {
		t.Errorf("counts = %+v, want %+v", counts, want)
	}
	assertUnderKeyAlone(t, ctx, db, f, newKey, oldKey)

	if enc := readBytes(t, ctx, db, "SELECT secret_enc FROM mfa_credentials WHERE id = $1", f.emailOTPID); enc != nil {
		t.Errorf("email-OTP secret_enc = %x, want NULL", enc)
	}
	for _, column := range []string{"signing_secret_enc", "signing_secret_secondary_enc"} {
		if enc := readBytes(t, ctx, db, "SELECT "+column+" FROM notification_channels WHERE id = $1", f.emailChannelID); enc != nil {
			t.Errorf("email channel %s = %x, want NULL", column, enc)
		}
	}
	if enc := readBytes(t, ctx, db, "SELECT signing_secret_secondary_enc FROM notification_channels WHERE id = $1", f.deletedChannelID); enc != nil {
		t.Errorf("deleted channel secondary = %x, want NULL", enc)
	}
}

// TestRotateEncryptionKey_MixedKeysAndRerun starts from values under both keys, as
// after processes using the new key have written some of them: the SSO secret and
// the live channel's primary under the new key, the rest (the live channel's
// secondary included) under the old one. The run leaves every value under the new
// key alone, and a second run with the same keys does the same.
func TestRotateEncryptionKey_MixedKeysAndRerun(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	oldKey := generateTestKey(t)
	newKey := generateTestKey(t)
	f := seedRotationFixture(t, ctx, db, oldKey)

	if _, err := db.Pool().Exec(ctx, "UPDATE sso_connections SET client_secret_enc = $1 WHERE id = $2",
		mustEncrypt(t, newKey, f.ssoSecret, f.orgID[:]), f.ssoID); err != nil {
		t.Fatalf("store SSO secret under the new key: %v", err)
	}
	if _, err := db.Pool().Exec(ctx, "UPDATE notification_channels SET signing_secret_enc = $1 WHERE id = $2",
		mustEncrypt(t, newKey, f.livePrimary, notify.SigningSecretAAD(f.liveChannelID)), f.liveChannelID); err != nil {
		t.Fatalf("store live primary under the new key: %v", err)
	}

	want := reEncryptedCounts{SSOConnections: 1, MFACredentials: 1, NotificationChannels: 2, EncryptionSentinel: 1}
	for _, run := range []string{"first run", "second run"} {
		counts, err := reEncryptAllEncryptedColumns(ctx, db.AppStore.Pool(), newKey, oldKey, nil)
		if err != nil {
			t.Fatalf("%s: reEncryptAllEncryptedColumns: %v", run, err)
		}
		if counts != want {
			t.Errorf("%s: counts = %+v, want %+v", run, counts, want)
		}
		assertUnderKeyAlone(t, ctx, db, f, newKey, oldKey)
	}
}

// TestRotateEncryptionKey_UndecryptableValueRollsBackEverything corrupts one value
// at a time. The run fails with an error naming the table, the row and the column,
// and every value, including those the run re-encrypted before the failure, is
// still the ciphertext it was before the run.
func TestRotateEncryptionKey_UndecryptableValueRollsBackEverything(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name   string
		table  string
		column string
		row    func(f rotationFixture) uuid.UUID
		aad    func(f rotationFixture) []byte
	}{
		{"sso client secret", "sso_connections", "client_secret_enc",
			func(f rotationFixture) uuid.UUID { return f.ssoID },
			func(f rotationFixture) []byte { return f.orgID[:] }},
		{"TOTP secret", "mfa_credentials", "secret_enc",
			func(f rotationFixture) uuid.UUID { return f.totpID },
			func(f rotationFixture) []byte { return f.userID[:] }},
		{"webhook primary", "notification_channels", "signing_secret_enc",
			func(f rotationFixture) uuid.UUID { return f.liveChannelID },
			func(f rotationFixture) []byte { return notify.SigningSecretAAD(f.liveChannelID) }},
		{"webhook secondary", "notification_channels", "signing_secret_secondary_enc",
			func(f rotationFixture) uuid.UUID { return f.liveChannelID },
			func(f rotationFixture) []byte { return notify.SigningSecretAAD(f.liveChannelID) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			db := testutil.NewTestDB(t)
			ctx := context.Background()
			oldKey := generateTestKey(t)
			newKey := generateTestKey(t)
			f := seedRotationFixture(t, ctx, db, oldKey)

			unknownKey := generateTestKey(t)
			rowID := tc.row(f)
			if _, err := db.Pool().Exec(ctx, "UPDATE "+tc.table+" SET "+tc.column+" = $1 WHERE id = $2",
				mustEncrypt(t, unknownKey, "unreadable", tc.aad(f)), rowID); err != nil {
				t.Fatalf("store undecryptable value: %v", err)
			}

			before := make(map[string][]byte)
			for _, v := range f.encryptedValues() {
				before[v.name] = readBytes(t, ctx, db, v.query, v.id)
			}

			counts, err := reEncryptAllEncryptedColumns(ctx, db.AppStore.Pool(), newKey, oldKey, nil)
			if err == nil {
				t.Fatalf("reEncryptAllEncryptedColumns succeeded with counts %+v, want an error", counts)
			}
			for _, part := range []string{tc.table, rowID.String(), tc.column} {
				if !strings.Contains(err.Error(), part) {
					t.Errorf("error %q does not name %q", err, part)
				}
			}
			if counts != (reEncryptedCounts{}) {
				t.Errorf("counts = %+v, want zero after a failed run", counts)
			}

			for _, v := range f.encryptedValues() {
				if after := readBytes(t, ctx, db, v.query, v.id); !bytes.Equal(after, before[v.name]) {
					t.Errorf("%s changed although the run failed", v.name)
				}
			}
			if err := crypto.DecryptSentinel(oldKey, [32]byte{}, readSentinel(t, ctx, db)); err != nil {
				t.Errorf("encryption sentinel is no longer under the old key although the run failed: %v", err)
			}
		})
	}
}

// TestRotateEncryptionKey_UndecryptableSentinelRollsBackEverything stores a
// sentinel that decrypts with neither key. The run fails with an error naming the
// system_settings row, and every other value is still the ciphertext it was.
func TestRotateEncryptionKey_UndecryptableSentinelRollsBackEverything(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	oldKey := generateTestKey(t)
	newKey := generateTestKey(t)
	f := seedRotationFixture(t, ctx, db, oldKey)

	unreadable, err := crypto.EncryptSentinel(generateTestKey(t))
	if err != nil {
		t.Fatalf("EncryptSentinel: %v", err)
	}
	if _, err := db.Pool().Exec(ctx, "UPDATE system_settings SET value = $1 WHERE key = $2",
		unreadable, store.EncryptionSentinelSetting); err != nil {
		t.Fatalf("store undecryptable sentinel: %v", err)
	}
	before := make(map[string][]byte)
	for _, v := range f.encryptedValues() {
		before[v.name] = readBytes(t, ctx, db, v.query, v.id)
	}

	counts, err := reEncryptAllEncryptedColumns(ctx, db.AppStore.Pool(), newKey, oldKey, nil)
	if err == nil {
		t.Fatalf("reEncryptAllEncryptedColumns succeeded with counts %+v, want an error", counts)
	}
	for _, part := range []string{"system_settings", store.EncryptionSentinelSetting} {
		if !strings.Contains(err.Error(), part) {
			t.Errorf("error %q does not name %q", err, part)
		}
	}
	if counts != (reEncryptedCounts{}) {
		t.Errorf("counts = %+v, want zero after a failed run", counts)
	}
	for _, v := range f.encryptedValues() {
		if after := readBytes(t, ctx, db, v.query, v.id); !bytes.Equal(after, before[v.name]) {
			t.Errorf("%s changed although the run failed", v.name)
		}
	}
	if after := readSentinel(t, ctx, db); !bytes.Equal(after, unreadable) {
		t.Error("encryption sentinel changed although the run failed")
	}
}

// TestRotateEncryptionKey_ConcurrentSigningSecretRotationWaits holds the rotation
// open after its reads. A webhook secret rotation started then waits for the
// rotation's row lock and applies to the re-encrypted row: the concurrent call's
// ciphertext becomes the primary and the re-encrypted former primary the secondary.
func TestRotateEncryptionKey_ConcurrentSigningSecretRotationWaits(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	oldKey := generateTestKey(t)
	newKey := generateTestKey(t)
	f := seedRotationFixture(t, ctx, db, oldKey)

	readsDone := make(chan struct{})
	release := make(chan struct{})
	// A failing test must still release the hook: the open transaction would
	// otherwise keep the database cleanup waiting.
	releaseHook := sync.OnceFunc(func() { close(release) })
	t.Cleanup(releaseHook)
	type rotationResult struct {
		counts reEncryptedCounts
		err    error
	}
	rotated := make(chan rotationResult, 1)
	go func() {
		counts, err := reEncryptAllEncryptedColumns(ctx, db.AppStore.Pool(), newKey, oldKey, func() {
			close(readsDone)
			<-release
		})
		rotated <- rotationResult{counts, err}
	}()
	select {
	case <-readsDone:
	case r := <-rotated:
		t.Fatalf("rotation returned (%+v, %v) before the hook ran", r.counts, r.err)
	case <-time.After(10 * time.Second):
		t.Fatal("rotation did not finish its reads within 10s")
	}

	concurrentEnc := mustEncrypt(t, newKey, "concurrent-secret", notify.SigningSecretAAD(f.liveChannelID))
	type rotateResult struct {
		ok  bool
		err error
	}
	concurrent := make(chan rotateResult, 1)
	concurrentFinished := make(chan struct{})
	go func() {
		defer close(concurrentFinished)
		ok, err := db.RotateSigningSecret(ctx, f.orgID, f.liveChannelID, concurrentEnc)
		concurrent <- rotateResult{ok, err}
	}()
	db.WaitForLockWait(t, ctx, "RotateSigningSecret", concurrentFinished)
	releaseHook()

	select {
	case r := <-rotated:
		if r.err != nil {
			t.Fatalf("reEncryptAllEncryptedColumns: %v", r.err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("rotation did not return after release")
	}
	select {
	case r := <-concurrent:
		if r.err != nil || !r.ok {
			t.Fatalf("RotateSigningSecret = (%v, %v), want (true, nil)", r.ok, r.err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("RotateSigningSecret did not return after the rotation committed")
	}

	primary := readBytes(t, ctx, db, "SELECT signing_secret_enc FROM notification_channels WHERE id = $1", f.liveChannelID)
	if !bytes.Equal(primary, concurrentEnc) {
		t.Error("primary is not the concurrent rotation's ciphertext")
	}
	secondary := readBytes(t, ctx, db, "SELECT signing_secret_secondary_enc FROM notification_channels WHERE id = $1", f.liveChannelID)
	plain, err := crypto.Decrypt(newKey, secondary, notify.SigningSecretAAD(f.liveChannelID))
	if err != nil {
		t.Fatalf("secondary does not decrypt with the new key: %v", err)
	}
	if string(plain) != f.livePrimary {
		t.Errorf("secondary = %q, want the former primary %q", plain, f.livePrimary)
	}
	if _, err := crypto.Decrypt(oldKey, secondary, notify.SigningSecretAAD(f.liveChannelID)); err == nil {
		t.Error("secondary also decrypts with the old key")
	}
}

// TestRotateEncryptionKey_ForeignKeyInsertDoesNotWait holds the rotation open after
// its reads and binds an alert rule to a locked channel. The insert's foreign-key
// check takes a key-share lock on the channel row, which the rotation's row lock
// must not block: the rotation changes no key column.
func TestRotateEncryptionKey_ForeignKeyInsertDoesNotWait(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	oldKey := generateTestKey(t)
	newKey := generateTestKey(t)
	f := seedRotationFixture(t, ctx, db, oldKey)

	rule, err := db.CreateAlertRule(ctx, f.orgID, store.CreateAlertRuleParams{
		Name:       "rotate-fk-rule",
		Logic:      "and",
		Conditions: json.RawMessage(`[]`),
		Status:     "draft",
	})
	if err != nil {
		t.Fatalf("create alert rule: %v", err)
	}

	readsDone := make(chan struct{})
	release := make(chan struct{})
	// A failing test must still release the hook: the open transaction would
	// otherwise keep the database cleanup waiting.
	releaseHook := sync.OnceFunc(func() { close(release) })
	t.Cleanup(releaseHook)
	rotated := make(chan error, 1)
	go func() {
		_, err := reEncryptAllEncryptedColumns(ctx, db.AppStore.Pool(), newKey, oldKey, func() {
			close(readsDone)
			<-release
		})
		rotated <- err
	}()
	select {
	case <-readsDone:
	case err := <-rotated:
		t.Fatalf("rotation returned %v before the hook ran", err)
	case <-time.After(10 * time.Second):
		t.Fatal("rotation did not finish its reads within 10s")
	}

	bindCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if err := db.BindChannelToRule(bindCtx, rule.ID, f.liveChannelID, f.orgID); err != nil {
		t.Errorf("bind channel to rule while the rotation holds its row locks: %v", err)
	}

	releaseHook()
	select {
	case err := <-rotated:
		if err != nil {
			t.Fatalf("reEncryptAllEncryptedColumns: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("rotation did not return after release")
	}
}

// TestRotateEncryptionKey_SSOMetadataEditReadBeforeRotationKeepsNewCiphertext reads
// the SSO connection, rotates, then writes a metadata-only update built from the
// earlier read with a nil secret, as the PATCH handler does. The stored secret is
// the rotation's ciphertext, not the one the edit read.
func TestRotateEncryptionKey_SSOMetadataEditReadBeforeRotationKeepsNewCiphertext(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	oldKey := generateTestKey(t)
	newKey := generateTestKey(t)
	f := seedRotationFixture(t, ctx, db, oldKey)

	read, err := db.GetSSOConnection(ctx, f.orgID)
	if err != nil || read == nil {
		t.Fatalf("GetSSOConnection = (%v, %v)", read, err)
	}

	if _, err := reEncryptAllEncryptedColumns(ctx, db.AppStore.Pool(), newKey, oldKey, nil); err != nil {
		t.Fatalf("reEncryptAllEncryptedColumns: %v", err)
	}

	if err := db.UpdateSSOConnection(ctx, f.orgID, "Renamed IDP", read.IssuerUrl, read.ClientID, nil, read.Scopes, read.Enabled); err != nil {
		t.Fatalf("UpdateSSOConnection: %v", err)
	}

	got, err := db.GetSSOConnection(ctx, f.orgID)
	if err != nil || got == nil {
		t.Fatalf("GetSSOConnection = (%v, %v)", got, err)
	}
	if got.DisplayName != "Renamed IDP" {
		t.Errorf("display name = %q, want %q", got.DisplayName, "Renamed IDP")
	}
	plain, err := crypto.Decrypt(newKey, got.ClientSecretEnc, f.orgID[:])
	if err != nil {
		t.Fatalf("stored secret does not decrypt with the new key: %v", err)
	}
	if string(plain) != f.ssoSecret {
		t.Errorf("secret = %q, want %q", plain, f.ssoSecret)
	}
	if _, err := crypto.Decrypt(oldKey, got.ClientSecretEnc, f.orgID[:]); err == nil {
		t.Error("stored secret also decrypts with the old key")
	}
}

func TestRotateEncryptionKey_RefusesWithoutPreviousKey(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	pool := db.Pool()

	newKey := generateTestKey(t)
	var zeroKey [32]byte

	_, err := reEncryptAllEncryptedColumns(context.Background(), pool, newKey, zeroKey, nil)
	if err == nil {
		t.Fatal("expected error when previous key is zero, got nil")
	}
}

func TestRotateEncryptionKey_RefusesWithoutCurrentKey(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	oldKey := generateTestKey(t)
	f := seedRotationFixture(t, ctx, db, oldKey)
	before := readBytes(t, ctx, db, "SELECT client_secret_enc FROM sso_connections WHERE id = $1", f.ssoID)

	_, err := reEncryptAllEncryptedColumns(ctx, db.AppStore.Pool(), [32]byte{}, oldKey, nil)
	if err == nil {
		t.Fatal("expected error when current key is zero, got nil")
	}
	if !strings.Contains(err.Error(), "current encryption key") {
		t.Errorf("error %q does not name the current key", err)
	}
	if after := readBytes(t, ctx, db, "SELECT client_secret_enc FROM sso_connections WHERE id = $1", f.ssoID); !bytes.Equal(after, before) {
		t.Error("client_secret_enc changed although the run was refused")
	}
}

func TestRotateEncryptionKey_EmptyDatabaseIsNoOp(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)

	oldKey := generateTestKey(t)
	newKey := generateTestKey(t)

	counts, err := reEncryptAllEncryptedColumns(context.Background(), db.AppStore.Pool(), newKey, oldKey, nil)
	if err != nil {
		t.Fatalf("reEncryptAllEncryptedColumns: %v", err)
	}
	if counts != (reEncryptedCounts{}) {
		t.Errorf("counts = %+v, want all zero", counts)
	}
}

// TestRunRotateEncryptionKey_RefusesInvalidKeys covers the command's key checks,
// which run before it connects: both keys are required, and the all-zero key,
// which the code reads as "no key", is refused for either. The decoder's own
// cases are tested in internal/config.
func TestRunRotateEncryptionKey_RefusesInvalidKeys(t *testing.T) {
	t.Setenv("DATABASE_URL", "postgres://unused@localhost:1/unused?connect_timeout=1")
	t.Setenv("JWT_SECRET", strings.Repeat("a", 32))
	valid := hex.EncodeToString(func() []byte { k := generateTestKey(t); return k[:] }())
	zero := strings.Repeat("0", 64)

	for _, tc := range []struct{ name, current, previous, want string }{
		{"previous key unset", valid, "", "SSO_ENCRYPTION_KEY_PREVIOUS is not set"},
		{"previous key all zeros", valid, zero, "SSO_ENCRYPTION_KEY_PREVIOUS is all zeros"},
		{"current key all zeros", zero, valid, "SSO_ENCRYPTION_KEY is all zeros"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("SSO_ENCRYPTION_KEY", tc.current)
			t.Setenv("SSO_ENCRYPTION_KEY_PREVIOUS", tc.previous)
			// A cancelled context stops the connection retry loop at once if the
			// command gets that far.
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			cmd := rotateEncryptionKeyCmd()
			cmd.SetContext(ctx)

			err := runRotateEncryptionKey(cmd, nil)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want one containing %q", err, tc.want)
			}
		})
	}
}

// generateTestKey produces a random 32-byte AES key for testing.
func generateTestKey(t *testing.T) [32]byte {
	t.Helper()
	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil {
		t.Fatalf("generate test key: %v", err)
	}
	return key
}

// mustEncrypt encrypts plaintext under key bound to aad, or fails the test.
func mustEncrypt(t *testing.T, key [32]byte, plaintext string, aad []byte) []byte {
	t.Helper()
	enc, err := crypto.Encrypt(key, []byte(plaintext), aad)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	return enc
}
