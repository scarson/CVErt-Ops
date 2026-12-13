// ABOUTME: Integration tests for encrypted webhook signing secrets in the channel API.
// ABOUTME: Create and rotate store ciphertext bound to the channel; the test endpoint refuses an unusable secret.
package api

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/config"
	"github.com/scarson/cvert-ops/internal/crypto"
	"github.com/scarson/cvert-ops/internal/notify"
	generated "github.com/scarson/cvert-ops/internal/store/generated"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// channelEncryptionKeyHex is the SSO_ENCRYPTION_KEY of the test servers that create
// webhook channels.
const channelEncryptionKeyHex = "5ec7e75ec7e75ec7e75ec7e75ec7e75ec7e75ec7e75ec7e75ec7e75ec7e75ec7"

// channelEncryptionKey returns channelEncryptionKeyHex decoded.
func channelEncryptionKey(t *testing.T) [32]byte {
	t.Helper()
	raw, err := hex.DecodeString(channelEncryptionKeyHex)
	if err != nil || len(raw) != 32 {
		t.Fatalf("decode channelEncryptionKeyHex: %v (%d bytes)", err, len(raw))
	}
	var key [32]byte
	copy(key[:], raw)
	return key
}

// channelEncryptionKeys returns a key source giving the test servers' key and no
// previous key.
func channelEncryptionKeys(t *testing.T) notify.EncryptionKeys {
	t.Helper()
	key := channelEncryptionKey(t)
	return func() (current, previous [32]byte) { return key, [32]byte{} }
}

// mustStoreChannel stores a channel directly, bypassing API validation, as the API
// would: a webhook channel gets a new signing secret encrypted with the test
// servers' key. It returns the row and the plaintext secret ("" for other types).
func mustStoreChannel(t *testing.T, db *testutil.TestDB, ctx context.Context, orgID uuid.UUID, name, chanType string, config json.RawMessage) (*generated.CreateNotificationChannelRow, string) {
	t.Helper()
	id := uuid.New()
	var secret string
	var secretEnc []byte
	if chanType == "webhook" {
		var err error
		secret, secretEnc, err = notify.NewSigningSecret(channelEncryptionKey(t), id)
		if err != nil {
			t.Fatalf("NewSigningSecret: %v", err)
		}
	}
	row, err := db.CreateNotificationChannel(ctx, orgID, id, name, chanType, config, secretEnc)
	if err != nil {
		t.Fatalf("CreateNotificationChannel(%q): %v", name, err)
	}
	return row, secret
}

// storedSecrets reads a channel's encrypted signing secrets from the database.
func storedSecrets(t *testing.T, db *testutil.TestDB, ctx context.Context, id uuid.UUID) (primary, secondary []byte) {
	t.Helper()
	if err := db.DB().QueryRowContext(ctx,
		"SELECT signing_secret_enc, signing_secret_secondary_enc FROM notification_channels WHERE id = $1",
		id).Scan(&primary, &secondary); err != nil {
		t.Fatalf("read stored secrets: %v", err)
	}
	return primary, secondary
}

// assertSealedFor fails the test unless stored is a ciphertext, not the plaintext,
// that decrypts to secret with channel id's associated data and not with another
// channel's.
func assertSealedFor(t *testing.T, key [32]byte, id uuid.UUID, stored []byte, secret string) {
	t.Helper()
	if len(stored) == 0 {
		t.Fatal("no secret stored")
	}
	if bytes.Contains(stored, []byte(secret)) {
		t.Error("stored secret holds the plaintext")
	}
	plain, err := crypto.Decrypt(key, stored, notify.SigningSecretAAD(id))
	if err != nil {
		t.Fatalf("decrypt stored secret with the channel's associated data: %v", err)
	}
	if string(plain) != secret {
		t.Errorf("stored secret decrypts to %q, want the returned %q", plain, secret)
	}
	if _, err := crypto.Decrypt(key, stored, notify.SigningSecretAAD(uuid.New())); err == nil {
		t.Error("stored secret decrypts with another channel's associated data")
	}
}

// signInAdmin registers and signs in the first user of a new org on ts and returns
// the org ID and an access token.
func signInAdmin(t *testing.T, ctx context.Context, ts *httptest.Server) (orgID, token string) {
	t.Helper()
	reg := doRegister(t, ctx, ts, "admin@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "admin@example.com", "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec // G104
	return reg.OrgID, cookieValue(loginResp, "access_token")
}

func TestCreateAndRotateChannel_StoreEncryptedSecret(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")
	orgID, token := signInAdmin(t, ctx, ts)
	key := channelEncryptionKey(t)

	createResp := doCreateChannel(t, ctx, ts, token, orgID, validChannelBody)
	defer createResp.Body.Close() //nolint:errcheck,gosec // G104
	if createResp.StatusCode != http.StatusCreated {
		body, _ := io.ReadAll(createResp.Body)
		t.Fatalf("create channel: got %d, want 201: %s", createResp.StatusCode, body)
	}
	var created struct {
		ID            string `json:"id"`
		SigningSecret string `json:"signing_secret"`
	}
	if err := json.NewDecoder(createResp.Body).Decode(&created); err != nil {
		t.Fatalf("decode create: %v", err)
	}
	id := uuid.MustParse(created.ID)

	primary, secondary := storedSecrets(t, db, ctx, id)
	assertSealedFor(t, key, id, primary, created.SigningSecret)
	if secondary != nil {
		t.Errorf("secondary secret = %x, want none on a new channel", secondary)
	}

	rotateResp := doRotateSecret(t, ctx, ts, token, orgID, created.ID)
	defer rotateResp.Body.Close() //nolint:errcheck,gosec // G104
	if rotateResp.StatusCode != http.StatusOK {
		t.Fatalf("rotate secret: got %d, want 200", rotateResp.StatusCode)
	}
	var rotated struct {
		SigningSecret string `json:"signing_secret"`
	}
	if err := json.NewDecoder(rotateResp.Body).Decode(&rotated); err != nil {
		t.Fatalf("decode rotate: %v", err)
	}

	primary, secondary = storedSecrets(t, db, ctx, id)
	assertSealedFor(t, key, id, primary, rotated.SigningSecret)
	assertSealedFor(t, key, id, secondary, created.SigningSecret)
}

// TestCreateChannel_NoEncryptionKey checks that a webhook channel is not created
// when the server has no key to encrypt its signing secret with.
func TestCreateChannel_NoEncryptionKey(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	cfg := &config.Config{ //nolint:exhaustruct // test: only relevant fields set
		JWTSecret:           "regtestsecret",
		RegistrationMode:    "open",
		Argon2MaxConcurrent: 5,
		MFAPendingTokenTTL:  5 * time.Minute,
	}
	srv, err := NewServer(db.Store, cfg, ServerDeps{})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	t.Cleanup(srv.Close)
	orgID, token := signInAdmin(t, ctx, ts)

	resp := doCreateChannel(t, ctx, ts, token, orgID, validChannelBody)
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("create channel: got %d, want 500", resp.StatusCode)
	}
	channels, err := db.ListNotificationChannels(ctx, uuid.MustParse(orgID))
	if err != nil {
		t.Fatalf("ListNotificationChannels: %v", err)
	}
	if len(channels) != 0 {
		t.Errorf("stored %d channels, want none", len(channels))
	}
}

// TestChannelTest_Webhook_UnusableSecret checks that the test endpoint refuses a
// webhook channel, in either format, with no secret or one the keys cannot decrypt:
// it answers 409 with the reason and sends nothing.
func TestChannelTest_Webhook_UnusableSecret(t *testing.T) {
	t.Parallel()
	var called atomic.Int32
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(receiver.Close)
	u, err := url.Parse(receiver.URL)
	if err != nil {
		t.Fatalf("parse receiver URL: %v", err)
	}

	db := testutil.NewTestDB(t)
	ctx := context.Background()
	ts := newPrivateDestServer(t, db, "127.0.0.1", "127.0.0.0/8", u.Port())
	orgID, token := signInAdmin(t, ctx, ts)

	undecryptable := func(id uuid.UUID) []byte {
		_, enc, err := notify.NewSigningSecret([32]byte{0xba, 0xd0}, id)
		if err != nil {
			t.Fatalf("NewSigningSecret: %v", err)
		}
		return enc
	}
	for _, format := range []string{notify.WebhookFormatJSON, notify.WebhookFormatSlack} {
		for _, tc := range []struct {
			name      string
			secretEnc func(uuid.UUID) []byte
			want      error
		}{
			{"missing", func(uuid.UUID) []byte { return nil }, notify.ErrSigningSecretMissing},
			{"undecryptable", undecryptable, notify.ErrSigningSecretUndecryptable},
		} {
			t.Run(format+"/"+tc.name, func(t *testing.T) {
				id := uuid.New()
				config := `{"url":"` + receiver.URL + `/hook","format":"` + format + `"}`
				if _, err := db.CreateNotificationChannel(ctx, uuid.MustParse(orgID), id, "hook-"+format+"-"+tc.name, "webhook", json.RawMessage(config), tc.secretEnc(id)); err != nil {
					t.Fatalf("CreateNotificationChannel: %v", err)
				}

				resp := doTestChannel(t, ctx, ts, token, orgID, id.String())
				defer resp.Body.Close() //nolint:errcheck,gosec // G104
				body, _ := io.ReadAll(resp.Body)
				if resp.StatusCode != http.StatusConflict {
					t.Fatalf("test channel: got %d, want 409: %s", resp.StatusCode, body)
				}
				var problem struct {
					Detail string `json:"detail"`
				}
				if err := json.Unmarshal(body, &problem); err != nil {
					t.Fatalf("decode problem: %v: %s", err, body)
				}
				if problem.Detail != tc.want.Error() {
					t.Errorf("detail = %q, want %q", problem.Detail, tc.want.Error())
				}
			})
		}
	}
	if n := called.Load(); n != 0 {
		t.Errorf("receiver calls = %d, want 0", n)
	}
}
