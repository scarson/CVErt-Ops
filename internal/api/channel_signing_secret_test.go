// ABOUTME: Integration tests for encrypted webhook signing secrets in the channel API.
// ABOUTME: Create and rotate store ciphertext bound to the channel; the test endpoint refuses an unusable secret.
package api

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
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
	ts := newServerWithoutEncryptionKey(t, db)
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

// TestRotateSecret_NoEncryptionKey checks that rotation is refused with a 500 when
// the server has no key to encrypt the new secret with, and that the stored secrets
// are left as they were.
func TestRotateSecret_NoEncryptionKey(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	ts := newServerWithoutEncryptionKey(t, db)
	orgID, token := signInAdmin(t, ctx, ts)
	row, _ := mustStoreChannel(t, db, ctx, uuid.MustParse(orgID), "keyless-rotate", "webhook",
		json.RawMessage(`{"url":"https://example.com/hook"}`))
	primaryBefore, secondaryBefore := storedSecrets(t, db, ctx, row.ID)

	resp := doRotateSecret(t, ctx, ts, token, orgID, row.ID.String())
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("rotate secret: got %d, want 500", resp.StatusCode)
	}
	primaryAfter, secondaryAfter := storedSecrets(t, db, ctx, row.ID)
	if !bytes.Equal(primaryAfter, primaryBefore) || !bytes.Equal(secondaryAfter, secondaryBefore) {
		t.Errorf("stored secrets changed: primary %x -> %x, secondary %x -> %x",
			primaryBefore, primaryAfter, secondaryBefore, secondaryAfter)
	}
}

// newServerWithoutEncryptionKey starts a test server with no SSO_ENCRYPTION_KEY.
func newServerWithoutEncryptionKey(t *testing.T, db *testutil.TestDB) *httptest.Server {
	t.Helper()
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
	return ts
}

// TestChannelTest_Webhook_UnusableSecret checks that the test endpoint refuses a
// webhook channel, in every format, with no secret or one the keys cannot decrypt:
// it answers 409 with the reason and sends nothing.
func TestChannelTest_Webhook_UnusableSecret(t *testing.T) {
	t.Parallel()
	receiver, requests := newSignedReceiver(t)
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	ts := newPrivateDestServer(t, db, "127.0.0.1", "127.0.0.0/8", receiverPort(t, receiver))
	orgID, token := signInAdmin(t, ctx, ts)

	undecryptable := func(id uuid.UUID) []byte {
		_, enc, err := notify.NewSigningSecret([32]byte{0xba, 0xd0}, id)
		if err != nil {
			t.Fatalf("NewSigningSecret: %v", err)
		}
		return enc
	}
	for _, format := range []string{notify.WebhookFormatJSON, notify.WebhookFormatSlack, notify.WebhookFormatTeams} {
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
	if n := len(requests); n != 0 {
		t.Errorf("receiver got %d requests, want 0", n)
	}
}

// signedRequest is a request a test receiver got: its headers and body.
type signedRequest struct {
	header http.Header
	body   []byte
}

// newSignedReceiver starts a loopback receiver that answers 200 and passes each
// request to the returned channel.
func newSignedReceiver(t *testing.T) (*httptest.Server, <-chan signedRequest) {
	t.Helper()
	requests := make(chan signedRequest, 10)
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		requests <- signedRequest{header: r.Header.Clone(), body: body}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(receiver.Close)
	return receiver, requests
}

// receiverPort returns the port of a loopback receiver's URL.
func receiverPort(t *testing.T, receiver *httptest.Server) string {
	t.Helper()
	u, err := url.Parse(receiver.URL)
	if err != nil {
		t.Fatalf("parse receiver URL: %v", err)
	}
	return u.Port()
}

// assertSignatureVerifies fails the test unless got carries an X-CVErtOps-Signature
// that is the HMAC-SHA256, with secret, of its X-CVErt-Timestamp, ".", and its body.
func assertSignatureVerifies(t *testing.T, got signedRequest, secret string) {
	t.Helper()
	assertSignatureHeaderVerifies(t, got, "X-CVErtOps-Signature", secret)
}

// assertSignatureHeaderVerifies fails the test unless got's header is the
// HMAC-SHA256, with secret, of its X-CVErt-Timestamp, ".", and its body.
func assertSignatureHeaderVerifies(t *testing.T, got signedRequest, header, secret string) {
	t.Helper()
	ts := got.header.Get("X-CVErt-Timestamp")
	if ts == "" {
		t.Fatal("request has no X-CVErt-Timestamp header")
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(ts + "." + string(got.body)))
	want := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if sig := got.header.Get(header); sig != want {
		t.Errorf("%s = %q, want %q (HMAC with the channel's secret)", header, sig, want)
	}
}

// testChannelOK calls the channel test endpoint for channel id and fails the test
// unless it answers 200 with success.
func testChannelOK(t *testing.T, ctx context.Context, ts *httptest.Server, token, orgID, id string) {
	t.Helper()
	resp := doTestChannel(t, ctx, ts, token, orgID, id)
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("test channel: got %d, want 200: %s", resp.StatusCode, body)
	}
	var result testChannelResult
	if err := json.Unmarshal(body, &result); err != nil || !result.Success {
		t.Fatalf("test channel result = %s (decode error %v), want success", body, err)
	}
}

// TestChannelTest_Webhook_SignedWithSecretFromCreation checks that the request the
// channel test endpoint sends, in every format, is signed with the secret the
// create response returned.
func TestChannelTest_Webhook_SignedWithSecretFromCreation(t *testing.T) {
	t.Parallel()
	receiver, requests := newSignedReceiver(t)
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	ts := newPrivateDestServer(t, db, "127.0.0.1", "127.0.0.0/8", receiverPort(t, receiver))
	orgID, token := signInAdmin(t, ctx, ts)

	for _, format := range []string{notify.WebhookFormatJSON, notify.WebhookFormatSlack, notify.WebhookFormatTeams} {
		t.Run(format, func(t *testing.T) {
			body := `{"name":"signed-` + format + `","type":"webhook","config":{"url":"` + receiver.URL + `/hook","format":"` + format + `"}}`
			createResp := doCreateChannel(t, ctx, ts, token, orgID, body)
			defer createResp.Body.Close() //nolint:errcheck,gosec // G104
			if createResp.StatusCode != http.StatusCreated {
				raw, _ := io.ReadAll(createResp.Body)
				t.Fatalf("create channel: got %d, want 201: %s", createResp.StatusCode, raw)
			}
			var created struct {
				ID            string `json:"id"`
				SigningSecret string `json:"signing_secret"`
			}
			if err := json.NewDecoder(createResp.Body).Decode(&created); err != nil {
				t.Fatalf("decode create: %v", err)
			}

			testChannelOK(t, ctx, ts, token, orgID, created.ID)
			assertSignatureVerifies(t, <-requests, created.SigningSecret)
		})
	}
}

// TestChannelTest_Webhook_SignedWithBothSecretsAfterRotation checks that after a
// secret rotation the channel test endpoint, in every format, signs with the new
// primary secret and, in the secondary header, with the former one.
func TestChannelTest_Webhook_SignedWithBothSecretsAfterRotation(t *testing.T) {
	t.Parallel()
	receiver, requests := newSignedReceiver(t)
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	ts := newPrivateDestServer(t, db, "127.0.0.1", "127.0.0.0/8", receiverPort(t, receiver))
	orgID, token := signInAdmin(t, ctx, ts)

	for _, format := range []string{notify.WebhookFormatJSON, notify.WebhookFormatSlack, notify.WebhookFormatTeams} {
		t.Run(format, func(t *testing.T) {
			body := `{"name":"rotated-` + format + `","type":"webhook","config":{"url":"` + receiver.URL + `/hook","format":"` + format + `"}}`
			createResp := doCreateChannel(t, ctx, ts, token, orgID, body)
			defer createResp.Body.Close() //nolint:errcheck,gosec // G104
			if createResp.StatusCode != http.StatusCreated {
				raw, _ := io.ReadAll(createResp.Body)
				t.Fatalf("create channel: got %d, want 201: %s", createResp.StatusCode, raw)
			}
			var created struct {
				ID            string `json:"id"`
				SigningSecret string `json:"signing_secret"`
			}
			if err := json.NewDecoder(createResp.Body).Decode(&created); err != nil {
				t.Fatalf("decode create: %v", err)
			}

			rotateResp := doRotateSecret(t, ctx, ts, token, orgID, created.ID)
			defer rotateResp.Body.Close() //nolint:errcheck,gosec // G104
			if rotateResp.StatusCode != http.StatusOK {
				raw, _ := io.ReadAll(rotateResp.Body)
				t.Fatalf("rotate secret: got %d, want 200: %s", rotateResp.StatusCode, raw)
			}
			var rotated struct {
				SigningSecret string `json:"signing_secret"`
			}
			if err := json.NewDecoder(rotateResp.Body).Decode(&rotated); err != nil {
				t.Fatalf("decode rotate: %v", err)
			}

			testChannelOK(t, ctx, ts, token, orgID, created.ID)
			got := <-requests
			assertSignatureHeaderVerifies(t, got, "X-CVErtOps-Signature", rotated.SigningSecret)
			assertSignatureHeaderVerifies(t, got, "X-CVErtOps-Signature-Secondary", created.SigningSecret)
		})
	}
}

// TestChannelTest_Webhook_SecretUnderPreviousKey checks that the channel test
// endpoint, in every format, decrypts a secret encrypted under
// SSO_ENCRYPTION_KEY_PREVIOUS when the server has that key set, and signs with it.
func TestChannelTest_Webhook_SecretUnderPreviousKey(t *testing.T) {
	t.Parallel()
	receiver, requests := newSignedReceiver(t)
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	previous := [32]byte{0x70, 0x72, 0x65, 0x76}
	ts := newPrivateDestServerWithPreviousKey(t, db, "127.0.0.1", "127.0.0.0/8", receiverPort(t, receiver), hex.EncodeToString(previous[:]))
	orgID, token := signInAdmin(t, ctx, ts)

	for _, format := range []string{notify.WebhookFormatJSON, notify.WebhookFormatSlack, notify.WebhookFormatTeams} {
		t.Run(format, func(t *testing.T) {
			id := uuid.New()
			secret, secretEnc, err := notify.NewSigningSecret(previous, id)
			if err != nil {
				t.Fatalf("NewSigningSecret: %v", err)
			}
			config := `{"url":"` + receiver.URL + `/hook","format":"` + format + `"}`
			if _, err := db.CreateNotificationChannel(ctx, uuid.MustParse(orgID), id, "previous-key-hook-"+format, "webhook", json.RawMessage(config), secretEnc); err != nil {
				t.Fatalf("CreateNotificationChannel: %v", err)
			}

			testChannelOK(t, ctx, ts, token, orgID, id.String())
			assertSignatureVerifies(t, <-requests, secret)
		})
	}
}
