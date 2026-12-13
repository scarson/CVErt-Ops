// ABOUTME: Unit tests for webhook signing secret encryption and its decryption in ChannelWebhookConfig.
// ABOUTME: Covers channel binding, the missing and undecryptable sentinels, and the previous-key fallback.
package notify_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/scarson/cvert-ops/internal/crypto"
	"github.com/scarson/cvert-ops/internal/notify"
	"github.com/scarson/cvert-ops/internal/store"
)

// discardLog is the logger for ChannelWebhookConfig calls whose log a test does not read.
var discardLog = slog.New(slog.DiscardHandler)

// unrelatedKey is a key no test key source returns.
var unrelatedKey = [32]byte{0x99, 0x98, 0x97}

// webhookFormats are the stored configs of the two webhook formats.
var webhookFormats = map[string]string{
	notify.WebhookFormatJSON:  `{"url":"https://h.example/x","format":"json"}`,
	notify.WebhookFormatSlack: `{"url":"https://h.example/x","format":"slack"}`,
}

// deliveryRow returns a webhook channel row with the stored config and a signing
// secret encrypted under notify.SecretKey.
func deliveryRow(t *testing.T, config string) *store.NotificationChannelForDeliveryRow {
	t.Helper()
	id := uuid.New()
	_, secretEnc, err := notify.NewSigningSecret(notify.SecretKey, id)
	require.NoError(t, err)
	return &store.NotificationChannelForDeliveryRow{
		ID: id, Type: "webhook", Config: json.RawMessage(config), SigningSecretEnc: secretEnc,
	}
}

func TestSigningSecretErrors_Text(t *testing.T) {
	t.Parallel()
	assert.Equal(t, "signing secret missing: rotate the channel secret", notify.ErrSigningSecretMissing.Error())
	assert.Equal(t, "signing secret cannot be decrypted with the configured keys", notify.ErrSigningSecretUndecryptable.Error())
}

func TestNewSigningSecret_BoundToChannel(t *testing.T) {
	t.Parallel()
	channelID := uuid.New()

	secret, secretEnc, err := notify.NewSigningSecret(notify.SecretKey, channelID)
	require.NoError(t, err)

	raw, err := hex.DecodeString(secret)
	require.NoError(t, err, "secret must be hex")
	assert.Len(t, raw, 32)
	assert.NotContains(t, string(secretEnc), secret, "ciphertext must not hold the plaintext")

	plain, err := crypto.Decrypt(notify.SecretKey, secretEnc, notify.SigningSecretAAD(channelID))
	require.NoError(t, err)
	assert.Equal(t, secret, string(plain))

	_, err = crypto.Decrypt(notify.SecretKey, secretEnc, notify.SigningSecretAAD(uuid.New()))
	assert.Error(t, err, "a ciphertext must not decrypt for another channel")

	assert.Equal(t, "webhook_signing_secret:"+channelID.String(), string(notify.SigningSecretAAD(channelID)))
}

func TestNewSigningSecret_FreshEachTime(t *testing.T) {
	t.Parallel()
	channelID := uuid.New()
	first, _, err := notify.NewSigningSecret(notify.SecretKey, channelID)
	require.NoError(t, err)
	second, _, err := notify.NewSigningSecret(notify.SecretKey, channelID)
	require.NoError(t, err)
	assert.NotEqual(t, first, second)
}

func TestChannelWebhookConfig_MissingSecret(t *testing.T) {
	t.Parallel()
	for format, config := range webhookFormats {
		t.Run(format, func(t *testing.T) {
			t.Parallel()
			_, err := notify.ChannelWebhookConfig(&store.NotificationChannelForDeliveryRow{
				ID: uuid.New(), Type: "webhook", Config: json.RawMessage(config),
			}, notify.SecretKeys, discardLog)
			assert.ErrorIs(t, err, notify.ErrSigningSecretMissing)
		})
	}
}

// capturedLog returns a logger writing text records to the returned buffer.
func capturedLog() (*slog.Logger, *bytes.Buffer) {
	var buf bytes.Buffer
	return slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})), &buf
}

// TestChannelWebhookConfig_UndecryptablePrimary checks that a primary secret neither
// key decrypts refuses the channel with the bare sentinel, and that the cause is
// logged with the channel and slot but no secret.
func TestChannelWebhookConfig_UndecryptablePrimary(t *testing.T) {
	t.Parallel()
	for format, config := range webhookFormats {
		t.Run(format, func(t *testing.T) {
			t.Parallel()
			id := uuid.New()
			secret, unrelated, err := notify.NewSigningSecret(unrelatedKey, id)
			require.NoError(t, err)
			log, logged := capturedLog()

			_, err = notify.ChannelWebhookConfig(&store.NotificationChannelForDeliveryRow{
				ID: id, Type: "webhook", Config: json.RawMessage(config), SigningSecretEnc: unrelated,
			}, notify.SecretKeys, log)
			require.ErrorIs(t, err, notify.ErrSigningSecretUndecryptable)
			assert.Equal(t, notify.ErrSigningSecretUndecryptable.Error(), err.Error(), "the returned text is the sentinel alone")

			out := logged.String()
			assert.Contains(t, out, "level=WARN")
			assert.Contains(t, out, "channel_id="+id.String())
			assert.Contains(t, out, "slot=primary")
			assert.Contains(t, out, "gcm decrypt", "the log names the crypto error")
			assert.NotContains(t, out, secret, "the log must not hold the plaintext")
		})
	}
}

// TestChannelWebhookConfig_UndecryptableSecondary checks that a secondary secret
// neither key decrypts does not refuse the channel: it signs with the primary alone,
// and the cause is logged. Rotating the secret after a key is lost moves the
// unreadable primary into the secondary slot, and the channel must work again.
func TestChannelWebhookConfig_UndecryptableSecondary(t *testing.T) {
	t.Parallel()
	for format, config := range webhookFormats {
		t.Run(format, func(t *testing.T) {
			t.Parallel()
			id := uuid.New()
			lost, unrelated, err := notify.NewSigningSecret(unrelatedKey, id)
			require.NoError(t, err)
			primary, good, err := notify.NewSigningSecret(notify.SecretKey, id)
			require.NoError(t, err)
			log, logged := capturedLog()

			cfg, err := notify.ChannelWebhookConfig(&store.NotificationChannelForDeliveryRow{
				ID: id, Type: "webhook", Config: json.RawMessage(config),
				SigningSecretEnc: good, SigningSecretSecondaryEnc: unrelated,
			}, notify.SecretKeys, log)
			require.NoError(t, err)
			assert.Equal(t, primary, cfg.SigningSecret)
			assert.Empty(t, cfg.SigningSecretSecondary, "an unreadable secondary is not used")

			out := logged.String()
			assert.Contains(t, out, "level=WARN")
			assert.Contains(t, out, "channel_id="+id.String())
			assert.Contains(t, out, "slot=secondary")
			assert.Contains(t, out, "gcm decrypt", "the log names the crypto error")
			assert.NotContains(t, out, lost, "the log must not hold the plaintext")
			assert.NotContains(t, out, primary, "the log must not hold the plaintext")
		})
	}
}

// TestChannelWebhookConfig_OtherChannelsSecret checks that a ciphertext copied from
// another channel does not decrypt.
func TestChannelWebhookConfig_OtherChannelsSecret(t *testing.T) {
	t.Parallel()
	_, other, err := notify.NewSigningSecret(notify.SecretKey, uuid.New())
	require.NoError(t, err)
	_, err = notify.ChannelWebhookConfig(&store.NotificationChannelForDeliveryRow{
		ID: uuid.New(), Type: "webhook", Config: json.RawMessage(webhookFormats[notify.WebhookFormatJSON]), SigningSecretEnc: other,
	}, notify.SecretKeys, discardLog)
	assert.ErrorIs(t, err, notify.ErrSigningSecretUndecryptable)
}

func TestChannelWebhookConfig_PreviousKeyDecrypts(t *testing.T) {
	t.Parallel()
	previous := [32]byte{0x42}
	keys := func() (current, prev [32]byte) { return notify.SecretKey, previous }
	id := uuid.New()
	primary, primaryEnc, err := notify.NewSigningSecret(previous, id)
	require.NoError(t, err)
	secondary, secondaryEnc, err := notify.NewSigningSecret(notify.SecretKey, id)
	require.NoError(t, err)

	cfg, err := notify.ChannelWebhookConfig(&store.NotificationChannelForDeliveryRow{
		ID: id, Type: "webhook", Config: json.RawMessage(webhookFormats[notify.WebhookFormatSlack]),
		SigningSecretEnc: primaryEnc, SigningSecretSecondaryEnc: secondaryEnc,
	}, keys, discardLog)
	require.NoError(t, err)
	assert.Equal(t, primary, cfg.SigningSecret)
	assert.Equal(t, secondary, cfg.SigningSecretSecondary)

	// Without the previous key the same secret is refused.
	_, err = notify.ChannelWebhookConfig(&store.NotificationChannelForDeliveryRow{
		ID: id, Type: "webhook", Config: json.RawMessage(webhookFormats[notify.WebhookFormatSlack]), SigningSecretEnc: primaryEnc,
	}, notify.SecretKeys, discardLog)
	assert.True(t, errors.Is(err, notify.ErrSigningSecretUndecryptable), "got %v", err)
}
