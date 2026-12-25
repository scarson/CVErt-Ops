// ABOUTME: Integration tests for encrypted webhook signing secrets in the delivery worker.
// ABOUTME: Signatures verify with the secret given at creation; a missing or undecryptable secret sends nothing.
package notify_test

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/notify"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// signedFormats maps each webhook format to a function returning its stored config
// for a receiver URL.
var signedFormats = map[string]func(url string) string{
	notify.WebhookFormatJSON:  func(url string) string { return `{"url":"` + url + `","format":"json"}` },
	notify.WebhookFormatSlack: func(url string) string { return `{"url":"` + url + `","format":"slack"}` },
	notify.WebhookFormatTeams: func(url string) string { return `{"url":"` + url + `","format":"teams"}` },
}

// storeChannelWithSecret stores a webhook channel whose signing secret is
// secretEnc, as given, and queues one alert delivery of one CVE to it. It returns
// the channel ID and the delivery ID.
func storeChannelWithSecret(t *testing.T, s *testutil.TestDB, ctx context.Context, name, config string, id uuid.UUID, secretEnc []byte) (chanID, deliveryID uuid.UUID) {
	t.Helper()
	org := s.MustCreateOrg(t, ctx, name+"Org")
	row, err := s.CreateNotificationChannel(ctx, org.ID, id, name+"Chan", "webhook", json.RawMessage(config), secretEnc)
	if err != nil {
		t.Fatalf("CreateNotificationChannel: %v", err)
	}
	return row.ID, queueAlertCVEs(t, s, ctx, org.ID, row.ID, name+"Rule", 1)
}

// storeChannelUnderKey stores a webhook channel with a new signing secret encrypted
// under key and queues one delivery to it. It returns the plaintext secret and the
// delivery ID.
func storeChannelUnderKey(t *testing.T, s *testutil.TestDB, ctx context.Context, name, config string, key [32]byte) (secret string, deliveryID uuid.UUID) {
	t.Helper()
	id := uuid.New()
	secret, secretEnc, err := notify.NewSigningSecret(key, id)
	if err != nil {
		t.Fatalf("NewSigningSecret: %v", err)
	}
	_, deliveryID = storeChannelWithSecret(t, s, ctx, name, config, id, secretEnc)
	return secret, deliveryID
}

// assertSignedWith fails the test unless every received request carries a primary
// signature that verifies with secret.
func assertSignedWith(t *testing.T, recv *webhookReceiver, secret string) {
	t.Helper()
	bodies := recv.received()
	headers := recv.receivedHeaders()
	if len(bodies) == 0 {
		t.Fatal("receiver got no request")
	}
	for i, body := range bodies {
		ts := headers[i].Get("X-CVErt-Timestamp")
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write([]byte(ts + "." + string(body)))
		want := "sha256=" + hex.EncodeToString(mac.Sum(nil))
		if got := headers[i].Get("X-CVErtOps-Signature"); got != want {
			t.Errorf("request %d signature = %q, want %q (HMAC with the channel's secret)", i+1, got, want)
		}
	}
}

// newKeyedWorker returns a worker that decrypts signing secrets with keys and paces
// Slack and Teams messages as newSlackTestWorker does.
func newKeyedWorker(t *testing.T, s *testutil.TestDB, keys notify.EncryptionKeys, receiverURLs ...string) *notify.Worker {
	t.Helper()
	w := notify.NewWorker(s.Store, receiverClient(t, receiverURLs...), notify.WorkerConfig{
		ClaimBatchSize: 10, MaxAttempts: 3, BackoffBaseSeconds: 1, MaxConcurrentPerOrg: 4,
	}, notify.FixedSMTP(notify.SmtpConfig{}), "", keys)
	notify.UseSlackPacer(w, time.Second, notify.NewSteppingClock(pacerStart, 0))
	notify.UseTeamsPacer(w, notify.NewSteppingClock(pacerStart, 0))
	return w
}

// assertDelivered fails the test unless delivery id succeeded.
func assertDelivered(t *testing.T, s *testutil.TestDB, ctx context.Context, id uuid.UUID) {
	t.Helper()
	if st := readChunkedDelivery(t, s, ctx, id); st.status != "succeeded" {
		t.Errorf("delivery status = %q (last_error %q), want succeeded", st.status, st.lastError.String)
	}
}

func TestWorker_SignatureVerifiesWithSecretFromCreation(t *testing.T) {
	t.Parallel()
	for format, config := range signedFormats {
		t.Run(format, func(t *testing.T) {
			t.Parallel()
			s := testutil.NewTestDB(t)
			ctx := context.Background()
			recv := newWebhookReceiver(t, nil)

			org := s.MustCreateOrg(t, ctx, "SignedOrg")
			row, secret, err := notify.CreateChannel(s, ctx, org.ID, "SignedChan", "webhook", json.RawMessage(config(recv.URL)))
			if err != nil {
				t.Fatalf("CreateChannel: %v", err)
			}
			id := queueAlertCVEs(t, s, ctx, org.ID, row.ID, "SignedRule", 1)

			runClaimUntilAttempted(t, s, ctx, newSlackTestWorker(t, s, 3, recv.URL))

			assertDelivered(t, s, ctx, id)
			assertSignedWith(t, recv, secret)
		})
	}
}

func TestWorker_SecretUnderPreviousKeyDelivers(t *testing.T) {
	t.Parallel()
	for format, config := range signedFormats {
		t.Run(format, func(t *testing.T) {
			t.Parallel()
			s := testutil.NewTestDB(t)
			ctx := context.Background()
			recv := newWebhookReceiver(t, nil)
			previous := [32]byte{0x70, 0x72, 0x65, 0x76}
			secret, id := storeChannelUnderKey(t, s, ctx, "PrevKey", config(recv.URL), previous)

			w := newKeyedWorker(t, s, func() (current, prev [32]byte) { return notify.SecretKey, previous }, recv.URL)
			runClaimUntilAttempted(t, s, ctx, w)

			assertDelivered(t, s, ctx, id)
			assertSignedWith(t, recv, secret)
		})
	}
}

// TestWorker_UnusableSecretFailsPermanently checks that a webhook channel with no
// secret, or one no configured key decrypts, fails its delivery on the first attempt
// with the reason as the whole recorded error, and sends nothing.
func TestWorker_UnusableSecretFailsPermanently(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		secretEnc func(t *testing.T, id uuid.UUID) []byte
		want      error
	}{
		"missing": {
			secretEnc: func(*testing.T, uuid.UUID) []byte { return nil },
			want:      notify.ErrSigningSecretMissing,
		},
		"undecryptable": {
			secretEnc: func(t *testing.T, id uuid.UUID) []byte {
				_, enc, err := notify.NewSigningSecret(unrelatedKey, id)
				if err != nil {
					t.Fatalf("NewSigningSecret: %v", err)
				}
				return enc
			},
			want: notify.ErrSigningSecretUndecryptable,
		},
	}
	for format, config := range signedFormats {
		for name, tc := range cases {
			t.Run(format+"/"+name, func(t *testing.T) {
				t.Parallel()
				s := testutil.NewTestDB(t)
				ctx := context.Background()
				recv := newWebhookReceiver(t, nil)
				id := uuid.New()
				_, deliveryID := storeChannelWithSecret(t, s, ctx, "Unusable", config(recv.URL), id, tc.secretEnc(t, id))

				w := newSlackTestWorker(t, s, 3, recv.URL)
				logs := notify.CaptureLog(w)
				runClaimUntilAttempted(t, s, ctx, w)

				assertLogged(t, logs, slog.LevelWarn, "permanent delivery failure",
					"id="+deliveryID.String(), "err="+strconv.Quote(tc.want.Error()))
				refusal := logs.Logged(slog.LevelWarn, "webhook signing secret cannot be decrypted; channel refused",
					"channel_id="+id.String(), "slot=primary")
				if want := tc.want == notify.ErrSigningSecretUndecryptable; refusal != want {
					t.Errorf("warning that the secret cannot be decrypted = %v, want %v; log:\n%s", refusal, want, logs)
				}
				if n := len(recv.received()); n != 0 {
					t.Errorf("receiver got %d requests, want 0", n)
				}
				st := readChunkedDelivery(t, s, ctx, deliveryID)
				if st.status != "failed" || st.attemptCount != 1 {
					t.Errorf("delivery status = %q after %d attempts, want failed after 1", st.status, st.attemptCount)
				}
				if st.lastError.String != tc.want.Error() {
					t.Errorf("last_error = %q, want %q", st.lastError.String, tc.want.Error())
				}
				if st.lastErrorForOrg.String != tc.want.Error() {
					t.Errorf("last_error_for_org = %q, want %q", st.lastErrorForOrg.String, tc.want.Error())
				}
			})
		}
	}
}

// switchableKeys is a key source whose keys a test can change, as a configuration
// reload does.
type switchableKeys struct {
	mu      sync.Mutex
	current [32]byte
}

func (k *switchableKeys) set(key [32]byte) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.current = key
}

func (k *switchableKeys) keys() (current, previous [32]byte) {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.current, [32]byte{}
}

// TestWorker_ReadsKeysAtEachDelivery checks that the worker asks its key source for
// the keys at each delivery: after the keys change, the next delivery decrypts with
// the new key.
func TestWorker_ReadsKeysAtEachDelivery(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	recv := newWebhookReceiver(t, nil)
	first := [32]byte{0x0f}
	second := [32]byte{0x5e}
	keys := &switchableKeys{current: first}

	secondRecv := newWebhookReceiver(t, nil)
	w := newKeyedWorker(t, s, keys.keys, recv.URL, secondRecv.URL)

	firstSecret, firstID := storeChannelUnderKey(t, s, ctx, "KeyFirst", signedFormats[notify.WebhookFormatJSON](recv.URL), first)
	runClaimUntilAttempted(t, s, ctx, w)
	assertDelivered(t, s, ctx, firstID)
	assertSignedWith(t, recv, firstSecret)

	keys.set(second)
	secondSecret, secondID := storeChannelUnderKey(t, s, ctx, "KeySecond", signedFormats[notify.WebhookFormatJSON](secondRecv.URL), second)
	runClaimUntilAttempted(t, s, ctx, w)
	assertDelivered(t, s, ctx, secondID)
	assertSignedWith(t, secondRecv, secondSecret)
	if n := len(recv.received()); n != 1 {
		t.Errorf("first receiver got %d requests, want 1", n)
	}
}
