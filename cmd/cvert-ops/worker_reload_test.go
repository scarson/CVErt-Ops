// ABOUTME: Tests that SIGHUP reloads the settings of a running `cvert-ops worker`, as a separate process.
// ABOUTME: Its next deliveries use the mail server and the encryption key of the secrets file.
package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/notify"
	"github.com/scarson/cvert-ops/internal/testutil"
)

func TestWorker_ReloadsOnSIGHUP(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("a process cannot be sent SIGHUP on Windows")
	}
	ctx := t.Context()
	db := testutil.NewTestDB(t)
	mail, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer mail.Close() //nolint:errcheck // test mail server
	key := [32]byte{0x4b, 0x45, 0x59}
	path := filepath.Join(t.TempDir(), "secrets.env")
	secrets := fmt.Sprintf("SSO_ENCRYPTION_KEY=%s\nSMTP_HOST=127.0.0.1\nSMTP_PORT=%d\nLOG_LEVEL=debug\n",
		hex.EncodeToString(key[:]), mail.Addr().(*net.TCPAddr).Port)
	if err := os.WriteFile(path, []byte(secrets), 0o600); err != nil {
		t.Fatalf("write secrets file: %v", err)
	}

	p := startProcess(t, db, "worker",
		"CVERTOPS_SECRETS_FILE="+path,
		"SMTP_HOST=127.0.0.1", "SMTP_PORT=1", // nothing listens there
		"NOTIFY_MAX_ATTEMPTS=1",
	)
	p.waitOutput(t, "worker started")
	p.hangUp(t)
	p.waitOutput(t, "config reloaded successfully")
	p.waitOutput(t, "log level updated")

	accepted := make(chan error, 1)
	go func() {
		conn, err := mail.Accept()
		if err == nil {
			err = conn.Close()
		}
		accepted <- err
	}()
	queueDelivery(t, db, "email", `{"recipients":["user@example.com"]}`, uuid.New(), nil)
	select {
	case err := <-accepted:
		if err != nil {
			t.Errorf("mail server: %v", err)
		}
	case <-time.After(time.Minute):
		t.Error("the worker did not send its mail to the reloaded mail server")
	}

	// The worker refuses to send to this address, but only after it has the signing secret.
	id := uuid.New()
	_, secret, err := notify.NewSigningSecret(key, id)
	if err != nil {
		t.Fatalf("NewSigningSecret: %v", err)
	}
	failure := waitDeliveryFailed(t, db, queueDelivery(t, db, "webhook", `{"url":"https://127.0.0.1/hook"}`, id, secret))
	if failure == "" || strings.Contains(failure, "signing secret") {
		t.Errorf("webhook delivery failed with %q, want a refused address: the reloaded key decrypts the secret", failure)
	}

	p.terminate(t)
	p.waitExit(t)
	if code := p.cmd.ProcessState.ExitCode(); code != 0 {
		t.Errorf("exit code %d, want 0", code)
	}
}

// TestWorker_IgnoresSIGHUPWithoutSecretsFile covers a worker that has nothing to reload.
func TestWorker_IgnoresSIGHUPWithoutSecretsFile(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("a process cannot be sent SIGHUP on Windows")
	}
	p := startProcess(t, testutil.NewTestDB(t), "worker", "CVERTOPS_SECRETS_FILE=")
	p.waitOutput(t, "worker started")
	p.hangUp(t)
	p.waitOutput(t, "CVERTOPS_SECRETS_FILE not configured")
	p.terminate(t)
	p.waitExit(t)
	if code := p.cmd.ProcessState.ExitCode(); code != 0 {
		t.Errorf("exit code %d, want 0", code)
	}
}

func (p *workerProcess) hangUp(t *testing.T) {
	t.Helper()
	if err := p.cmd.Process.Signal(syscall.SIGHUP); err != nil {
		t.Fatalf("signal process: %v", err)
	}
}

// queueDelivery stores a channel and queues one alert delivery to it, due at once. It returns
// the delivery's ID.
func queueDelivery(t *testing.T, db *testutil.TestDB, kind, config string, channelID uuid.UUID, secret []byte) uuid.UUID {
	t.Helper()
	ctx := context.Background()
	org := db.MustCreateOrg(t, ctx, kind)
	if _, err := db.CreateNotificationChannel(ctx, org.ID, channelID, kind, kind, json.RawMessage(config), secret); err != nil {
		t.Fatalf("create %s channel: %v", kind, err)
	}
	rule := db.MustCreateAlertRule(t, ctx, org.ID, kind)
	if _, err := db.BindChannelToRule(ctx, rule.ID, channelID, org.ID); err != nil {
		t.Fatalf("bind channel: %v", err)
	}
	if err := db.UpsertDelivery(ctx, org.ID, rule.ID, channelID, testutil.FirePayload("CVE-2024-0001"), 0); err != nil {
		t.Fatalf("queue delivery: %v", err)
	}
	var id uuid.UUID
	if err := db.Pool().QueryRow(ctx, "SELECT id FROM notification_deliveries WHERE channel_id = $1", channelID).Scan(&id); err != nil {
		t.Fatalf("read delivery: %v", err)
	}
	return id
}

// waitDeliveryFailed waits until the delivery has used up its attempts and returns its error.
func waitDeliveryFailed(t *testing.T, db *testutil.TestDB, id uuid.UUID) string {
	t.Helper()
	deadline := time.Now().Add(time.Minute)
	for {
		var status, failure string
		if err := db.Pool().QueryRow(context.Background(),
			"SELECT status, COALESCE(last_error, '') FROM notification_deliveries WHERE id = $1", id).Scan(&status, &failure); err != nil {
			t.Fatalf("read delivery: %v", err)
		}
		if status == "failed" {
			return failure
		}
		if time.Now().After(deadline) {
			t.Fatalf("delivery is still %s after a minute", status)
		}
		time.Sleep(50 * time.Millisecond)
	}
}
