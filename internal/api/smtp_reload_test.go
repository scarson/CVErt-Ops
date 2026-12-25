// ABOUTME: Tests that a config reload changes the SMTP server every API email goes to.
// ABOUTME: Also covers the reloaded SMTP settings and the feed schedule in the admin doctor.
package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/config"
	"github.com/scarson/cvert-ops/internal/ingest"
	"github.com/scarson/cvert-ops/internal/testutil"
	"github.com/scarson/cvert-ops/internal/tier"
)

// reloadedSMTPServer returns a server that started with an SMTP host that does not
// resolve, and has since reloaded a secrets file naming the test binary's SMTP sink.
func reloadedSMTPServer(t *testing.T, db *testutil.TestDB, deps ServerDeps) *Server {
	t.Helper()
	cfg := &config.Config{ //nolint:exhaustruct,gosec // test: only relevant fields set; the JWT secret is a test value
		JWTSecret:                 "smtp-reload-test-secret-of-32-bytes!",
		Argon2MaxConcurrent:       1,
		SMTPHost:                  "startup-smtp.invalid",
		SMTPPort:                  25,
		SMTPFrom:                  "test@example.com",
		ExternalURL:               "http://localhost:8080",
		MFAEmailOTPTTL:            10 * time.Minute,
		PasswordResetTokenTTL:     time.Hour,
		PasswordResetMaxPerHour:   3,
		EmailVerificationTokenTTL: time.Hour,
		FeedSchedulerEnabled:      true,

		InvitationMaxPerAddressPerHour: 1,
		InvitationMaxPerOrgPerHour:     1,
	}
	deps.ConfigHolder = config.NewHolder(config.LoadFromConfig(cfg))
	srv, err := NewServer(db.Store, cfg, deps)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	t.Cleanup(srv.Close)

	smtp := testutil.SharedSMTP(t)
	path := filepath.Join(t.TempDir(), "secrets.env")
	content := fmt.Sprintf("SMTP_HOST=%s\nSMTP_PORT=%d\n", smtp.Host, smtp.Port)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write secrets file: %v", err)
	}
	config.ReloadConfig(deps.ConfigHolder, path, nil)
	return srv
}

// TestReloadedSMTP_EverySender sends each kind of email the API sends after a reload.
func TestReloadedSMTP_EverySender(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	srv := reloadedSMTPServer(t, db, ServerDeps{}) //nolint:exhaustruct // the helper sets the holder

	for name, send := range map[string]func(ctx context.Context, email string, userID uuid.UUID) error{
		"channel test": func(ctx context.Context, email string, _ uuid.UUID) error {
			return srv.testEmailChannel(ctx, json.RawMessage(`{"recipients":["`+email+`"]}`))
		},
		"invitation": func(ctx context.Context, email string, userID uuid.UUID) error {
			org := db.MustCreateOrg(t, ctx, "Mail Org")
			ctx = context.WithValue(ctx, ctxOrgID, org.ID)
			ctx = context.WithValue(ctx, ctxUserID, userID)
			ctx = context.WithValue(ctx, ctxRole, RoleOwner)
			ctx = context.WithValue(ctx, ctxTierResolver, &tier.Resolver{Tier: "free"}) //nolint:exhaustruct // no overrides
			req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/", strings.NewReader(`{"email":"`+email+`"}`))
			w := httptest.NewRecorder()
			srv.createInvitationHandler(w, req)
			if w.Code != http.StatusAccepted {
				return fmt.Errorf("create invitation: %d %s", w.Code, w.Body)
			}
			return nil
		},
		"password reset": func(ctx context.Context, email string, _ uuid.UUID) error {
			var in forgotPasswordInput
			in.Body.Email = email
			_, err := srv.forgotPasswordHandler(ctx, &in)
			return err
		},
		"sign-in code": func(ctx context.Context, email string, _ uuid.UUID) error {
			return srv.sendMFAOTPEmail(ctx, email, "123456")
		},
		"email verification": func(ctx context.Context, email string, userID uuid.UUID) error {
			return srv.sendVerificationEmail(ctx, userID, email, 1)
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			mbx := newMailbox(t)
			user := db.MustCreateUser(t, t.Context(), mbx.Address, "Mail User", "fakehash", 2)
			if err := send(t.Context(), mbx.Address, user.ID); err != nil {
				t.Fatalf("send: %v", err)
			}
			mbx.WaitForMessages(t, 1)
		})
	}
}

// TestAdminDoctor_ReloadedSMTPAndConfiguredFeeds checks what the doctor endpoint passes to
// the checks: the SMTP server in use, and the schedule of the configured feeds.
func TestAdminDoctor_ReloadedSMTPAndConfiguredFeeds(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	srv := reloadedSMTPServer(t, db, ServerDeps{ //nolint:exhaustruct // the helper sets the holder
		ConfiguredFeeds: []ingest.FeedScheduleEntry{{FeedName: "acme-psirt", Queue: "feed_ingest", Interval: time.Hour}},
	})
	// The doctor treats "localhost" without a username as SMTP not configured, and the
	// sink listens there: name the same sink by its address.
	rc := *srv.configHolder.Load()
	rc.SMTPHost = "127.0.0.1"
	srv.configHolder.Store(&rc)

	rec := httptest.NewRecorder()
	srv.doctorHandler(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v1/admin/doctor", nil))
	var body struct {
		Checks []struct{ Name, Status, Message string }
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode %q: %v", rec.Body, err)
	}
	want := map[string]string{
		"smtp_connectivity": fmt.Sprintf("SMTP reachable at 127.0.0.1:%d", rc.SMTPPort),
		"feed_schedule":     "acme-psirt",
	}
	for _, c := range body.Checks {
		if text, ok := want[c.Name]; ok {
			if !strings.Contains(c.Message, text) {
				t.Errorf("%s: message = %q, want it to contain %q", c.Name, c.Message, text)
			}
			delete(want, c.Name)
		}
	}
	if len(want) > 0 {
		t.Errorf("checks missing from the response: %v", want)
	}
}
