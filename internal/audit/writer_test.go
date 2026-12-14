// ABOUTME: Integration tests for the audit Writer using testcontainers Postgres.
// ABOUTME: Verifies insert, redaction, system actions, and non-blocking error handling.
package audit_test

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/audit"
	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
)

func TestWriter_ResolvesActorEmail(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	orgID := seedOrg(t, db, "audit-email-resolve")

	// Create a real user so the writer can look up their email.
	user, err := db.CreateUser(ctx, "resolved@example.com", "Resolved User", "hash", 1)
	if err != nil {
		t.Fatalf("create user: %v", err)
	}

	w := audit.NewWriter(db.Store, slog.Default())
	w.Log(ctx, audit.Entry{
		OrgID:      orgID,
		ActorID:    &user.ID,
		ActorEmail: "", // intentionally empty — writer should resolve
		Action:     "create",
		EntityType: "alert_rule",
		EntityID:   uuid.New().String(),
		EntityName: "Email Resolve Test",
		Success:    true,
	})

	w.Flush()

	rows := listAuditRows(t, db, orgID)
	if len(rows) != 1 {
		t.Fatalf("expected 1 audit row, got %d", len(rows))
	}
	if rows[0].ActorEmail != "resolved@example.com" {
		t.Errorf("actor_email: got %q, want %q", rows[0].ActorEmail, "resolved@example.com")
	}
}

func TestWriter_CreateAction(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	orgID := seedOrg(t, db, "audit-create")
	actorID := uuid.New()

	w := audit.NewWriter(db.Store, slog.Default())
	w.Log(ctx, audit.Entry{
		OrgID:      orgID,
		ActorID:    &actorID,
		ActorEmail: "actor@example.com",
		Action:     "create",
		EntityType: "alert_rule",
		EntityID:   uuid.New().String(),
		EntityName: "My Rule",
		Success:    true,
		NewState:   map[string]any{"name": "My Rule", "enabled": true},
	})

	w.Flush()

	rows := listAuditRows(t, db, orgID)
	if len(rows) != 1 {
		t.Fatalf("expected 1 audit row, got %d", len(rows))
	}
	r := rows[0]
	if r.Action != "create" {
		t.Errorf("action: got %s, want create", r.Action)
	}
	if r.EntityType != "alert_rule" {
		t.Errorf("entity_type: got %s, want alert_rule", r.EntityType)
	}
	if !r.Success {
		t.Error("success: got false, want true")
	}
	if r.OldState != nil {
		t.Errorf("old_state: got %s, want nil", string(r.OldState))
	}
	if r.NewState == nil {
		t.Fatal("new_state: got nil, want populated")
	}
}

func TestWriter_UpdateAction(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	orgID := seedOrg(t, db, "audit-update")
	actorID := uuid.New()

	w := audit.NewWriter(db.Store, slog.Default())
	w.Log(ctx, audit.Entry{
		OrgID:      orgID,
		ActorID:    &actorID,
		ActorEmail: "editor@example.com",
		Action:     "update",
		EntityType: "channel",
		EntityID:   uuid.New().String(),
		EntityName: "Slack Channel",
		Success:    true,
		OldState:   map[string]any{"signing_secret": "old-secret", "url": "https://hooks.slack.com/old/path"},
		NewState:   map[string]any{"signing_secret": "new-secret", "url": "https://hooks.slack.com/new/path"},
	})

	w.Flush()

	rows := listAuditRows(t, db, orgID)
	if len(rows) != 1 {
		t.Fatalf("expected 1 audit row, got %d", len(rows))
	}
	r := rows[0]

	// Verify redaction was applied.
	var oldState map[string]any
	if err := json.Unmarshal(r.OldState, &oldState); err != nil {
		t.Fatalf("unmarshal old_state: %v", err)
	}
	if oldState["signing_secret"] != "[REDACTED]" {
		t.Errorf("old signing_secret: got %v, want [REDACTED]", oldState["signing_secret"])
	}
	if oldState["url"] != "https://hooks.slack.com/***" {
		t.Errorf("old url: got %v, want https://hooks.slack.com/***", oldState["url"])
	}

	var newState map[string]any
	if err := json.Unmarshal(r.NewState, &newState); err != nil {
		t.Fatalf("unmarshal new_state: %v", err)
	}
	if newState["signing_secret"] != "[REDACTED]" {
		t.Errorf("new signing_secret: got %v, want [REDACTED]", newState["signing_secret"])
	}
}

func TestWriter_DeleteAction(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	orgID := seedOrg(t, db, "audit-delete")
	actorID := uuid.New()

	w := audit.NewWriter(db.Store, slog.Default())
	w.Log(ctx, audit.Entry{
		OrgID:      orgID,
		ActorID:    &actorID,
		ActorEmail: "deleter@example.com",
		Action:     "delete",
		EntityType: "watchlist",
		EntityID:   uuid.New().String(),
		EntityName: "Old Watchlist",
		Success:    true,
		OldState:   map[string]any{"name": "Old Watchlist"},
	})

	w.Flush()

	rows := listAuditRows(t, db, orgID)
	if len(rows) != 1 {
		t.Fatalf("expected 1 audit row, got %d", len(rows))
	}
	r := rows[0]
	if r.Action != "delete" {
		t.Errorf("action: got %s, want delete", r.Action)
	}
	if r.NewState != nil {
		t.Errorf("new_state: got %s, want nil", string(r.NewState))
	}
	if r.OldState == nil {
		t.Fatal("old_state: got nil, want populated")
	}
}

func TestWriter_DeniedAction(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	orgID := seedOrg(t, db, "audit-denied")
	actorID := uuid.New()

	w := audit.NewWriter(db.Store, slog.Default())
	w.Log(ctx, audit.Entry{
		OrgID:      orgID,
		ActorID:    &actorID,
		ActorEmail: "denied@example.com",
		Action:     "create",
		EntityType: "alert_rule",
		EntityID:   "",
		Success:    false,
		Metadata:   map[string]any{"reason": "tier_limit"},
	})

	w.Flush()

	rows := listAuditRows(t, db, orgID)
	if len(rows) != 1 {
		t.Fatalf("expected 1 audit row, got %d", len(rows))
	}
	r := rows[0]
	if r.Success {
		t.Error("success: got true, want false")
	}
	if r.Metadata == nil {
		t.Fatal("metadata: got nil, want populated")
	}
}

func TestWriter_SystemAction(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	orgID := seedOrg(t, db, "audit-system")

	w := audit.NewWriter(db.Store, slog.Default())
	w.Log(ctx, audit.Entry{
		OrgID:      orgID,
		Action:     "delete",
		EntityType: "alert_rule",
		EntityID:   uuid.New().String(),
		EntityName: "Expired Rule",
		Success:    true,
	})

	w.Flush()

	rows := listAuditRows(t, db, orgID)
	if len(rows) != 1 {
		t.Fatalf("expected 1 audit row, got %d", len(rows))
	}
	r := rows[0]
	if r.ActorID != nil {
		t.Errorf("actor_id: got %v, want nil", r.ActorID)
	}
	if r.ActorEmail != "" {
		t.Errorf("actor_email: got %s, want empty", r.ActorEmail)
	}
}

// TestWriter_NonBlocking checks that Log returns while its insert cannot run, and
// that an insert that then fails is logged, not propagated. Another transaction
// holds an exclusive lock on audit_log while Log is called, and drops the table
// before it commits, so the waiting insert fails.
func TestWriter_NonBlocking(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	// The deadline ends the locking transaction even if the test stalls.
	lockCtx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	lockTx, err := db.DB().BeginTx(lockCtx, nil)
	if err != nil {
		t.Fatalf("begin locking transaction: %v", err)
	}
	defer func() { _ = lockTx.Rollback() }()
	if _, err := lockTx.ExecContext(lockCtx, `LOCK TABLE audit_log IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatalf("lock audit_log: %v", err)
	}

	logs := &testutil.CapturedLog{}
	w := audit.NewWriter(db.Store, slog.New(slog.NewJSONHandler(logs, nil)))
	returned := make(chan struct{}) // Log has returned
	flushed := make(chan struct{})  // the insert Log started has finished
	go func() {
		w.Log(ctx, audit.Entry{
			OrgID:      uuid.New(),
			Action:     "create",
			EntityType: "test",
			EntityID:   "test-id",
			Success:    true,
		})
		close(returned)
		w.Flush()
		close(flushed)
	}()
	// On every path from here, release the lock first, then wait for the insert to
	// finish, so it cannot outlive the test and overlap the database's cleanup.
	defer func() {
		_ = lockTx.Rollback()
		select {
		case <-flushed:
		case <-time.After(10 * time.Second):
			t.Error("the writer's insert had not finished 10 s after the audit_log lock was released")
		}
	}()
	select {
	case <-returned:
	case <-time.After(10 * time.Second):
		t.Fatal("Log did not return while its insert was blocked on the audit_log lock")
	}

	// The insert is waiting on the lock; dropping the table makes it fail.
	db.WaitForLockWait(t, ctx, "audit_log", nil)
	if _, err := lockTx.ExecContext(lockCtx, `DROP TABLE audit_log CASCADE`); err != nil {
		t.Fatalf("drop audit_log: %v", err)
	}
	if err := lockTx.Commit(); err != nil {
		t.Fatalf("commit locking transaction: %v", err)
	}
	select {
	case <-flushed:
	case <-time.After(10 * time.Second):
		t.Fatal("the writer's insert had not finished 10 s after the locking transaction committed")
	}

	records := logs.JSONRecords(t, "msg", "audit log insert")
	if len(records) != 1 || records[0]["level"] != "ERROR" || records[0]["entity_type"] != "test" || records[0]["action"] != "create" {
		t.Errorf("insert failure records = %v, want one ERROR record for entity_type test, action create; log:\n%s", records, logs.String())
	}
	if n := len(bytes.Split(bytes.TrimSpace(logs.Bytes()), []byte("\n"))); n != 1 {
		t.Errorf("writer logged %d records, want only the insert failure; log:\n%s", n, logs.String())
	}
}

// --- test helpers ---

func seedOrg(t *testing.T, db *testutil.TestDB, name string) uuid.UUID {
	t.Helper()
	ctx := context.Background()
	var orgID uuid.UUID
	err := db.DB().QueryRowContext(ctx,
		`INSERT INTO organizations (name) VALUES ($1) RETURNING id`, name,
	).Scan(&orgID)
	if err != nil {
		t.Fatalf("seed org: %v", err)
	}
	return orgID
}

func listAuditRows(t *testing.T, db *testutil.TestDB, orgID uuid.UUID) []store.AuditRow {
	t.Helper()
	rows, err := db.ListAuditEntries(context.Background(), store.AuditListParams{
		OrgID:    orgID,
		After:    time.Now().Add(-1 * time.Hour),
		Before:   time.Now().Add(1 * time.Hour),
		PageSize: 100,
	})
	if err != nil {
		t.Fatalf("list audit entries: %v", err)
	}
	return rows
}
