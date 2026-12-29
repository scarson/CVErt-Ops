// ABOUTME: Tests that an alert event is written only for the match that holds in the writing transaction.
// ABOUTME: Forces the interleavings with a change of the CVE and an edit of the rule using row locks.
package store_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"testing"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// recheckFixture is a rule whose recheck matches a CVE while its severity is critical.
type recheckFixture struct {
	*testutil.TestDB
	orgID uuid.UUID
	rule  *store.AlertRuleRow
	// inMatch, when set, runs in the writing transaction before the CVE is judged.
	inMatch func()
	// namePackages records whether the last recheck requested package names.
	namePackages bool
}

const recheckCVE = "CVE-2024-88001"

func newRecheckFixture(t *testing.T, ctx context.Context) *recheckFixture {
	t.Helper()
	s := testutil.NewTestDB(t)
	f := &recheckFixture{TestDB: s, orgID: s.MustCreateOrg(t, ctx, "RecheckOrg").ID}
	f.rule = s.MustCreateAlertRule(t, ctx, f.orgID, "RecheckRule")
	ingestCVEs(t, s, recheckCVE)
	f.setSeverity(t, ctx, "critical")
	return f
}

func (f *recheckFixture) setSeverity(t *testing.T, ctx context.Context, severity string) {
	t.Helper()
	if _, err := f.DB().ExecContext(ctx, setRecheckSeverity, recheckCVE, severity); err != nil {
		t.Fatalf("set severity: %v", err)
	}
}

// setRecheckSeverity stands for a merge of the CVE: it changes its row, and its material_hash
// with it.
const setRecheckSeverity = `/* setRecheckSeverity */ UPDATE cves SET severity = $2, material_hash = 'hash-' || $2 WHERE cve_id = $1`

func (f *recheckFixture) recheck() *store.AlertRecheck {
	return &store.AlertRecheck{Rule: f.rule, Match: func(ctx context.Context, tx *sql.Tx, cveIDs []string, namePackages bool) ([]store.AlertEventMatch, error) {
		f.namePackages = namePackages
		if f.inMatch != nil {
			f.inMatch()
		}
		rows, err := tx.QueryContext(ctx,
			`SELECT cve_id, material_hash FROM cves WHERE cve_id = ANY($1) AND severity = 'critical'`, cveIDs)
		if err != nil {
			return nil, err
		}
		defer rows.Close() //nolint:errcheck
		var matches []store.AlertEventMatch
		for rows.Next() {
			m := store.AlertEventMatch{Payload: json.RawMessage(`{"judged":true}`)}
			if err := rows.Scan(&m.CVEID, &m.MaterialHash); err != nil {
				return nil, err
			}
			matches = append(matches, m)
		}
		return matches, rows.Err()
	}}
}

// record passes a match at a hash that the CVE does not have, so that an event at that hash
// shows a match that was not judged again.
func (f *recheckFixture) record(ctx context.Context) (uuid.UUID, error) {
	id, _, err := f.RecordAlertEvent(ctx, f.orgID, f.rule.ID, recheckCVE, "hash-read-earlier", testutil.FirePayload(recheckCVE), f.recheck())
	return id, err
}

func (f *recheckFixture) resolve(ctx context.Context) (bool, error) {
	return f.ResolveAlertEvent(ctx, f.rule.ID, f.orgID, recheckCVE, nil, f.recheck())
}

// openHashes returns the material hashes at which the rule has an open event for the CVE.
func (f *recheckFixture) openHashes(t *testing.T, ctx context.Context) []string {
	t.Helper()
	open, err := f.GetOpenAlertEvents(ctx, f.rule.ID, f.orgID, []string{recheckCVE})
	if err != nil {
		t.Fatalf("GetOpenAlertEvents: %v", err)
	}
	var hashes []string
	for _, m := range open {
		hashes = append(hashes, m.MaterialHash)
	}
	return hashes
}

func (f *recheckFixture) assertOpenAt(t *testing.T, ctx context.Context, want ...string) {
	t.Helper()
	got := f.openHashes(t, ctx)
	if len(got) != len(want) || (len(want) == 1 && got[0] != want[0]) {
		t.Errorf("open events at %v, want %v", got, want)
	}
}

// TestAlertRecheck_Outcomes writes through a recheck. What it finds decides, not the match or
// the end of a match that the caller passes.
func TestAlertRecheck_Outcomes(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newRecheckFixture(t, ctx)

	id, err := f.record(ctx)
	if err != nil || id == uuid.Nil {
		t.Fatalf("record of a match = %v, %v; want an event", id, err)
	}
	if !f.namePackages {
		t.Error("delivery recheck skipped package names")
	}
	f.assertOpenAt(t, ctx, "hash-critical")
	var payload string
	if err := f.DB().QueryRowContext(ctx, `SELECT fanout_payload::text FROM alert_events WHERE id = $1`, id).Scan(&payload); err != nil {
		t.Fatalf("read payload: %v", err)
	}
	if payload != `{"judged": true}` {
		t.Errorf("fanout_payload = %s, want the judged match's", payload)
	}

	if notify, err := f.resolve(ctx); err != nil || notify {
		t.Errorf("resolve while the CVE matches = %v, %v; want false, nil", notify, err)
	}
	if f.namePackages {
		t.Error("resolution requested package names")
	}
	f.assertOpenAt(t, ctx, "hash-critical")

	f.setSeverity(t, ctx, "low")
	if notify, err := f.resolve(ctx); err != nil || !notify {
		t.Errorf("resolve after the match ended = %v, %v; want true, nil", notify, err)
	}
	if id, err := f.record(ctx); err != nil || id != uuid.Nil {
		t.Errorf("record after the match ended = %v, %v; want no event", id, err)
	}
	f.assertOpenAt(t, ctx)

	f.SetOrgSuspended(t, ctx, f.orgID, true)
	page := []store.AlertEventMatch{{CVEID: recheckCVE, MaterialHash: "hash-read-earlier"}}
	if n, suspended, err := f.RecordSuspendedOrgAlertEvents(ctx, f.orgID, f.rule.ID, page, f.recheck()); err != nil || n != 0 || !suspended {
		t.Errorf("page after the match ended = %d, %v, %v; want nothing written for a suspended org", n, suspended, err)
	}
	f.setSeverity(t, ctx, "critical")
	if n, _, err := f.RecordSuspendedOrgAlertEvents(ctx, f.orgID, f.rule.ID, page, f.recheck()); err != nil || n != 1 {
		t.Errorf("page of a match = %d, %v; want 1 event", n, err)
	}
	if f.namePackages {
		t.Error("suspended page requested package names")
	}
	if id, err := f.record(ctx); err != nil || id != uuid.Nil {
		t.Errorf("record of an open match while suspended = %v, %v; want no event", id, err)
	}
	if f.namePackages {
		t.Error("suppressed fire requested package names")
	}
	f.assertOpenAt(t, ctx, "hash-critical")
}

// TestAlertRecheck_ChangedRule refuses every write for a rule that is not the one read. The
// status and each part of the definition counts; the name does not.
func TestAlertRecheck_ChangedRule(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newRecheckFixture(t, ctx)
	read := *f.rule
	page := []store.AlertEventMatch{{CVEID: recheckCVE, MaterialHash: "hash-critical"}}
	for name, change := range map[string]string{
		"status":        `status = 'disabled'`,
		"logic":         `logic = CASE logic WHEN 'and' THEN 'or' ELSE 'and' END`,
		"conditions":    `conditions = '[{"field":"in_cisa_kev","operator":"eq","value":true}]'`,
		"watchlist_ids": `watchlist_ids = ARRAY[gen_random_uuid()]`,
		"dsl_version":   `dsl_version = dsl_version + 1`,
		"deleted":       `deleted_at = now()`,
	} {
		if _, err := f.DB().ExecContext(ctx, `UPDATE alert_rules SET `+change+` WHERE id = $1`, read.ID); err != nil {
			t.Fatalf("change %s: %v", name, err)
		}
		if _, err := f.record(ctx); !errors.Is(err, store.ErrAlertRuleChanged) {
			t.Errorf("%s: record = %v, want ErrAlertRuleChanged", name, err)
		}
		if _, err := f.resolve(ctx); !errors.Is(err, store.ErrAlertRuleChanged) {
			t.Errorf("%s: resolve = %v, want ErrAlertRuleChanged", name, err)
		}
		f.SetOrgSuspended(t, ctx, f.orgID, true)
		if _, _, err := f.RecordSuspendedOrgAlertEvents(ctx, f.orgID, read.ID, page, f.recheck()); !errors.Is(err, store.ErrAlertRuleChanged) {
			t.Errorf("%s: page = %v, want ErrAlertRuleChanged", name, err)
		}
		f.SetOrgSuspended(t, ctx, f.orgID, false)
		if _, err := f.DB().ExecContext(ctx, `
			UPDATE alert_rules SET status = $2, logic = $3, conditions = $4, watchlist_ids = '{}', dsl_version = $5, deleted_at = NULL
			WHERE id = $1`, read.ID, read.Status, read.Logic, read.Conditions, read.DslVersion); err != nil {
			t.Fatalf("restore the rule: %v", err)
		}
	}
	f.assertOpenAt(t, ctx)
	if _, err := f.DB().ExecContext(ctx, `UPDATE alert_rules SET name = 'renamed', updated_at = now() WHERE id = $1`, read.ID); err != nil {
		t.Fatalf("rename: %v", err)
	}
	if id, err := f.record(ctx); err != nil || id == uuid.Nil {
		t.Errorf("record for a renamed rule = %v, %v; want an event", id, err)
	}
}

// TestAlertRecheck_ChangesWaitForTheWrite changes the CVE, or edits the rule, while a write
// has judged neither or both. The change waits until the write has committed, so whoever
// evaluates the change finds the event.
func TestAlertRecheck_ChangesWaitForTheWrite(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for _, tc := range []struct {
		name, query string
		change      func(f *recheckFixture) error
	}{
		{"CVE", "setRecheckSeverity", func(f *recheckFixture) error {
			_, err := f.DB().ExecContext(ctx, setRecheckSeverity, recheckCVE, "low")
			return err
		}},
		{"Rule", "GetAlertRuleForUpdate", func(f *recheckFixture) error {
			_, _, err := f.UpdateAlertRule(ctx, f.orgID, f.rule.ID, func(r *store.AlertRuleRow) error {
				r.Status = "disabled"
				return nil
			})
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			// A failed wait ends the test inside the write's transaction, which this rolls back.
			ctx, cancel := context.WithCancel(ctx)
			defer cancel()
			f := newRecheckFixture(t, ctx)
			changed := make(chan struct{})
			var changeErr error
			f.inMatch = func() {
				go func() {
					defer close(changed)
					changeErr = tc.change(f)
				}()
				f.WaitForLockWait(t, ctx, tc.query, changed)
			}
			if id, err := f.record(ctx); err != nil || id == uuid.Nil {
				t.Errorf("record = %v, %v; want an event", id, err)
			}
			<-changed
			if changeErr != nil {
				t.Errorf("change: %v", changeErr)
			}
			f.assertOpenAt(t, ctx, "hash-critical")
		})
	}
}

// TestAlertRecheck_WaitsForAnUncommittedChange starts a write while a change of the CVE, or an
// edit of the rule, is not committed. The write waits and judges the committed result.
func TestAlertRecheck_WaitsForAnUncommittedChange(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for _, tc := range []struct {
		name, change, waits string
		want                error
	}{
		{"CVE", `UPDATE cves SET severity = 'low' WHERE cve_id = '` + recheckCVE + `'`, "LockCVEForShare", nil},
		{"Rule", `UPDATE alert_rules SET status = 'disabled'`, "LockAlertRuleIfUnchanged", store.ErrAlertRuleChanged},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newRecheckFixture(t, ctx)
			tx, err := f.DB().BeginTx(ctx, nil)
			if err != nil {
				t.Fatalf("begin: %v", err)
			}
			defer tx.Rollback() //nolint:errcheck
			if _, err := tx.ExecContext(ctx, tc.change); err != nil {
				t.Fatalf("change: %v", err)
			}
			done := make(chan struct{})
			var id uuid.UUID
			var recordErr error
			go func() {
				defer close(done)
				id, recordErr = f.record(ctx)
			}()
			f.WaitForLockWait(t, ctx, tc.waits, done)
			if err := tx.Commit(); err != nil {
				t.Fatalf("commit: %v", err)
			}
			<-done
			if id != uuid.Nil || !errors.Is(recordErr, tc.want) {
				t.Errorf("record = %v, %v; want no event and %v", id, recordErr, tc.want)
			}
			f.assertOpenAt(t, ctx)
		})
	}
}
