// ABOUTME: Direct tests for the site admin list methods: organizations, users, deliveries and audit entries.
// ABOUTME: Covers keyset pagination with ties on created_at, filters, and the aggregate columns.
package store_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// adminListBase is the fixed time the list tests order rows by. Times are set
// with SQL after each insert, because now() readings from separate transactions
// are not ordered.
var adminListBase = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

// keysetRow is one row's sort key in created_at DESC, id DESC order.
type keysetRow struct {
	at time.Time
	id uuid.UUID
}

// keysetOrder returns the IDs of rows sorted the way the admin list queries sort
// them: newest first, and among equal times the larger UUID first. Postgres
// compares uuid values byte by byte, as bytes.Compare does.
func keysetOrder(rows ...keysetRow) []uuid.UUID {
	sorted := slices.Clone(rows)
	slices.SortFunc(sorted, func(a, b keysetRow) int {
		if c := b.at.Compare(a.at); c != 0 {
			return c
		}
		return bytes.Compare(b.id[:], a.id[:])
	})
	ids := make([]uuid.UUID, len(sorted))
	for i, r := range sorted {
		ids[i] = r.id
	}
	return ids
}

// setRowTime sets one timestamp column of one row through the superuser
// connection. table and column are constants at every call site.
func setRowTime(t *testing.T, tdb *testutil.TestDB, table, column string, id uuid.UUID, at time.Time) {
	t.Helper()
	res, err := tdb.DB().ExecContext(context.Background(),
		fmt.Sprintf("UPDATE %s SET %s = $1 WHERE id = $2", table, column), at, id) //nolint:gosec // G201: constant table and column names
	if err != nil {
		t.Fatalf("setup: set %s.%s: %v", table, column, err)
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		t.Fatalf("setup: set %s.%s for %s: %d rows, %v", table, column, id, n, err)
	}
}

func assertIDs(t *testing.T, what string, got, want []uuid.UUID) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%s = %v, want %v", what, got, want)
	}
}

func TestAdminListOrgs(t *testing.T) {
	t.Parallel()
	tdb := testutil.NewTestDB(t)
	ctx := context.Background()

	orgA := tdb.MustCreateOrg(t, ctx, "AdminListOrgA")
	orgB := tdb.MustCreateOrg(t, ctx, "AdminListOrgB")
	orgC := tdb.MustCreateOrg(t, ctx, "AdminListOrgC")
	orgD := tdb.MustCreateOrg(t, ctx, "AdminListOrgD")
	deleted := tdb.MustCreateOrg(t, ctx, "AdminListOrgDeleted")
	times := map[uuid.UUID]time.Time{
		orgA.ID:    adminListBase.Add(3 * time.Hour),
		orgB.ID:    adminListBase.Add(2 * time.Hour),
		orgC.ID:    adminListBase.Add(2 * time.Hour), // ties with B: id decides
		orgD.ID:    adminListBase.Add(1 * time.Hour),
		deleted.ID: adminListBase.Add(4 * time.Hour), // newest, but deleted
	}
	for id, at := range times {
		setRowTime(t, tdb, "organizations", "created_at", id, at)
	}
	setRowTime(t, tdb, "organizations", "deleted_at", deleted.ID, adminListBase)
	suspendedAt := adminListBase.Add(8 * time.Hour)
	setRowTime(t, tdb, "organizations", "suspended_at", orgC.ID, suspendedAt)

	// Two members of A with known last logins; B has none.
	lastLogins := []time.Time{adminListBase.Add(10 * time.Hour), adminListBase.Add(11 * time.Hour)}
	for i, at := range lastLogins {
		u := tdb.MustCreateUser(t, ctx, fmt.Sprintf("admin-list-org-member-%d@example.com", i), "Member", "", 0)
		if err := tdb.CreateOrgMember(ctx, orgA.ID, u.ID, "member"); err != nil {
			t.Fatalf("setup: CreateOrgMember: %v", err)
		}
		setRowTime(t, tdb, "users", "last_login_at", u.ID, at)
	}

	want := keysetOrder(
		keysetRow{times[orgA.ID], orgA.ID},
		keysetRow{times[orgB.ID], orgB.ID},
		keysetRow{times[orgC.ID], orgC.ID},
		keysetRow{times[orgD.ID], orgD.ID},
	)
	list := func(t *testing.T, afterTime *time.Time, afterID *uuid.UUID, limit int) []store.AdminOrgRow {
		t.Helper()
		rows, err := tdb.AppStore.AdminListOrgs(ctx, afterTime, afterID, limit)
		if err != nil {
			t.Fatalf("AdminListOrgs: %v", err)
		}
		return rows
	}
	ids := func(rows []store.AdminOrgRow) []uuid.UUID {
		out := make([]uuid.UUID, len(rows))
		for i, r := range rows {
			out[i] = r.ID
		}
		return out
	}

	t.Run("all_rows", func(t *testing.T) {
		assertIDs(t, "orgs", ids(list(t, nil, nil, 10)), want)
	})
	t.Run("first_page", func(t *testing.T) {
		assertIDs(t, "first page", ids(list(t, nil, nil, 2)), want[:2])
	})
	t.Run("next_page_after_tie", func(t *testing.T) {
		// The second row is one of the tied pair, so the cursor sits inside the tie.
		cursorAt, cursorID := times[want[1]], want[1]
		assertIDs(t, "next page", ids(list(t, &cursorAt, &cursorID, 10)), want[2:])
	})
	t.Run("aggregates", func(t *testing.T) {
		byID := map[uuid.UUID]store.AdminOrgRow{}
		for _, r := range list(t, nil, nil, 10) {
			byID[r.ID] = r
		}
		a, b, c := byID[orgA.ID], byID[orgB.ID], byID[orgC.ID]
		if a.Name != "AdminListOrgA" || a.SuspendedAt != nil {
			t.Errorf("org A = name %q, suspended at %v; want AdminListOrgA, not suspended", a.Name, a.SuspendedAt)
		}
		if c.SuspendedAt == nil || !c.SuspendedAt.Equal(suspendedAt) {
			t.Errorf("org C suspended at = %v, want %v", c.SuspendedAt, suspendedAt)
		}
		if a.MemberCount != 2 {
			t.Errorf("org A member count = %d, want 2", a.MemberCount)
		}
		if a.LastActivityAt == nil || !a.LastActivityAt.Equal(lastLogins[1]) {
			t.Errorf("org A last activity = %v, want %v", a.LastActivityAt, lastLogins[1])
		}
		if !a.CreatedAt.Equal(times[orgA.ID]) {
			t.Errorf("org A created at = %v, want %v", a.CreatedAt, times[orgA.ID])
		}
		if b.MemberCount != 0 || b.LastActivityAt != nil {
			t.Errorf("org B = %d members, last activity %v; want 0 and none", b.MemberCount, b.LastActivityAt)
		}
	})
	t.Run("cursor_needs_both_parts", func(t *testing.T) {
		cursorAt := times[want[1]]
		assertIDs(t, "time-only cursor", ids(list(t, &cursorAt, nil, 10)), want)
	})
}

func TestAdminListUsers(t *testing.T) {
	t.Parallel()
	tdb := testutil.NewTestDB(t)
	ctx := context.Background()

	u1 := tdb.MustCreateUser(t, ctx, "admin-list-user-1@example.com", "User One", "", 0)
	u2 := tdb.MustCreateUser(t, ctx, "admin-list-user-2@example.com", "User Two", "", 0)
	u3 := tdb.MustCreateUser(t, ctx, "admin-list-user-3@example.com", "User Three", "", 0)
	u4 := tdb.MustCreateUser(t, ctx, "admin-list-user-4@example.com", "User Four", "", 0)
	times := map[uuid.UUID]time.Time{
		u1.ID: adminListBase.Add(3 * time.Hour),
		u2.ID: adminListBase.Add(2 * time.Hour),
		u3.ID: adminListBase.Add(2 * time.Hour), // ties with u2
		u4.ID: adminListBase.Add(1 * time.Hour),
	}
	for id, at := range times {
		setRowTime(t, tdb, "users", "created_at", id, at)
	}

	// u1 belongs to two orgs, u2 to one.
	for i, user := range []uuid.UUID{u1.ID, u1.ID, u2.ID} {
		org := tdb.MustCreateOrg(t, ctx, fmt.Sprintf("AdminListUsersOrg%d", i))
		if err := tdb.CreateOrgMember(ctx, org.ID, user, "member"); err != nil {
			t.Fatalf("setup: CreateOrgMember: %v", err)
		}
	}
	lockedAt, disabledAt, lastLoginAt := adminListBase.Add(5*time.Hour), adminListBase.Add(6*time.Hour), adminListBase.Add(7*time.Hour)
	setRowTime(t, tdb, "users", "locked_at", u1.ID, lockedAt)
	setRowTime(t, tdb, "users", "disabled_at", u1.ID, disabledAt)
	setRowTime(t, tdb, "users", "last_login_at", u1.ID, lastLoginAt)
	if _, err := tdb.DB().ExecContext(ctx, "UPDATE users SET force_password_reset = true, is_site_admin = true WHERE id = $1", u1.ID); err != nil {
		t.Fatalf("setup: force password reset: %v", err)
	}
	// u2 has one flag and not the other, so a scan that swaps the two columns shows.
	if _, err := tdb.DB().ExecContext(ctx, "UPDATE users SET force_password_reset = true WHERE id = $1", u2.ID); err != nil {
		t.Fatalf("setup: force password reset for user 2: %v", err)
	}

	want := keysetOrder(
		keysetRow{times[u1.ID], u1.ID},
		keysetRow{times[u2.ID], u2.ID},
		keysetRow{times[u3.ID], u3.ID},
		keysetRow{times[u4.ID], u4.ID},
	)
	list := func(t *testing.T, afterTime *time.Time, afterID *uuid.UUID, limit int) []store.AdminUserRow {
		t.Helper()
		rows, err := tdb.AppStore.AdminListUsers(ctx, afterTime, afterID, limit)
		if err != nil {
			t.Fatalf("AdminListUsers: %v", err)
		}
		return rows
	}
	ids := func(rows []store.AdminUserRow) []uuid.UUID {
		out := make([]uuid.UUID, len(rows))
		for i, r := range rows {
			out[i] = r.ID
		}
		return out
	}

	t.Run("all_rows", func(t *testing.T) {
		assertIDs(t, "users", ids(list(t, nil, nil, 10)), want)
	})
	t.Run("first_page", func(t *testing.T) {
		assertIDs(t, "first page", ids(list(t, nil, nil, 2)), want[:2])
	})
	t.Run("next_page_after_tie", func(t *testing.T) {
		cursorAt, cursorID := times[want[1]], want[1]
		assertIDs(t, "next page", ids(list(t, &cursorAt, &cursorID, 10)), want[2:])
	})
	t.Run("fields", func(t *testing.T) {
		byID := map[uuid.UUID]store.AdminUserRow{}
		for _, r := range list(t, nil, nil, 10) {
			byID[r.ID] = r
		}
		one, two, four := byID[u1.ID], byID[u2.ID], byID[u4.ID]
		if two.IsSiteAdmin || !two.ForcePasswdReset || two.OrgCount != 1 {
			t.Errorf("user 2 = site admin %v, force reset %v, %d orgs; want false, true, 1", two.IsSiteAdmin, two.ForcePasswdReset, two.OrgCount)
		}
		if one.OrgCount != 2 {
			t.Errorf("user 1 org count = %d, want 2", one.OrgCount)
		}
		if one.Email != u1.Email || one.DisplayName != "User One" {
			t.Errorf("user 1 = %q %q, want %q %q", one.Email, one.DisplayName, u1.Email, "User One")
		}
		if one.LockedAt == nil || !one.LockedAt.Equal(lockedAt) {
			t.Errorf("user 1 locked at = %v, want %v", one.LockedAt, lockedAt)
		}
		if one.DisabledAt == nil || !one.DisabledAt.Equal(disabledAt) {
			t.Errorf("user 1 disabled at = %v, want %v", one.DisabledAt, disabledAt)
		}
		if one.LastLoginAt == nil || !one.LastLoginAt.Equal(lastLoginAt) {
			t.Errorf("user 1 last login = %v, want %v", one.LastLoginAt, lastLoginAt)
		}
		if !one.ForcePasswdReset || !one.IsSiteAdmin {
			t.Errorf("user 1 force password reset = %v, site admin = %v; want both true", one.ForcePasswdReset, one.IsSiteAdmin)
		}
		if four.OrgCount != 0 || four.LockedAt != nil || four.DisabledAt != nil || four.LastLoginAt != nil ||
			four.ForcePasswdReset || four.IsSiteAdmin {
			t.Errorf("user 4 = %+v, want no orgs, no times, no forced reset and not site admin", four)
		}
	})
	t.Run("cursor_needs_both_parts", func(t *testing.T) {
		cursorAt := times[want[1]]
		assertIDs(t, "time-only cursor", ids(list(t, &cursorAt, nil, 10)), want)
	})
}

func TestAdminListDeliveries(t *testing.T) {
	t.Parallel()
	tdb := testutil.NewTestDB(t)
	ctx := context.Background()

	org1 := tdb.MustCreateOrg(t, ctx, "AdminListDeliveriesOrg1")
	org2 := tdb.MustCreateOrg(t, ctx, "AdminListDeliveriesOrg2")
	rule1 := mustCreateAlertRule(t, tdb, ctx, org1.ID, "AdminListDeliveriesRule1")
	rule2 := mustCreateAlertRule(t, tdb, ctx, org1.ID, "AdminListDeliveriesRule2")
	rule3 := mustCreateAlertRule(t, tdb, ctx, org2.ID, "AdminListDeliveriesRule3")
	chan1, _ := mustCreateNotificationChannel(t, tdb, ctx, org1.ID, "AdminListDeliveriesChan1")
	chan2, _ := mustCreateNotificationChannel(t, tdb, ctx, org2.ID, "AdminListDeliveriesChan2")

	// One delivery per (rule, channel) pair: an open batch is per pair.
	payload := []byte(`{"cve_id":"CVE-2026-0001"}`)
	mustUpsertDelivery(t, tdb, ctx, org1.ID, rule1.ID, chan1, payload, 0)
	mustUpsertDelivery(t, tdb, ctx, org1.ID, rule2.ID, chan1, payload, 0)
	mustUpsertDelivery(t, tdb, ctx, org2.ID, rule3.ID, chan2, payload, 0)

	byRule := map[uuid.UUID]uuid.UUID{}
	rows, err := tdb.DB().QueryContext(ctx, "SELECT id, rule_id FROM notification_deliveries")
	if err != nil {
		t.Fatalf("setup: read deliveries: %v", err)
	}
	for rows.Next() {
		var id, ruleID uuid.UUID
		if err := rows.Scan(&id, &ruleID); err != nil {
			t.Fatalf("setup: scan delivery: %v", err)
		}
		byRule[ruleID] = id
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("setup: read deliveries: %v", err)
	}
	_ = rows.Close()
	if len(byRule) != 3 {
		t.Fatalf("setup: %d deliveries, want 3", len(byRule))
	}
	d1, d2, d3 := byRule[rule1.ID], byRule[rule2.ID], byRule[rule3.ID]
	times := map[uuid.UUID]time.Time{
		d1: adminListBase.Add(3 * time.Hour),
		d2: adminListBase.Add(2 * time.Hour),
		d3: adminListBase.Add(2 * time.Hour), // ties with d2, in the other org
	}
	for id, at := range times {
		setRowTime(t, tdb, "notification_deliveries", "created_at", id, at)
	}
	// The admin view reads last_error; last_error_for_org holds what the org sees.
	const lastError, lastErrorForOrg = "POST https://hooks.example.com/x: 500 Internal Server Error", "webhook returned 500"
	if _, err := tdb.DB().ExecContext(ctx,
		"UPDATE notification_deliveries SET status = 'failed', batch_open = false, last_error = $1, last_error_for_org = $2, attempt_count = 3 WHERE id = $3", lastError, lastErrorForOrg, d2); err != nil {
		t.Fatalf("setup: fail delivery: %v", err)
	}

	want := keysetOrder(keysetRow{times[d1], d1}, keysetRow{times[d2], d2}, keysetRow{times[d3], d3})
	list := func(t *testing.T, status string, afterTime *time.Time, afterID *uuid.UUID, limit int) []store.AdminDeliveryRow {
		t.Helper()
		rows, err := tdb.AppStore.AdminListDeliveries(ctx, status, afterTime, afterID, limit)
		if err != nil {
			t.Fatalf("AdminListDeliveries(%q): %v", status, err)
		}
		return rows
	}
	ids := func(rows []store.AdminDeliveryRow) []uuid.UUID {
		out := make([]uuid.UUID, len(rows))
		for i, r := range rows {
			out[i] = r.ID
		}
		return out
	}

	t.Run("all_orgs", func(t *testing.T) {
		got := list(t, "", nil, nil, 10)
		assertIDs(t, "deliveries", ids(got), want)
		for _, r := range got {
			if r.ID == d3 && r.OrgID != org2.ID {
				t.Errorf("delivery %s org = %s, want %s", r.ID, r.OrgID, org2.ID)
			}
		}
	})
	t.Run("status_filter", func(t *testing.T) {
		got := list(t, "failed", nil, nil, 10)
		assertIDs(t, "failed deliveries", ids(got), []uuid.UUID{d2})
		if len(got) == 1 && (got[0].Status != "failed" || got[0].LastError != lastError || got[0].AttemptCount != 3) {
			t.Errorf("failed delivery = status %q, last error %q, %d attempts; want failed, %q, 3", got[0].Status, got[0].LastError, got[0].AttemptCount, lastError)
		}
	})
	t.Run("status_filter_no_match", func(t *testing.T) {
		got := list(t, "cancelled", nil, nil, 10)
		if got == nil || len(got) != 0 {
			t.Errorf("cancelled deliveries = %#v, want an empty slice", got)
		}
	})
	t.Run("pagination", func(t *testing.T) {
		var all []uuid.UUID
		var afterTime *time.Time
		var afterID *uuid.UUID
		for page := 0; ; page++ {
			if page > len(want) {
				t.Fatalf("pagination did not end after %d pages", page)
			}
			got := list(t, "", afterTime, afterID, 1)
			if len(got) == 0 {
				break
			}
			if len(got) != 1 {
				t.Fatalf("page %d has %d rows, want at most the limit of 1", page, len(got))
			}
			all = append(all, got[0].ID)
			at, id := got[0].CreatedAt, got[0].ID
			afterTime, afterID = &at, &id
		}
		assertIDs(t, "pages", all, want)
	})
	t.Run("cursor_needs_both_parts", func(t *testing.T) {
		cursorAt := times[want[1]]
		assertIDs(t, "time-only cursor", ids(list(t, "", &cursorAt, nil, 10)), want)
	})
}

func TestAdminListAuditEntries(t *testing.T) {
	t.Parallel()
	tdb := testutil.NewTestDB(t)
	ctx := context.Background()

	org1 := tdb.MustCreateOrg(t, ctx, "AdminListAuditOrg1")
	org2 := tdb.MustCreateOrg(t, ctx, "AdminListAuditOrg2")
	actor1 := tdb.MustCreateUser(t, ctx, "admin-list-audit-1@example.com", "Actor One", "", 0)
	actor2 := tdb.MustCreateUser(t, ctx, "admin-list-audit-2@example.com", "Actor Two", "", 0)

	type entry struct {
		org        uuid.UUID
		actor      uuid.UUID
		entityType string
		action     string
		at         time.Time
	}
	entries := map[string]entry{ // keyed by entity ID
		"e1": {org1.ID, actor1.ID, "alert_rule", "create", adminListBase.Add(5 * time.Hour)},
		"e2": {org1.ID, actor2.ID, "alert_rule", "update", adminListBase.Add(4 * time.Hour)},
		"e3": {org1.ID, actor1.ID, "notification_channel", "delete", adminListBase.Add(3 * time.Hour)},
		"e4": {org2.ID, actor2.ID, "notification_channel", "create", adminListBase.Add(3 * time.Hour)}, // ties with e3
		"e5": {org2.ID, actor1.ID, "watchlist", "update", adminListBase.Add(1 * time.Hour)},
	}
	newState := json.RawMessage(`{"name":"after"}`)
	for entityID, e := range entries {
		actor := e.actor
		if err := tdb.InsertAuditEntry(ctx, store.AuditEntry{
			OrgID: e.org, ActorID: &actor, ActorEmail: entityID + "@example.com",
			Action: e.action, EntityType: e.entityType, EntityID: entityID, EntityName: "name-" + entityID,
			Success: true, NewState: newState,
		}); err != nil {
			t.Fatalf("setup: InsertAuditEntry %s: %v", entityID, err)
		}
	}
	idOf := map[string]uuid.UUID{}
	for entityID, e := range entries {
		var id uuid.UUID
		if err := tdb.DB().QueryRowContext(ctx, "SELECT id FROM audit_log WHERE entity_id = $1", entityID).Scan(&id); err != nil {
			t.Fatalf("setup: read audit id %s: %v", entityID, err)
		}
		idOf[entityID] = id
		setRowTime(t, tdb, "audit_log", "created_at", id, e.at)
	}
	// order returns the IDs of the named entries in created_at DESC, id DESC order.
	order := func(entityIDs ...string) []uuid.UUID {
		rows := make([]keysetRow, len(entityIDs))
		for i, e := range entityIDs {
			rows[i] = keysetRow{entries[e].at, idOf[e]}
		}
		return keysetOrder(rows...)
	}
	list := func(t *testing.T, p store.AdminAuditListParams) []store.AuditRow {
		t.Helper()
		if p.PageSize == 0 {
			p.PageSize = 10
		}
		rows, err := tdb.AppStore.AdminListAuditEntries(ctx, p)
		if err != nil {
			t.Fatalf("AdminListAuditEntries(%+v): %v", p, err)
		}
		return rows
	}
	ids := func(rows []store.AuditRow) []uuid.UUID {
		out := make([]uuid.UUID, len(rows))
		for i, r := range rows {
			out[i] = r.ID
		}
		return out
	}
	all := order("e1", "e2", "e3", "e4", "e5")

	for _, tc := range []struct {
		name   string
		params store.AdminAuditListParams
		want   []uuid.UUID
	}{
		{"no_filters", store.AdminAuditListParams{}, all},
		{"org_filter", store.AdminAuditListParams{OrgID: &org2.ID}, order("e4", "e5")},
		{"entity_type_filter", store.AdminAuditListParams{EntityType: "notification_channel"}, order("e3", "e4")},
		{"action_filter", store.AdminAuditListParams{Action: "update"}, order("e2", "e5")},
		{"actor_filter", store.AdminAuditListParams{ActorID: &actor1.ID}, order("e1", "e3", "e5")},
		{"combined_filters", store.AdminAuditListParams{OrgID: &org1.ID, Action: "create"}, order("e1")},
		{"page_size", store.AdminAuditListParams{PageSize: 2}, all[:2]},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertIDs(t, tc.name, ids(list(t, tc.params)), tc.want)
		})
	}
	t.Run("cursor_after_tie", func(t *testing.T) {
		// all[2] is one of the tied pair e3 and e4.
		var cursorAt time.Time
		for e, id := range idOf {
			if id == all[2] {
				cursorAt = entries[e].at
			}
		}
		cursorID := all[2]
		assertIDs(t, "after cursor", ids(list(t, store.AdminAuditListParams{CursorCreatedAt: &cursorAt, CursorID: &cursorID})), all[3:])
	})
	t.Run("filtered_pages", func(t *testing.T) {
		// Paging one row at a time through org 1's entries crosses the e3/e4 tie,
		// where e4 belongs to org 2: the filter must hold on every page.
		var got []uuid.UUID
		p := store.AdminAuditListParams{OrgID: &org1.ID, PageSize: 1}
		for page := 0; ; page++ {
			if page > len(entries) {
				t.Fatalf("pagination did not end after %d pages", page)
			}
			rows := list(t, p)
			if len(rows) == 0 {
				break
			}
			if len(rows) != 1 {
				t.Fatalf("page %d has %d rows, want at most the page size of 1", page, len(rows))
			}
			got = append(got, rows[0].ID)
			at, id := rows[0].CreatedAt, rows[0].ID
			p.CursorCreatedAt, p.CursorID = &at, &id
		}
		assertIDs(t, "org 1 pages", got, order("e1", "e2", "e3"))
	})
	t.Run("fields", func(t *testing.T) {
		rows := list(t, store.AdminAuditListParams{OrgID: &org1.ID, Action: "create"})
		if len(rows) != 1 {
			t.Fatalf("got %d rows, want 1", len(rows))
		}
		r := rows[0]
		if r.OrgID != org1.ID || r.ActorID == nil || *r.ActorID != actor1.ID || r.ActorEmail != "e1@example.com" ||
			r.EntityType != "alert_rule" || r.EntityID != "e1" || r.EntityName != "name-e1" || !r.Success ||
			!r.CreatedAt.Equal(entries["e1"].at) {
			t.Errorf("row = %+v, want entry e1 as inserted", r)
		}
		// jsonb normalizes spacing, so compare decoded values.
		var gotNew, wantNew map[string]any
		if err := json.Unmarshal(r.NewState, &gotNew); err != nil {
			t.Fatalf("decode new state %s: %v", r.NewState, err)
		}
		if err := json.Unmarshal(newState, &wantNew); err != nil {
			t.Fatalf("decode expected new state: %v", err)
		}
		if !reflect.DeepEqual(gotNew, wantNew) || r.OldState != nil {
			t.Errorf("states = old %s, new %s; want none and %s", r.OldState, r.NewState, newState)
		}
	})
}
