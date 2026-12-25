// ABOUTME: Tests of the locked edits behind the PATCH routes: which rows they reach and what they hold up.
// ABOUTME: A write that must not wait for an edit runs from inside the edit callback, under the row lock.
package store_test

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/store"
	generated "github.com/scarson/cvert-ops/internal/store/generated"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// Recording an alert event, creating a rule and adding a group member take locks of their
// own and then a foreign key's lock on a row an edit may hold. They do not wait for the
// edit, so an edit cannot be part of a deadlock with them.
func TestEdit_DoesNotBlockWritersThatReferToTheRow(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	org := db.MustCreateOrg(t, ctx, "Edited")
	rule := db.MustCreateAlertRule(t, ctx, org.ID, "edited rule")
	group := db.MustCreateGroup(t, ctx, org.ID, "edited group", "")
	user := db.MustCreateUser(t, ctx, "grouped@example.com", "Grouped", "", 0)
	db.MustCreateOrgMember(t, ctx, org.ID, user.ID, "member")
	channelID, _ := mustCreateNotificationChannel(t, db, ctx, org.ID, "edited channel")

	recordEvent := func(ctx context.Context) error {
		_, _, err := db.AppStore.RecordAlertEvent(ctx, org.ID, rule.ID, "CVE-2026-0001", "hash", testutil.FirePayload("CVE-2026-0001"), nil)
		return err
	}
	bindChannel := func(ctx context.Context) error {
		_, err := db.AppStore.BindChannelToRule(ctx, rule.ID, channelID, org.ID)
		return err
	}
	for _, tc := range []struct {
		name  string
		edit  func(write func()) error
		write func(ctx context.Context) error
	}{
		{"alert event during a rule edit", func(write func()) error {
			_, _, err := db.AppStore.UpdateAlertRule(ctx, org.ID, rule.ID, func(*store.AlertRuleRow) error { write(); return nil })
			return err
		}, recordEvent},
		{"channel binding during a channel edit", func(write func()) error {
			_, _, err := db.AppStore.UpdateNotificationChannel(ctx, org.ID, channelID, func(*store.NotificationChannelRow) error { write(); return nil })
			return err
		}, bindChannel},
		{"group member during a group edit", func(write func()) error {
			_, _, err := db.AppStore.UpdateGroup(ctx, org.ID, group.ID, func(*generated.Group) error { write(); return nil })
			return err
		}, func(ctx context.Context) error {
			_, _, err := db.AppStore.AddGroupMember(ctx, org.ID, group.ID, user.ID)
			return err
		}},
		{"rule within the tier's limit during an org edit", func(write func()) error {
			_, _, err := db.AppStore.UpdateOrg(ctx, org.ID, func(*generated.Organization) error { write(); return nil })
			return err
		}, func(ctx context.Context) error {
			_, err := db.AppStore.CreateAlertRuleWithinLimit(ctx, org.ID, 5, store.CreateAlertRuleParams{ //nolint:exhaustruct // test: the other fields have no value
				Name: "created during an edit", Logic: "and", Conditions: []byte(`[]`), Status: "draft",
			})
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.edit(func() {
				// Only a write that waits for the edit reaches the deadline.
				writeCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
				defer cancel()
				if err := tc.write(writeCtx); err != nil {
					t.Errorf("write during the edit: %v", err)
				}
			})
			if err != nil {
				t.Errorf("edit: %v", err)
			}
		})
	}
}

// An edit finds no row under another org, by the statement alone: the superuser store is
// not subject to row-level security.
func TestEdit_RowOfAnotherOrg(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	org, other := db.MustCreateOrg(t, ctx, "Owner"), db.MustCreateOrg(t, ctx, "Other")
	user := db.MustCreateUser(t, ctx, "searcher@example.com", "Searcher", "", 0)
	rule := db.MustCreateAlertRule(t, ctx, org.ID, "rule")
	group := db.MustCreateGroup(t, ctx, org.ID, "group", "")
	channelID, _ := mustCreateNotificationChannel(t, db, ctx, org.ID, "channel")
	watchlist, err := db.CreateWatchlist(ctx, org.ID, uuid.NullUUID{}, "watchlist", sql.NullString{})
	if err != nil {
		t.Fatalf("CreateWatchlist: %v", err)
	}
	search, err := db.CreateSavedSearch(ctx, org.ID, store.CreateSavedSearchParams{ //nolint:exhaustruct // test: the other fields have no value
		UserID: uuid.NullUUID{UUID: user.ID, Valid: true}, Name: "search", QueryJSON: []byte(`{}`),
	})
	if err != nil {
		t.Fatalf("CreateSavedSearch: %v", err)
	}

	edited := func(name string, found bool, err error) {
		t.Helper()
		if err != nil || found {
			t.Errorf("edit of another org's %s = (found %v, %v), want no row", name, found, err)
		}
	}
	_, r, err := db.UpdateAlertRule(ctx, other.ID, rule.ID, func(*store.AlertRuleRow) error { t.Error("edit called"); return nil })
	edited("alert rule", r != nil, err)
	_, g, err := db.UpdateGroup(ctx, other.ID, group.ID, func(*generated.Group) error { t.Error("edit called"); return nil })
	edited("group", g != nil, err)
	_, c, err := db.UpdateNotificationChannel(ctx, other.ID, channelID, func(*store.NotificationChannelRow) error { t.Error("edit called"); return nil })
	edited("channel", c != nil, err)
	_, w, err := db.UpdateWatchlist(ctx, other.ID, watchlist.ID, func(*store.WatchlistRow) error { t.Error("edit called"); return nil })
	edited("watchlist", w != nil, err)
	_, s, err := db.UpdateSavedSearch(ctx, other.ID, search.ID, func(*store.SavedSearchRow) error { t.Error("edit called"); return nil })
	edited("saved search", s != nil, err)
}
