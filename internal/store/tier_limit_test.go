// ABOUTME: Tests for creating an org's resources within a tier's limit at the store.
// ABOUTME: The limit counts live resources of the one org, and a negative limit does not apply.
package store_test

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
)

func TestCreateWithinLimit(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	inviter := db.MustCreateUser(t, ctx, "inviter@example.com", "Inviter", "", 0)

	watchlist := func(orgID uuid.UUID, limit int, name string) (uuid.UUID, error) {
		w, err := db.AppStore.CreateWatchlistWithinLimit(ctx, orgID, limit, uuid.NullUUID{}, name, sql.NullString{})
		if err != nil {
			return uuid.Nil, err
		}
		return w.ID, nil
	}
	rule := func(orgID uuid.UUID, limit int, name string) (uuid.UUID, error) {
		r, err := db.AppStore.CreateAlertRuleWithinLimit(ctx, orgID, limit, store.CreateAlertRuleParams{
			Name: name, Logic: "and", Conditions: []byte(`[]`), Status: "draft",
		})
		if err != nil {
			return uuid.Nil, err
		}
		return r.ID, nil
	}
	invitation := func(orgID uuid.UUID, limit int, name string) (uuid.UUID, error) {
		inv, err := db.AppStore.InviteToOrg(ctx, orgID, limit, name+"@example.com", "member", uuid.NewString(), inviter.ID, time.Now().Add(time.Hour), nil)
		if err != nil {
			return uuid.Nil, err
		}
		return inv.ID, nil
	}
	for _, tc := range []struct {
		name   string
		create func(orgID uuid.UUID, limit int, name string) (uuid.UUID, error)
		remove func(orgID, id uuid.UUID) error
	}{
		{"watchlist", watchlist, func(orgID, id uuid.UUID) error { return db.AppStore.DeleteWatchlist(ctx, orgID, id) }},
		{"alert rule", rule, func(orgID, id uuid.UUID) error { return db.AppStore.SoftDeleteAlertRule(ctx, orgID, id) }},
		{"invitation", invitation, func(orgID, id uuid.UUID) error {
			_, err := db.AppStore.CancelInvitation(ctx, orgID, id)
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			org, other := db.MustCreateOrg(t, ctx, tc.name), db.MustCreateOrg(t, ctx, tc.name+" other")
			if _, err := tc.create(other.ID, 1, "other org"); err != nil {
				t.Fatalf("create in the other org: %v", err)
			}
			first, err := tc.create(org.ID, 1, "first")
			if err != nil {
				t.Fatalf("create below the limit: %v", err)
			}
			if _, err := tc.create(org.ID, 1, "second"); !errors.Is(err, store.ErrTierLimit) {
				t.Errorf("create at the limit = %v, want ErrTierLimit", err)
			}
			if _, err := tc.create(org.ID, -1, "unlimited"); err != nil {
				t.Errorf("create without a limit: %v", err)
			}
			if err := tc.remove(org.ID, first); err != nil {
				t.Fatalf("remove: %v", err)
			}
			if _, err := tc.create(org.ID, 2, "after a removal"); err != nil {
				t.Errorf("create after a removal: %v", err)
			}
		})
	}
}
