// ABOUTME: Store methods for notification channel CRUD and secret rotation.
// ABOUTME: Signing secrets are stored encrypted, as given; only the delivery and channel-test reads return them.
package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/google/uuid"

	generated "github.com/scarson/cvert-ops/internal/store/generated"
)

// NotificationChannelRow is the notification channel record returned by store methods
// that do not include secrets.
type NotificationChannelRow = generated.GetNotificationChannelRow

// NotificationChannelForDeliveryRow is the notification channel record returned by
// GetNotificationChannelForDelivery — includes the encrypted signing secrets for the delivery worker.
type NotificationChannelForDeliveryRow = generated.GetNotificationChannelForDeliveryRow

// ActiveChannelBindings names the active alert rules and active reports a channel is
// bound to, each in name order. While there is one, the channel cannot be deleted.
type ActiveChannelBindings struct {
	RuleNames   []string
	ReportNames []string
}

// NotificationChannelStore defines the DB operations for notification channel management.
type NotificationChannelStore interface {
	CreateNotificationChannel(ctx context.Context, orgID, id uuid.UUID, name, chanType string, config json.RawMessage, secretEnc []byte) (*generated.CreateNotificationChannelRow, error)
	GetNotificationChannel(ctx context.Context, orgID, id uuid.UUID) (*NotificationChannelRow, error)
	GetNotificationChannelForDelivery(ctx context.Context, id uuid.UUID) (*NotificationChannelForDeliveryRow, error)
	GetNotificationChannelWithSecrets(ctx context.Context, orgID, id uuid.UUID) (*NotificationChannelForDeliveryRow, error)
	ListNotificationChannels(ctx context.Context, orgID uuid.UUID) ([]generated.ListNotificationChannelsRow, error)
	UpdateNotificationChannel(ctx context.Context, orgID, id uuid.UUID, edit func(channel *NotificationChannelRow) error) (before, after *NotificationChannelRow, err error)
	SoftDeleteNotificationChannel(ctx context.Context, orgID, id uuid.UUID) error
	RotateSigningSecret(ctx context.Context, orgID, id uuid.UUID, newSecretEnc []byte) (bool, error)
	ClearSecondarySecret(ctx context.Context, orgID, id uuid.UUID) (bool, error)
	GetActiveChannelBindings(ctx context.Context, orgID, id uuid.UUID) (ActiveChannelBindings, error)
}

// CreateNotificationChannel inserts a channel with the given ID. secretEnc is the
// channel's encrypted signing secret, stored as given; it is nil for non-webhook
// types. The caller supplies the ID because the ciphertext is bound to it.
func (s *Store) CreateNotificationChannel(ctx context.Context, orgID, id uuid.UUID, name, chanType string, config json.RawMessage, secretEnc []byte) (*generated.CreateNotificationChannelRow, error) {
	var row generated.CreateNotificationChannelRow
	err := s.withOrgTx(ctx, orgID, func(q *generated.Queries) error {
		var err error
		row, err = q.CreateNotificationChannel(ctx, generated.CreateNotificationChannelParams{
			ID:               id,
			OrgID:            orgID,
			Name:             name,
			Type:             chanType,
			Config:           config,
			SigningSecretEnc: secretEnc,
		})
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("create notification channel: %w", err)
	}
	return &row, nil
}

// GetNotificationChannel returns the channel with the given id within orgID,
// or (nil, nil) if not found or soft-deleted. Signing secrets are not included.
func (s *Store) GetNotificationChannel(ctx context.Context, orgID, id uuid.UUID) (*NotificationChannelRow, error) {
	var result *NotificationChannelRow
	err := s.withOrgTx(ctx, orgID, func(q *generated.Queries) error {
		row, err := q.GetNotificationChannel(ctx, generated.GetNotificationChannelParams{
			ID:    id,
			OrgID: orgID,
		})
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("get notification channel: %w", err)
		}
		result = &row
		return nil
	})
	return result, err
}

// GetNotificationChannelForDelivery returns the channel with secrets for the delivery worker.
// Uses bypass RLS — caller must be the delivery worker, not an HTTP handler.
// Returns (nil, nil) if not found or soft-deleted.
func (s *Store) GetNotificationChannelForDelivery(ctx context.Context, id uuid.UUID) (*NotificationChannelForDeliveryRow, error) {
	var result *NotificationChannelForDeliveryRow
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		row, err := q.GetNotificationChannelForDelivery(ctx, id)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("get notification channel for delivery: %w", err)
		}
		result = &row
		return nil
	})
	return result, err
}

// GetNotificationChannelWithSecrets returns the channel with its encrypted signing
// secrets if it belongs to orgID, for the channel test endpoint. It runs in the
// org's transaction, so RLS applies. Returns (nil, nil) if not found, soft-deleted
// or in another org.
func (s *Store) GetNotificationChannelWithSecrets(ctx context.Context, orgID, id uuid.UUID) (*NotificationChannelForDeliveryRow, error) {
	var result *NotificationChannelForDeliveryRow
	err := s.withOrgTx(ctx, orgID, func(q *generated.Queries) error {
		row, err := q.GetNotificationChannelWithSecrets(ctx, generated.GetNotificationChannelWithSecretsParams{
			ID:    id,
			OrgID: orgID,
		})
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("get notification channel with secrets: %w", err)
		}
		// Both queries select the same columns, so the row types convert.
		delivery := NotificationChannelForDeliveryRow(row)
		result = &delivery
		return nil
	})
	return result, err
}

// ListNotificationChannels returns all non-deleted channels for an org, ordered by
// created_at DESC, id DESC.
func (s *Store) ListNotificationChannels(ctx context.Context, orgID uuid.UUID) ([]generated.ListNotificationChannelsRow, error) {
	var result []generated.ListNotificationChannelsRow
	err := s.withOrgTx(ctx, orgID, func(q *generated.Queries) error {
		var err error
		result, err = q.ListNotificationChannels(ctx, orgID)
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("list notification channels: %w", err)
	}
	return result, nil
}

// UpdateNotificationChannel applies edit to the name and config of a notification channel and
// returns the channel as it was before and after, or (nil, nil, nil) if it is not found or
// soft-deleted. See editRow.
func (s *Store) UpdateNotificationChannel(ctx context.Context, orgID, id uuid.UUID, edit func(channel *NotificationChannelRow) error) (before, after *NotificationChannelRow, err error) {
	return editRow(ctx, s, orgID, "notification channel",
		func(q *generated.Queries) (NotificationChannelRow, error) {
			row, err := q.GetNotificationChannelForUpdate(ctx, generated.GetNotificationChannelForUpdateParams{ID: id, OrgID: orgID})
			return NotificationChannelRow(row), err
		},
		edit,
		func(q *generated.Queries, channel *NotificationChannelRow) (NotificationChannelRow, error) {
			row, err := q.UpdateNotificationChannel(ctx, generated.UpdateNotificationChannelParams{
				ID:     id,
				OrgID:  orgID,
				Name:   channel.Name,
				Config: channel.Config,
			})
			return NotificationChannelRow(row), err
		})
}

// SoftDeleteNotificationChannel soft-deletes a channel by setting deleted_at.
func (s *Store) SoftDeleteNotificationChannel(ctx context.Context, orgID, id uuid.UUID) error {
	return s.withOrgTx(ctx, orgID, func(q *generated.Queries) error {
		if err := q.SoftDeleteNotificationChannel(ctx, generated.SoftDeleteNotificationChannelParams{
			ID:    id,
			OrgID: orgID,
		}); err != nil {
			return fmt.Errorf("soft delete notification channel: %w", err)
		}
		return nil
	})
}

// RotateSigningSecret moves the current encrypted secret to the secondary slot and
// stores newSecretEnc as primary, in one UPDATE. It reports false if no live
// channel with that ID exists in the org.
func (s *Store) RotateSigningSecret(ctx context.Context, orgID, id uuid.UUID, newSecretEnc []byte) (bool, error) {
	var updated int64
	err := s.withOrgTx(ctx, orgID, func(q *generated.Queries) error {
		var err error
		updated, err = q.RotateSigningSecret(ctx, generated.RotateSigningSecretParams{
			ID:               id,
			OrgID:            orgID,
			SigningSecretEnc: newSecretEnc,
		})
		return err
	})
	if err != nil {
		return false, fmt.Errorf("rotate signing secret: %w", err)
	}
	return updated > 0, nil
}

// ClearSecondarySecret removes the encrypted secondary signing secret after the grace period.
// It reports false if no live channel with that ID in the org has one.
func (s *Store) ClearSecondarySecret(ctx context.Context, orgID, id uuid.UUID) (bool, error) {
	var changed int64
	err := s.withOrgTx(ctx, orgID, func(q *generated.Queries) error {
		var err error
		changed, err = q.ClearSecondarySecret(ctx, generated.ClearSecondarySecretParams{
			ID:    id,
			OrgID: orgID,
		})
		return err
	})
	if err != nil {
		return false, fmt.Errorf("clear secondary secret: %w", err)
	}
	return changed > 0, nil
}

// GetActiveChannelBindings returns the names of the org's active alert rules and active
// reports bound to the channel. It is the pre-flight check before soft-deleting a channel.
func (s *Store) GetActiveChannelBindings(ctx context.Context, orgID, id uuid.UUID) (ActiveChannelBindings, error) {
	var rows []generated.ListActiveChannelBindingsRow
	err := s.withOrgTx(ctx, orgID, func(q *generated.Queries) error {
		var err error
		rows, err = q.ListActiveChannelBindings(ctx, generated.ListActiveChannelBindingsParams{
			ChannelID: id,
			OrgID:     orgID,
		})
		return err
	})
	if err != nil {
		return ActiveChannelBindings{}, fmt.Errorf("list active channel bindings: %w", err)
	}
	var bindings ActiveChannelBindings
	for _, row := range rows {
		if row.Kind == "rule" {
			bindings.RuleNames = append(bindings.RuleNames, row.Name)
		} else {
			bindings.ReportNames = append(bindings.ReportNames, row.Name)
		}
	}
	return bindings, nil
}
