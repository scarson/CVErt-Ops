// ABOUTME: Store methods for alert rule ↔ notification channel M:M bindings.
// ABOUTME: Hard-delete join table; no soft-delete.
package store

import (
	"context"
	"fmt"

	"github.com/google/uuid"

	generated "github.com/scarson/cvert-ops/internal/store/generated"
)

// AlertRuleChannelStore defines the DB operations for the alert rule ↔ channel join table.
type AlertRuleChannelStore interface {
	BindChannelToRule(ctx context.Context, ruleID, channelID, orgID uuid.UUID) (bool, error)
	UnbindChannelFromRule(ctx context.Context, ruleID, channelID, orgID uuid.UUID) (bool, error)
	ListChannelsForRule(ctx context.Context, ruleID, orgID uuid.UUID) ([]generated.ListChannelsForRuleRow, error)
	ChannelRuleBindingExists(ctx context.Context, ruleID, channelID, orgID uuid.UUID) (bool, error)
}

// BindChannelToRule adds a channel to an alert rule. Idempotent: it reports false, and
// changes nothing, if the channel was already bound.
func (s *Store) BindChannelToRule(ctx context.Context, ruleID, channelID, orgID uuid.UUID) (bool, error) {
	var changed int64
	err := s.withOrgTx(ctx, orgID, func(q *generated.Queries) error {
		var err error
		changed, err = q.BindChannelToRule(ctx, generated.BindChannelToRuleParams{
			RuleID:    ruleID,
			ChannelID: channelID,
			OrgID:     orgID,
		})
		return err
	})
	if err != nil {
		return false, fmt.Errorf("bind channel to rule: %w", err)
	}
	return changed > 0, nil
}

// UnbindChannelFromRule removes a channel from an alert rule. It reports false if the
// binding does not exist.
func (s *Store) UnbindChannelFromRule(ctx context.Context, ruleID, channelID, orgID uuid.UUID) (bool, error) {
	var changed int64
	err := s.withOrgTx(ctx, orgID, func(q *generated.Queries) error {
		var err error
		changed, err = q.UnbindChannelFromRule(ctx, generated.UnbindChannelFromRuleParams{
			RuleID:    ruleID,
			ChannelID: channelID,
			OrgID:     orgID,
		})
		return err
	})
	if err != nil {
		return false, fmt.Errorf("unbind channel from rule: %w", err)
	}
	return changed > 0, nil
}

// ListChannelsForRule returns all non-deleted notification channels of the rule's org
// bound to the rule, ordered by binding creation time ascending.
func (s *Store) ListChannelsForRule(ctx context.Context, ruleID, orgID uuid.UUID) ([]generated.ListChannelsForRuleRow, error) {
	var result []generated.ListChannelsForRuleRow
	err := s.withOrgTx(ctx, orgID, func(q *generated.Queries) error {
		var err error
		result, err = q.ListChannelsForRule(ctx, generated.ListChannelsForRuleParams{
			RuleID: ruleID,
			OrgID:  orgID,
		})
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("list channels for rule: %w", err)
	}
	return result, nil
}

// ChannelRuleBindingExists returns true if the given channel is bound to the given rule
// within the org.
func (s *Store) ChannelRuleBindingExists(ctx context.Context, ruleID, channelID, orgID uuid.UUID) (bool, error) {
	var result bool
	err := s.withOrgTx(ctx, orgID, func(q *generated.Queries) error {
		var err error
		result, err = q.ChannelRuleBindingExists(ctx, generated.ChannelRuleBindingExistsParams{
			RuleID:    ruleID,
			ChannelID: channelID,
			OrgID:     orgID,
		})
		return err
	})
	if err != nil {
		return false, fmt.Errorf("channel rule binding exists: %w", err)
	}
	return result, nil
}
