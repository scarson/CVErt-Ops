// ABOUTME: Store methods for alert rule, run, and event management.
// ABOUTME: Org-scoped methods use withOrgTx; cross-org worker methods use withBypassTx.
package store

import (
	"bytes"
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	sq "github.com/Masterminds/squirrel"
	"github.com/google/uuid"
	"github.com/lib/pq"
	"github.com/sqlc-dev/pqtype"

	"github.com/scarson/cvert-ops/internal/alert/dsl"
	"github.com/scarson/cvert-ops/internal/dbutil"
	generated "github.com/scarson/cvert-ops/internal/store/generated"
)

// AlertRuleRow is the alert rule record returned by store methods.
type AlertRuleRow = generated.AlertRule

// AlertRuleDSLVersion is the DSL version CreateAlertRule stores on a rule. A rule that
// is compiled without being saved, such as an unsaved rule's dry-run, uses it too.
const AlertRuleDSLVersion = 1

const (
	// ActivationQueue is the job queue of the activation scans of alert rules.
	ActivationQueue = "alert_activation"
	// ActivationLockKeyPrefix starts the lock_key of a rule's activation job; the rule ID
	// follows it. The lock key allows one pending or running job per rule.
	ActivationLockKeyPrefix = "activation:"

	activationJobPriority = 10
	activationMaxAttempts = 3
)

// ActivationLockKey returns the job_queue lock_key of the activation job for ruleID.
func ActivationLockKey(ruleID uuid.UUID) string {
	return ActivationLockKeyPrefix + ruleID.String()
}

// CreateAlertRuleParams holds the fields for creating an alert rule.
type CreateAlertRuleParams struct {
	Name             string
	Logic            string
	Conditions       json.RawMessage
	WatchlistIds     []uuid.UUID
	HasEpssCondition bool
	IsEpssOnly       bool
	Status           string
}

// ListAlertEventsParams holds optional filters for listing alert events.
type ListAlertEventsParams struct {
	RuleID         *uuid.UUID
	CveID          *string
	LastMatchState *bool
	Since          *time.Time
	AfterTime      *time.Time
	AfterID        *uuid.UUID
	Limit          int
	// ExpandCVE adds each event's CVE fields (AlertEventListRow.CVE) in the same query.
	ExpandCVE bool
	// ExpandRule adds each event's rule name and matching watchlist items (AlertEventListRow.Rule).
	ExpandRule bool
	// Ascending lists in feed order, feed_seq ascending, starting after AfterSeq when it
	// is set. Positions become visible in position order (see LockAlertEventFeed), so a
	// poller that resumes from the last row's FeedSeq misses no event. Each event has one
	// row, which every change moves to a new position: the poller reads each event's
	// current state, and changes made between two polls arrive as one row.
	// AfterTime and AfterID are ignored.
	Ascending bool
	AfterSeq  *int64
}

// AlertEventListRow is an alert event with the context ListAlertEvents was asked to expand.
type AlertEventListRow struct {
	generated.AlertEvent
	// CVE is set when ExpandCVE was asked for and the CVE is in the corpus.
	CVE *AlertEventCVE
	// Rule is set when ExpandRule was asked for.
	Rule *AlertEventRule
}

// AlertEventCVE is the CVE context of an alert event, read when the list is.
type AlertEventCVE struct {
	Status      *string
	Severity    *string // the severity stored for the CVE
	CVSSv3Score *float64
	CVSSv4Score *float64
	InCISAKEV   bool
	EPSSScore   *float64
}

// AlertEventRule is the rule context of an alert event.
type AlertEventRule struct {
	Name    string
	Deleted bool
	// WatchlistMatches are the live items of the rule's watchlists that match the
	// event's CVE now, by the same conditions rule evaluation uses. Empty for a rule
	// with no watchlists.
	WatchlistMatches []AlertEventWatchlistMatch
}

// AlertEventWatchlistMatch is one watchlist item that matches an alert event's CVE.
// The fields set depend on ItemType: CveID for cve, Ecosystem and PackageName
// (and Namespace when given) for package, CPE for cpe.
type AlertEventWatchlistMatch struct {
	WatchlistID uuid.UUID `json:"watchlist_id"`
	ItemID      uuid.UUID `json:"item_id"`
	ItemType    string    `json:"item_type"`
	CveID       *string   `json:"cve_id"`
	Ecosystem   *string   `json:"ecosystem"`
	PackageName *string   `json:"package_name"`
	Namespace   *string   `json:"namespace"`
	CPE         *string   `json:"cpe"`
	CreatedAt   time.Time `json:"created_at"` // when the item was added

	// For a package item with a version: the version, the version check's verdict for the CVE
	// (check.VerdictAffected or check.VerdictCannotEvaluate) and, for the latter, its reason.
	Version *string `json:"-"`
	Verdict *string `json:"-"`
	Reason  *string `json:"-"`
}

// AlertRuleStore defines the DB operations for alert rule, run, and event management.
type AlertRuleStore interface {
	CreateAlertRule(ctx context.Context, orgID uuid.UUID, p CreateAlertRuleParams) (*AlertRuleRow, error)
	CreateAlertRuleWithinLimit(ctx context.Context, orgID uuid.UUID, limit int, p CreateAlertRuleParams) (*AlertRuleRow, error)
	GetAlertRule(ctx context.Context, orgID, id uuid.UUID) (*AlertRuleRow, error)
	UpdateAlertRule(ctx context.Context, orgID, id uuid.UUID, edit func(rule *AlertRuleRow) error) (before, after *AlertRuleRow, err error)
	SoftDeleteAlertRule(ctx context.Context, orgID, id uuid.UUID) error
	SetAlertRuleStatus(ctx context.Context, orgID, id uuid.UUID, status string) error
	SetAlertRuleStatusIfUnchanged(ctx context.Context, read *AlertRuleRow, status string) (bool, error)
	ListAlertRules(ctx context.Context, orgID uuid.UUID, status *string, afterTime *time.Time, afterID *uuid.UUID, limit int) ([]AlertRuleRow, error)
	InsertAlertRuleRun(ctx context.Context, ruleID, orgID uuid.UUID, path string) (*generated.AlertRuleRun, error)
	UpdateAlertRuleRun(ctx context.Context, id uuid.UUID, status string, candidatesEvaluated, matchesFound int32, errorMsg *string) error
	RecordAlertEvent(ctx context.Context, orgID, ruleID uuid.UUID, cveID, materialHash string, payload json.RawMessage, recheck *AlertRecheck) (uuid.UUID, bool, error)
	RecordActivationAlertEvents(ctx context.Context, orgID, ruleID uuid.UUID, matches []AlertEventMatch) (int64, error)
	RecordSuspendedOrgAlertEvents(ctx context.Context, orgID, ruleID uuid.UUID, matches []AlertEventMatch, recheck *AlertRecheck) (int64, bool, error)
	GetOpenAlertEvents(ctx context.Context, ruleID, orgID uuid.UUID, cveIDs []string) ([]AlertEventMatch, error)
	ResolveAlertEvent(ctx context.Context, ruleID, orgID uuid.UUID, cveID string, delivery *ResolutionDelivery, recheck *AlertRecheck) (bool, error)
	ListAlertEvents(ctx context.Context, orgID uuid.UUID, p ListAlertEventsParams) ([]AlertEventListRow, error)
	ListActiveRulesForEvaluation(ctx context.Context) ([]ActiveRuleRow, error)
	ListActiveRulesForEPSS(ctx context.Context) ([]ActiveRuleRow, error)
}

// ActiveRuleRow is an active rule listed for evaluation, with whether a site admin had
// suspended its org when the rules were listed. The evaluator uses OrgSuspended only to
// choose how to record the rule's matches; the transaction that writes each event reads
// the org's suspension again and decides the event's suppress_delivery.
type ActiveRuleRow struct {
	AlertRuleRow
	OrgSuspended bool
}

// CreateAlertRule inserts a new alert rule for the given org.
func (s *Store) CreateAlertRule(ctx context.Context, orgID uuid.UUID, p CreateAlertRuleParams) (*AlertRuleRow, error) {
	return s.CreateAlertRuleWithinLimit(ctx, orgID, noTierLimit, p)
}

// CreateAlertRuleWithinLimit is CreateAlertRule for an org whose tier allows limit rules; a
// negative limit does not apply. It returns ErrTierLimit, and creates nothing, if the org
// has that many, also when several rules are created at once. A rule created as activating
// is stored together with its activation job.
func (s *Store) CreateAlertRuleWithinLimit(ctx context.Context, orgID uuid.UUID, limit int, p CreateAlertRuleParams) (*AlertRuleRow, error) {
	ids := p.WatchlistIds
	if ids == nil {
		ids = []uuid.UUID{}
	}
	var row generated.AlertRule
	err := s.withOrgTx(ctx, orgID, func(q *generated.Queries) error {
		if err := requireBelowTierLimit(ctx, q, orgID, limitedAlertRules, limit, q.CountAlertRulesByOrg); err != nil {
			return err
		}
		var err error
		row, err = q.CreateAlertRule(ctx, generated.CreateAlertRuleParams{
			OrgID:            orgID,
			Name:             p.Name,
			Logic:            p.Logic,
			Conditions:       p.Conditions,
			WatchlistIds:     ids,
			DslVersion:       AlertRuleDSLVersion,
			HasEpssCondition: p.HasEpssCondition,
			IsEpssOnly:       p.IsEpssOnly,
			Status:           p.Status,
		})
		if err != nil {
			return err
		}
		return enqueueActivation(ctx, q, &row)
	})
	if err != nil {
		return nil, fmt.Errorf("create alert rule: %w", err)
	}
	return &row, nil
}

// enqueueActivation enqueues the activation job of a rule that the transaction of q saved as
// activating, and does nothing for a rule in another status. The rule and the job are
// committed together, so an activating rule without a pending or running job is one whose
// job has ended. If the rule's job is running, it runs once more: the running scan may have
// read the rule before this change.
//
// The transaction locks the rule's row, then the job's. Nothing locks them the other way
// round: a claim and the end of a job lock the job's row alone, and a scan sets the rule's
// status in a transaction of its own.
func enqueueActivation(ctx context.Context, q *generated.Queries, rule *AlertRuleRow) error {
	if rule.Status != "activating" {
		return nil
	}
	payload, err := json.Marshal(map[string]uuid.UUID{"rule_id": rule.ID, "org_id": rule.OrgID})
	if err != nil {
		return fmt.Errorf("marshal activation payload: %w", err)
	}
	if err := q.EnqueueJobOrRerun(ctx, generated.EnqueueJobOrRerunParams{
		Queue:       ActivationQueue,
		Priority:    activationJobPriority,
		Payload:     payload,
		LockKey:     ActivationLockKey(rule.ID),
		MaxAttempts: activationMaxAttempts,
	}); err != nil {
		return fmt.Errorf("enqueue activation: %w", err)
	}
	return nil
}

// GetAlertRule returns the alert rule with the given id within orgID, or (nil, nil) if not
// found or soft-deleted.
func (s *Store) GetAlertRule(ctx context.Context, orgID, id uuid.UUID) (*AlertRuleRow, error) {
	var result *AlertRuleRow
	err := s.withOrgTx(ctx, orgID, func(q *generated.Queries) error {
		row, err := q.GetAlertRule(ctx, generated.GetAlertRuleParams{ID: id, OrgID: orgID})
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("get alert rule: %w", err)
		}
		result = &row
		return nil
	})
	return result, err
}

// UpdateAlertRule applies edit to an alert rule and returns the rule as it was before and
// after, or (nil, nil, nil) if it is not found or soft-deleted. edit may change the name,
// the condition fields (logic, conditions, watchlists and the two EPSS flags computed from
// them) and the status, which are stored together, and with the rule's activation job if the
// rule is activating after the edit, whatever the edit changed. See editRow.
func (s *Store) UpdateAlertRule(ctx context.Context, orgID, id uuid.UUID, edit func(rule *AlertRuleRow) error) (before, after *AlertRuleRow, err error) {
	return editRow(ctx, s, orgID, "alert rule",
		func(q *generated.Queries) (AlertRuleRow, error) {
			return q.GetAlertRuleForUpdate(ctx, generated.GetAlertRuleForUpdateParams{ID: id, OrgID: orgID})
		},
		edit,
		func(q *generated.Queries, rule *AlertRuleRow) (AlertRuleRow, error) {
			ids := rule.WatchlistIds
			if ids == nil {
				ids = []uuid.UUID{}
			}
			updated, err := q.UpdateAlertRule(ctx, generated.UpdateAlertRuleParams{
				ID:               id,
				OrgID:            orgID,
				Name:             rule.Name,
				Logic:            rule.Logic,
				Conditions:       rule.Conditions,
				WatchlistIds:     ids,
				HasEpssCondition: rule.HasEpssCondition,
				IsEpssOnly:       rule.IsEpssOnly,
				Status:           rule.Status,
			})
			if err != nil {
				return updated, err
			}
			return updated, enqueueActivation(ctx, q, &updated)
		})
}

// SoftDeleteAlertRule soft-deletes an alert rule by setting deleted_at.
func (s *Store) SoftDeleteAlertRule(ctx context.Context, orgID, id uuid.UUID) error {
	return s.withOrgTx(ctx, orgID, func(q *generated.Queries) error {
		return q.SoftDeleteAlertRule(ctx, generated.SoftDeleteAlertRuleParams{ID: id, OrgID: orgID})
	})
}

// SetAlertRuleStatus updates the status field of an alert rule. It enqueues no activation
// job.
func (s *Store) SetAlertRuleStatus(ctx context.Context, orgID, id uuid.UUID, status string) error {
	return s.withOrgTx(ctx, orgID, func(q *generated.Queries) error {
		return q.SetAlertRuleStatus(ctx, generated.SetAlertRuleStatusParams{ID: id, OrgID: orgID, Status: status})
	})
}

// SetAlertRuleStatusIfUnchanged sets the status of a rule from what the caller learned of
// read, the rule as the caller read it. It returns false, and changes nothing, if the rule no
// longer has read's status, logic, conditions, watchlists and DSL version. The check and the
// change are one statement.
func (s *Store) SetAlertRuleStatusIfUnchanged(ctx context.Context, read *AlertRuleRow, status string) (bool, error) {
	var n int64
	err := s.withOrgTx(ctx, read.OrgID, func(q *generated.Queries) error {
		var err error
		n, err = q.SetAlertRuleStatusIfUnchanged(ctx, generated.SetAlertRuleStatusIfUnchangedParams{
			ID:           read.ID,
			OrgID:        read.OrgID,
			Status:       status,
			ReadStatus:   read.Status,
			Logic:        read.Logic,
			Conditions:   read.Conditions,
			WatchlistIds: read.WatchlistIds,
			DslVersion:   read.DslVersion,
		})
		return err
	})
	if err != nil {
		return false, fmt.Errorf("set status of unchanged alert rule: %w", err)
	}
	return n > 0, nil
}

// ListAlertRules returns a page of non-deleted alert rules for an org, ordered by
// created_at DESC, id DESC. An optional status filter limits results to matching rules.
// Caller passes Limit+1 to detect whether a next page exists.
func (s *Store) ListAlertRules(ctx context.Context, orgID uuid.UUID, status *string, afterTime *time.Time, afterID *uuid.UUID, limit int) ([]AlertRuleRow, error) {
	psql := sq.StatementBuilder.PlaceholderFormat(sq.Dollar)
	sb := psql.
		Select("id, org_id, name, logic, conditions, watchlist_ids, dsl_version, has_epss_condition, is_epss_only, status, created_at, updated_at, deleted_at").
		From("alert_rules").
		Where(sq.Eq{"org_id": orgID}).
		Where("deleted_at IS NULL").
		OrderBy("created_at DESC, id DESC").
		Limit(uint64(limit)) //nolint:gosec // G115: limit validated by caller

	if status != nil {
		sb = sb.Where(sq.Eq{"status": *status})
	}
	if afterTime != nil && afterID != nil {
		sb = sb.Where("(created_at, id) < (?, ?)", *afterTime, *afterID)
	}

	query, args, err := sb.ToSql()
	if err != nil {
		return nil, fmt.Errorf("list alert rules: build query: %w", err)
	}

	var result []generated.AlertRule
	err = s.withOrgRawTx(ctx, orgID, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, query, args...)
		if err != nil {
			return fmt.Errorf("list alert rules: %w", err)
		}
		defer rows.Close() //nolint:errcheck

		for rows.Next() {
			var r generated.AlertRule
			if err := rows.Scan(
				&r.ID, &r.OrgID, &r.Name, &r.Logic, &r.Conditions,
				pq.Array(&r.WatchlistIds),
				&r.DslVersion, &r.HasEpssCondition, &r.IsEpssOnly,
				&r.Status,
				&r.CreatedAt, &r.UpdatedAt, &r.DeletedAt,
			); err != nil {
				return fmt.Errorf("list alert rules: scan: %w", err)
			}
			result = append(result, r)
		}
		return rows.Err()
	})
	return result, err
}

// InsertAlertRuleRun records the start of an evaluation run. Worker path: uses bypass_rls.
func (s *Store) InsertAlertRuleRun(ctx context.Context, ruleID, orgID uuid.UUID, path string) (*generated.AlertRuleRun, error) {
	var run generated.AlertRuleRun
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		var err error
		run, err = q.InsertAlertRuleRun(ctx, generated.InsertAlertRuleRunParams{
			RuleID: ruleID,
			OrgID:  orgID,
			Path:   path,
		})
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("insert alert rule run: %w", err)
	}
	return &run, nil
}

// UpdateAlertRuleRun records the completion of an evaluation run. Worker path: uses bypass_rls.
func (s *Store) UpdateAlertRuleRun(ctx context.Context, id uuid.UUID, status string, candidatesEvaluated, matchesFound int32, errorMsg *string) error {
	return s.withBypassTx(ctx, func(q *generated.Queries) error {
		return q.UpdateAlertRuleRun(ctx, generated.UpdateAlertRuleRunParams{
			ID:                  id,
			Status:              status,
			CandidatesEvaluated: candidatesEvaluated,
			MatchesFound:        matchesFound,
			ErrorMessage:        dbutil.NullStringPtr(errorMsg),
		})
	})
}

// ErrFireWithoutPayload is returned by RecordAlertEvent for a match with no delivery
// payload while the org is not suspended.
var ErrFireWithoutPayload = errors.New("a match with delivery enabled has no delivery payload")

// ErrAlertRuleChanged is returned by a write that an AlertRecheck refused because the rule
// is deleted or no longer has the status, logic, conditions, watchlists and DSL version that
// the evaluation read. Nothing was written. No evaluation is lost: an edit of a rule that
// stays enabled starts an activation scan, and a disabled rule has no events to record.
var ErrAlertRuleChanged = errors.New("the alert rule changed since it was read for the evaluation")

// AlertRecheck judges a match again in the transaction that writes its event. An evaluation
// reads the CVEs before it writes, and meanwhile the CVE, a watchlist or the rule can change
// and another evaluation can record the outcome of that change. A write that relied on what
// was read would close the newer event, or open one for a match that has ended. The changed
// CVE or watchlist is evaluated on its own account, so the write only leaves it alone.
type AlertRecheck struct {
	// Rule is the rule as the evaluation read it.
	Rule *AlertRuleRow
	// Match returns the matches of the rule among cveIDs, with their payloads, read in tx.
	Match func(ctx context.Context, tx *sql.Tx, cveIDs []string) ([]AlertEventMatch, error)
}

// lockRule locks the rule and then its watchlists against edits until the transaction of q
// ends. It returns ErrAlertRuleChanged if the rule is not the one that the evaluation read.
//
// Every writer of a watchlist's items locks the watchlist's row first, so the match that
// follows reads one state of the items in all its statements, and the evaluation of a later
// change of the list finds the event.
func (r *AlertRecheck) lockRule(ctx context.Context, q *generated.Queries) error {
	_, err := q.LockAlertRuleIfUnchanged(ctx, generated.LockAlertRuleIfUnchangedParams{
		ID:           r.Rule.ID,
		OrgID:        r.Rule.OrgID,
		ReadStatus:   r.Rule.Status,
		Logic:        r.Rule.Logic,
		Conditions:   r.Rule.Conditions,
		WatchlistIds: r.Rule.WatchlistIds,
		DslVersion:   r.Rule.DslVersion,
	})
	if errors.Is(err, sql.ErrNoRows) {
		return ErrAlertRuleChanged
	}
	if err != nil {
		return fmt.Errorf("lock alert rule: %w", err)
	}
	if len(r.Rule.WatchlistIds) > 0 {
		if err := q.LockWatchlistsForShare(ctx, generated.LockWatchlistsForShareParams{Ids: r.Rule.WatchlistIds, OrgID: r.Rule.OrgID}); err != nil {
			return fmt.Errorf("lock watchlists: %w", err)
		}
	}
	return nil
}

// match returns the rule's match of cveID, or nil if the rule does not match it. It locks
// the rule, its watchlists and then the CVE's row, so neither changes before the outcome is committed: the
// evaluation of a later change starts after that commit and finds the event. The caller
// holds the feed lock and the org row (FanOutAlertEvent states the order of all locks).
func (r *AlertRecheck) match(ctx context.Context, tx *sql.Tx, q *generated.Queries, cveID string) (*AlertEventMatch, error) {
	if err := r.lockRule(ctx, q); err != nil {
		return nil, err
	}
	if err := q.LockCVEForShare(ctx, cveID); err != nil {
		return nil, fmt.Errorf("lock CVE: %w", err)
	}
	matches, err := r.Match(ctx, tx, []string{cveID})
	if err != nil {
		return nil, fmt.Errorf("match CVE again: %w", err)
	}
	if len(matches) == 0 {
		return nil, nil
	}
	return &matches[0], nil
}

// RecordAlertEvent records that the rule matched the CVE at materialHash, in one statement.
// Its result decides whether the caller may fan out:
//   - No event at the key: inserts an open event and returns its ID.
//   - A resolved event at the key: reopens it and returns its ID. first_fired_at is kept;
//     last_fired_at becomes the start of the recording statement, times_fired goes up by
//     one, and the event moves to a new feed position.
//   - An open event at the key: changes nothing and returns uuid.Nil.
//
// suppressed is the org's suspension as this call read it. It matters only when the ID
// is not uuid.Nil: an inserted or reopened event stores it as suppress_delivery,
// replacing the stored value on a reopen, since the latest fire decides whether to
// notify; a suppressed fire stores no payload, so delivery recovery, which reads the
// payload, does not send it. The caller fans out only an ID returned with suppressed
// false.
//
// payload is the fire's delivery payload. An inserted or reopened event with delivery
// enabled stores it in fanout_payload for its fan-out to claim; a reopen replaces any
// earlier payload. A suppressed fire stores null, whatever payload was passed: the
// table's CHECK refuses a payload on a suppressed event.
//
// Without a payload the call records nothing and returns ErrFireWithoutPayload, unless the
// org is suspended: fan-out and recovery both send the stored payload, so an event with
// delivery enabled and none stored would never be delivered.
//
// An inserted or reopened event at the CVE's current material_hash supersedes the rule's
// events for the CVE at other hashes, in the same statement: their stored payloads, owed
// or left over on a resolved event, are set to null, whether this fire is delivered or
// suppressed. A fire at a hash that is no longer current, and a record of an open event,
// retire nothing.
//
// The suspension is read in this transaction, after the feed lock, with a share lock on
// the org row. A suspend or unsuspend updates that row, so it waits for this transaction
// to commit, and this transaction waits for an uncommitted one and reads its result: the
// suspension that decides the fire cannot change before the fire is recorded.
//
// The statement locks a conflicting event before it updates it. If another transaction,
// such as retention, deletes that event meanwhile, the statement waits for it and then
// inserts a new event, so the fire is not lost. Of concurrent callers for one key, exactly
// one gets the ID for each insert or resolved-to-open transition; the others get uuid.Nil.
// A fire is eligible for fan-out only when the ID is not uuid.Nil and suppressed is
// false, so at most that one caller fans it out. Fan-out runs after this transaction
// commits, so recording the fire does not ensure its delivery: the evaluator logs a
// fan-out failure and continues, and the stored payload stays for recovery, which sends it
// only while the event is open.
//
// recheck, when not nil, judges the match again in this transaction. The match it finds, with
// its material_hash and payload, is recorded in place of the one passed. If the rule no longer
// matches the CVE, the call records nothing and returns uuid.Nil; if the rule itself changed,
// it returns ErrAlertRuleChanged. The payload of a fire then also names the packages with a
// version that match (MatchedPackages).
// Worker path: uses bypass_rls since this is called from the alert evaluator.
func (s *Store) RecordAlertEvent(ctx context.Context, orgID, ruleID uuid.UUID, cveID, materialHash string, payload json.RawMessage, recheck *AlertRecheck) (id uuid.UUID, suppressed bool, err error) {
	err = s.withBypassRawTx(ctx, func(tx *sql.Tx) error {
		q := generated.New(tx)
		// Locks are taken in the order feed lock, org row, rule, watchlist and CVE rows (recheck), event
		// row: every writer of feed positions takes them in this order, so none can hold a
		// later one while waiting for an earlier one.
		if err := q.LockAlertEventFeed(ctx, orgID); err != nil {
			return fmt.Errorf("lock alert event feed: %w", err)
		}
		var err error
		if suppressed, err = q.GetOrgSuspendedForShare(ctx, orgID); err != nil {
			return fmt.Errorf("check org suspended: %w", err)
		}
		if recheck != nil {
			match, err := recheck.match(ctx, tx, q, cveID)
			if err != nil || match == nil {
				return err
			}
			materialHash, payload = match.MaterialHash, match.Payload
		}
		var stored pqtype.NullRawMessage
		if !suppressed {
			if len(payload) == 0 {
				return ErrFireWithoutPayload
			}
			stored = pqtype.NullRawMessage{RawMessage: payload, Valid: true}
		}
		id, err = q.RecordAlertEvent(ctx, generated.RecordAlertEventParams{
			OrgID:            orgID,
			RuleID:           ruleID,
			CveID:            cveID,
			MaterialHash:     materialHash,
			SuppressDelivery: suppressed,
			FanoutPayload:    stored,
		})
		if errors.Is(err, sql.ErrNoRows) {
			// The event is open: the conflict's WHERE excluded it from the update.
			id = uuid.Nil
			return nil
		}
		if err != nil || suppressed || recheck == nil {
			return err
		}
		return addMatchedPackages(ctx, tx, q, recheck.Rule, id, cveID, payload)
	})
	if err != nil {
		return uuid.Nil, false, fmt.Errorf("record alert event: %w", err)
	}
	return id, suppressed, nil
}

// addMatchedPackages stores payload, that of the event eventID of the rule and the CVE, with the
// packages with a version of the rule's watchlists that match the CVE. The caller's transaction
// has recorded the event, and it holds the rule's watchlists and the CVE locked, so these are
// the packages for which the event was written.
func addMatchedPackages(ctx context.Context, tx *sql.Tx, q *generated.Queries, rule *AlertRuleRow, eventID uuid.UUID, cveID string, payload json.RawMessage) error {
	matched, err := packagesMatching(ctx, tx, rule.OrgID, rule.WatchlistIds, []string{cveID})
	if err != nil || matched[cveID].Total == 0 {
		return err
	}
	var snap CVESnapshot
	if err := json.Unmarshal(payload, &snap); err != nil {
		return fmt.Errorf("read payload: %w", err)
	}
	snap.MatchedPackages = matched[cveID]
	if payload, err = json.Marshal(snap); err != nil {
		return fmt.Errorf("write payload: %w", err)
	}
	return q.SetAlertEventPayload(ctx, generated.SetAlertEventPayloadParams{ID: eventID, OrgID: rule.OrgID, FanoutPayload: payload})
}

// AlertEventMatch is a CVE that a rule matched, the material_hash it matched at and the
// delivery payload of that version of the CVE. The page writers, whose events are not
// delivered, ignore the payload.
type AlertEventMatch struct {
	CVEID        string
	MaterialHash string
	Payload      json.RawMessage
}

// RecordActivationAlertEvents records a page of an activation scan with delivery
// suppressed, whatever the org's suspension, in one statement (see writeSuppressedPage).
// It takes the org's feed lock once, before any position is drawn or row locked, and
// returns the number of events inserted or reopened. An empty page writes nothing.
// Worker path: uses bypass_rls since this is called from the alert evaluator.
func (s *Store) RecordActivationAlertEvents(ctx context.Context, orgID, ruleID uuid.UUID, matches []AlertEventMatch) (int64, error) {
	if len(matches) == 0 {
		return 0, nil
	}
	var written int64
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		if err := q.LockAlertEventFeed(ctx, orgID); err != nil {
			return fmt.Errorf("lock alert event feed: %w", err)
		}
		var err error
		written, err = writeSuppressedPage(ctx, q, orgID, ruleID, matches)
		return err
	})
	if err != nil {
		return 0, fmt.Errorf("record activation alert events: %w", err)
	}
	return written, nil
}

// RecordSuspendedOrgAlertEvents records a page of matches of an org that was suspended
// when the evaluator loaded its rules. It takes the org's feed lock, then reads the org's
// suspension with a share lock on the org row, as RecordAlertEvent does. If the org is
// still suspended, it records the page with delivery suppressed in one statement (see
// writeSuppressedPage) and returns the number of events inserted or reopened, with
// orgSuspended true. If the org is no longer suspended, it writes nothing and returns
// orgSuspended false; the caller then records each match with RecordAlertEvent. An empty
// page writes nothing and reports the suspension read.
//
// recheck, when not nil, judges the page again in this transaction, and what it finds is
// recorded in place of matches. The rule is locked as in RecordAlertEvent, but the CVEs are
// not, because that would hold up the merges of a whole page: a CVE that changes between the
// second reading and the commit can keep an event it no longer matches until the evaluation
// of that change, or the batch run after it, resolves the event.
// Worker path: uses bypass_rls since this is called from the alert evaluator.
func (s *Store) RecordSuspendedOrgAlertEvents(ctx context.Context, orgID, ruleID uuid.UUID, matches []AlertEventMatch, recheck *AlertRecheck) (written int64, orgSuspended bool, err error) {
	err = s.withBypassRawTx(ctx, func(tx *sql.Tx) error {
		q := generated.New(tx)
		if err := q.LockAlertEventFeed(ctx, orgID); err != nil {
			return fmt.Errorf("lock alert event feed: %w", err)
		}
		var err error
		if orgSuspended, err = q.GetOrgSuspendedForShare(ctx, orgID); err != nil {
			return fmt.Errorf("check org suspended: %w", err)
		}
		if !orgSuspended || len(matches) == 0 {
			return nil
		}
		if recheck != nil {
			if err := recheck.lockRule(ctx, q); err != nil {
				return err
			}
			cveIDs := make([]string, len(matches))
			for i, m := range matches {
				cveIDs[i] = m.CVEID
			}
			if matches, err = recheck.Match(ctx, tx, cveIDs); err != nil {
				return fmt.Errorf("match page again: %w", err)
			}
			if len(matches) == 0 {
				return nil
			}
		}
		written, err = writeSuppressedPage(ctx, q, orgID, ruleID, matches)
		return err
	})
	if err != nil {
		return 0, false, fmt.Errorf("record suspended org alert events: %w", err)
	}
	return written, orgSuspended, nil
}

// writeSuppressedPage records a page of matches with delivery suppressed, in one
// statement, and returns the number of events inserted or reopened. Each match whose CVE
// still exists gets the outcome RecordAlertEvent gives it while the org is suspended: a
// new key inserts an open event, a resolved event reopens with last_fired_at set to the
// statement's start, and an open event is left as it is. A match repeated in the page is
// recorded once. Each event inserted or reopened at its CVE's current material_hash
// retires the stored payloads (owed, or left over on a resolved event) of the rule's
// events for that CVE at other hashes, as in RecordAlertEvent; the count does not include
// those retirements. The statement locks a conflicting event before it updates it. If
// another transaction, such as retention, deletes that event meanwhile, the statement
// waits for it and then inserts a new event, so the fire is not lost. The caller's
// transaction must hold the org's feed lock.
func writeSuppressedPage(ctx context.Context, q *generated.Queries, orgID, ruleID uuid.UUID, matches []AlertEventMatch) (int64, error) {
	cveIDs := make([]string, len(matches))
	hashes := make([]string, len(matches))
	for i, m := range matches {
		cveIDs[i] = m.CVEID
		hashes[i] = m.MaterialHash
	}
	return q.RecordActivationAlertEvents(ctx, generated.RecordActivationAlertEventsParams{
		OrgID:          orgID,
		RuleID:         ruleID,
		CveIds:         cveIDs,
		MaterialHashes: hashes,
	})
}

// GetOpenAlertEvents returns the CVE and the material_hash of each open event
// (last_match_state = true) that the rule has for one of cveIDs, in no fixed order.
// Worker path: uses bypass_rls since this is called from the alert evaluator.
func (s *Store) GetOpenAlertEvents(ctx context.Context, ruleID, orgID uuid.UUID, cveIDs []string) ([]AlertEventMatch, error) {
	var open []AlertEventMatch
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		rows, err := q.GetOpenAlertEvents(ctx, generated.GetOpenAlertEventsParams{
			RuleID: ruleID,
			OrgID:  orgID,
			CveIds: cveIDs,
		})
		if err != nil {
			return err
		}
		open = make([]AlertEventMatch, len(rows))
		for i, r := range rows {
			open[i] = AlertEventMatch{CVEID: r.CveID, MaterialHash: r.MaterialHash}
		}
		return nil
	})
	return open, err
}

// ResolutionDelivery is what a resolve enqueues for each of the rule's channels.
type ResolutionDelivery struct {
	Payload         json.RawMessage // the resolution message's entry for the CVE
	DebounceSeconds int             // the debounce window of the channels' batches
}

// ResolveAlertEvent marks every still-matching alert event for the CVE as no longer
// matching and, in the same transaction, adds delivery to each recipient's open resolution
// batch (see enqueueForRecipients). It reports whether the rule's channels should be told:
// true only when the org is not suspended at the resolve and at least one row this call
// changed has suppress_delivery = false. Otherwise nothing is enqueued. Activation-scan
// events are recorded with suppress_delivery = true, so resolving only those tells nobody.
// A nil delivery resolves without enqueueing, for an evaluator with delivery disabled.
//
// If any delivery write fails, the transaction rolls back: the events stay open, no
// channel has the resolution, and a later call can send it. Of any number of concurrent
// callers, only the first to commit changes rows, so each time a CVE stops matching,
// each channel gets at most one entry for it.
//
// The suspension is read in this transaction with a share lock on the org row, as in
// RecordAlertEvent, so it cannot change before the resolve commits. Locks: the feed lock,
// the org row (shared), the rule, watchlist and CVE rows (shared, recheck), the event rows, then the
// channels' open resolution batch rows in channel-ID order (FanOutAlertEvent states the
// order all paths follow).
//
// recheck, when not nil, judges the CVE again in this transaction. If the rule matches it,
// the call changes nothing and returns false: the CVE changed after the caller found that it
// does not match, and its open events, whatever their age or hash, are not over. If the rule
// itself changed, the call returns ErrAlertRuleChanged.
// Worker path: uses bypass_rls since this is called from the alert evaluator.
func (s *Store) ResolveAlertEvent(ctx context.Context, ruleID, orgID uuid.UUID, cveID string, delivery *ResolutionDelivery, recheck *AlertRecheck) (notify bool, err error) {
	err = s.withBypassRawTx(ctx, func(tx *sql.Tx) error {
		q := generated.New(tx)
		if err := q.LockAlertEventFeed(ctx, orgID); err != nil {
			return fmt.Errorf("lock alert event feed: %w", err)
		}
		orgSuspended, err := q.GetOrgSuspendedForShare(ctx, orgID)
		if err != nil {
			return fmt.Errorf("check org suspended: %w", err)
		}
		if recheck != nil {
			match, err := recheck.match(ctx, tx, q, cveID)
			if err != nil || match != nil {
				return err
			}
		}
		suppressed, err := q.ResolveAlertEvent(ctx, generated.ResolveAlertEventParams{
			RuleID: ruleID,
			OrgID:  orgID,
			CveID:  cveID,
		})
		if err != nil {
			return err
		}
		notify = !orgSuspended && slices.Contains(suppressed, false)
		if !notify || delivery == nil {
			return nil
		}
		return enqueueForRecipients(ctx, tx, upsertResolutionDeliverySQL, orgID, ruleID, delivery.Payload, delivery.DebounceSeconds)
	})
	if err != nil {
		return false, err
	}
	return notify, nil
}

// alertEventWatchlistMatchesSQL aggregates the live items of rule r's watchlists that
// match event ae's CVE, using the conditions rule evaluation uses. Items with a version are
// left out: addWatchlistVersionMatches adds those that match. No item matches a rejected or
// withdrawn CVE. The explicit org_id
// predicate keeps another org's watchlist out even if a rule names it; RLS does too.
var alertEventWatchlistMatchesSQL = `LEFT JOIN LATERAL (
    SELECT COALESCE(jsonb_agg(jsonb_build_object(
               'watchlist_id', wi.watchlist_id, 'item_id', wi.id, 'item_type', wi.item_type::text,
               'cve_id', wi.cve_id, 'ecosystem', wi.ecosystem, 'package_name', wi.package_name,
               'namespace', wi.namespace, 'cpe', wi.cpe_normalized, 'created_at', wi.created_at)
             ORDER BY wi.created_at, wi.id), '[]'::jsonb) AS matches
    FROM watchlist_items wi
    WHERE wi.watchlist_id = ANY(r.watchlist_ids)
      AND wi.org_id = ae.org_id
      AND wi.deleted_at IS NULL
      AND EXISTS (
        SELECT 1 FROM cves
        WHERE cves.cve_id = ae.cve_id AND COALESCE(lower(cves.status), '') NOT IN ('rejected', 'withdrawn'))
      AND (
        (wi.item_type = 'cve' AND wi.cve_id = ae.cve_id)
        OR (wi.item_type = 'package' AND wi.version IS NULL AND (EXISTS (
            SELECT 1 FROM cve_affected_packages cap
            WHERE cap.cve_id = ae.cve_id AND ` + dsl.WatchlistPackageMatchSQL("cap", "wi") + `)
          OR EXISTS (
            SELECT 1 FROM cve_cna_affected cna
            WHERE cna.cve_id = ae.cve_id AND ` + dsl.WatchlistPackageKeyMatchSQL("cna", "wi") + `)))
        OR (wi.item_type = 'cpe' AND EXISTS (
            SELECT 1 FROM cve_affected_cpes cac
            WHERE cac.cve_id = ae.cve_id AND ` + dsl.WatchlistCPEMatchSQL("cac", dsl.WatchlistCPEPrefixSQL("wi")) + `))
      )
) m ON true`

// ListAlertEvents returns a page of alert events for an org, with optional filters.
// Ordered by first_fired_at DESC, id DESC, or in feed order when p.Ascending is set.
// A descending caller passes Limit+1 to detect a next page. ExpandCVE and ExpandRule add context from
// cves, alert_rules and watchlist_items in the same query.
func (s *Store) ListAlertEvents(ctx context.Context, orgID uuid.UUID, p ListAlertEventsParams) ([]AlertEventListRow, error) {
	limit := p.Limit
	if limit <= 0 {
		limit = 100
	}
	psql := sq.StatementBuilder.PlaceholderFormat(sq.Dollar)
	sb := psql.
		Select("ae.id, ae.rule_id, ae.org_id, ae.cve_id, ae.material_hash, ae.last_match_state, ae.suppress_delivery, ae.first_fired_at, ae.last_fired_at, ae.times_fired, ae.feed_seq").
		From("alert_events ae").
		Where(sq.Eq{"ae.org_id": orgID}).
		Limit(uint64(limit)) //nolint:gosec // G115: limit validated by caller

	if p.Ascending {
		sb = sb.OrderBy("ae.feed_seq")
		if p.AfterSeq != nil {
			sb = sb.Where(sq.Gt{"ae.feed_seq": *p.AfterSeq})
		}
	} else {
		sb = sb.OrderBy("ae.first_fired_at DESC, ae.id DESC")
		if p.AfterTime != nil && p.AfterID != nil {
			sb = sb.Where("(ae.first_fired_at, ae.id) < (?, ?)", *p.AfterTime, *p.AfterID)
		}
	}

	if p.ExpandCVE {
		sb = sb.Columns("c.cve_id IS NOT NULL", "c.status", "c.severity", "c.cvss_v3_score", "c.cvss_v4_score", "COALESCE(c.in_cisa_kev, false)", "c.epss_score").
			LeftJoin("cves c ON c.cve_id = ae.cve_id")
	}
	if p.ExpandRule {
		sb = sb.Columns("r.id IS NOT NULL", "COALESCE(r.name, '')", "r.deleted_at IS NOT NULL", "m.matches", "COALESCE(r.watchlist_ids, '{}')").
			LeftJoin("alert_rules r ON r.id = ae.rule_id AND r.org_id = ae.org_id").
			JoinClause(alertEventWatchlistMatchesSQL)
	}
	if p.RuleID != nil {
		sb = sb.Where(sq.Eq{"ae.rule_id": *p.RuleID})
	}
	if p.CveID != nil {
		sb = sb.Where(sq.Eq{"ae.cve_id": *p.CveID})
	}
	if p.LastMatchState != nil {
		sb = sb.Where(sq.Eq{"ae.last_match_state": *p.LastMatchState})
	}
	if p.Since != nil {
		sb = sb.Where(sq.GtOrEq{"ae.last_fired_at": *p.Since})
	}

	query, args, err := sb.ToSql()
	if err != nil {
		return nil, fmt.Errorf("list alert events: build query: %w", err)
	}

	var result []AlertEventListRow
	var watchlists [][]uuid.UUID // of the rule of each event in result
	// One snapshot, so that an item is not seen without its version and then not with it.
	err = s.withOrgSnapshotTx(ctx, orgID, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, query, args...)
		if err != nil {
			return fmt.Errorf("list alert events: %w", err)
		}
		defer rows.Close() //nolint:errcheck

		for rows.Next() {
			var e AlertEventListRow
			dest := []any{
				&e.ID, &e.RuleID, &e.OrgID, &e.CveID, &e.MaterialHash,
				&e.LastMatchState, &e.SuppressDelivery,
				&e.FirstFiredAt, &e.LastFiredAt, &e.TimesFired, &e.FeedSeq,
			}
			var (
				cveFound, ruleFound bool
				cve                 AlertEventCVE
				rule                AlertEventRule
				matches             []byte
				watchlistIDs        []uuid.UUID
			)
			if p.ExpandCVE {
				dest = append(dest, &cveFound, &cve.Status, &cve.Severity, &cve.CVSSv3Score, &cve.CVSSv4Score, &cve.InCISAKEV, &cve.EPSSScore)
			}
			if p.ExpandRule {
				dest = append(dest, &ruleFound, &rule.Name, &rule.Deleted, &matches, pq.Array(&watchlistIDs))
			}
			if err := rows.Scan(dest...); err != nil {
				return fmt.Errorf("list alert events: scan: %w", err)
			}
			if cveFound {
				e.CVE = &cve
			}
			if ruleFound {
				if err := json.Unmarshal(matches, &rule.WatchlistMatches); err != nil {
					return fmt.Errorf("list alert events: decode watchlist matches: %w", err)
				}
				e.Rule = &rule
			}
			result = append(result, e)
			watchlists = append(watchlists, watchlistIDs)
		}
		if err := rows.Err(); err != nil {
			return fmt.Errorf("list alert events: %w", err)
		}
		return addWatchlistVersionMatches(ctx, tx, orgID, result, watchlists)
	})
	return result, err
}

// addWatchlistVersionMatches adds to each event with its rule the items with a version, of the
// rule's watchlists, that match the event's CVE. watchlists holds each event's rule's lists.
// A rejected or withdrawn CVE gets none: the version check does not list it.
// The matches stay in the order the items were added.
func addWatchlistVersionMatches(ctx context.Context, tx *sql.Tx, orgID uuid.UUID, events []AlertEventListRow, watchlists [][]uuid.UUID) error {
	var cveIDs []string
	var lists []uuid.UUID
	for i, e := range events {
		if len(watchlists[i]) > 0 {
			cveIDs = append(cveIDs, e.CveID)
			lists = append(lists, watchlists[i]...)
		}
	}
	if len(cveIDs) == 0 {
		return nil
	}
	var inForce []string
	if err := queryEach(ctx, tx, sq.Expr(`SELECT cve_id FROM cves
		WHERE cve_id = ANY(?) AND COALESCE(lower(status), '') NOT IN ('rejected', 'withdrawn')`, pq.Array(cveIDs)),
		func(rows *sql.Rows) error {
			var id string
			if err := rows.Scan(&id); err != nil {
				return err
			}
			inForce = append(inForce, id)
			return nil
		}); err != nil {
		return fmt.Errorf("list alert events: read CVE statuses: %w", err)
	}
	matches, err := WatchlistVersionMatches(ctx, tx, orgID, lists, inForce)
	if err != nil {
		return fmt.Errorf("list alert events: %w", err)
	}
	for i, e := range events {
		added := false
		for _, m := range matches[e.CveID] {
			if !slices.Contains(watchlists[i], m.Item.WatchlistID) {
				continue
			}
			added = true
			match := AlertEventWatchlistMatch{
				WatchlistID: m.Item.WatchlistID, ItemID: m.Item.ID, ItemType: string(generated.WatchlistItemTypePackage),
				Ecosystem: &m.Item.Ecosystem, PackageName: &m.Item.PackageName, CreatedAt: m.Item.CreatedAt,
				Version: &m.Item.Version, Verdict: &m.Verdict,
			}
			if m.Item.Namespace.Valid {
				match.Namespace = &m.Item.Namespace.String
			}
			if m.Reason != "" {
				match.Reason = new(string(m.Reason))
			}
			e.Rule.WatchlistMatches = append(e.Rule.WatchlistMatches, match)
		}
		if added {
			slices.SortFunc(e.Rule.WatchlistMatches, func(a, b AlertEventWatchlistMatch) int {
				return cmp.Or(a.CreatedAt.Compare(b.CreatedAt), bytes.Compare(a.ItemID[:], b.ItemID[:]))
			})
		}
	}
	return nil
}

// ListActiveRulesForEvaluation returns all active non-EPSS-only rules across all orgs,
// each with whether its org is suspended.
// Worker path only: uses bypass_rls; do not call from HTTP handlers.
func (s *Store) ListActiveRulesForEvaluation(ctx context.Context) ([]ActiveRuleRow, error) {
	var rules []ActiveRuleRow
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		rows, err := q.ListActiveRulesForEvaluation(ctx)
		if err != nil {
			return err
		}
		rules = make([]ActiveRuleRow, len(rows))
		for i, r := range rows {
			rules[i] = ActiveRuleRow{AlertRuleRow: r.AlertRule, OrgSuspended: r.OrgSuspended}
		}
		return nil
	})
	return rules, err
}

// ListActiveRulesForEPSS returns all active rules with EPSS conditions across all orgs,
// each with whether its org is suspended.
// Worker path only: uses bypass_rls; do not call from HTTP handlers.
func (s *Store) ListActiveRulesForEPSS(ctx context.Context) ([]ActiveRuleRow, error) {
	var rules []ActiveRuleRow
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		rows, err := q.ListActiveRulesForEPSS(ctx)
		if err != nil {
			return err
		}
		rules = make([]ActiveRuleRow, len(rows))
		for i, r := range rows {
			rules[i] = ActiveRuleRow{AlertRuleRow: r.AlertRule, OrgSuspended: r.OrgSuspended}
		}
		return nil
	})
	return rules, err
}
