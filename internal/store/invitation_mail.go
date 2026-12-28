// ABOUTME: The hourly limits on invitation mails: to one address over all orgs, and for one org.
// ABOUTME: A row of invitation_mails stands for each mail, stored in the transaction that allows it.
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"golang.org/x/net/idna"

	generated "github.com/scarson/cvert-ops/internal/store/generated"
)

// InvitationMailLimits is the most invitation mails sent in an hour.
type InvitationMailLimits struct {
	PerAddress int // to one address, by all orgs together
	PerOrg     int // by one org, to all addresses together
}

// invitationMailAddress returns the form of an address that its mails are counted by, the same
// for every spelling of one domain: a mail server may accept letters beyond ASCII in a domain
// and looks up the ASCII form of it. The queries fold the letter case.
func invitationMailAddress(email string) string {
	email = TrimEmail(email)
	at := strings.LastIndexByte(email, '@')
	// The error reports a name that no host may have. The spellings are folded all the same.
	domain, _ := idna.Lookup.ToASCII(email[at+1:])
	return email[:at+1] + strings.TrimSuffix(domain, ".")
}

// countInvitationMail records that the org is about to send an invitation mail to email. If
// that mail would exceed a limit, it returns a MailLimitError and the caller must roll back.
// The error does not say which limit it was, nor whose mails count.
//
// tx is a transaction of withOrgRawTx for orgID that holds the org's lock on member slots
// (LockTierLimit), which every invitation and every resend takes, so the org's mails are
// counted one after the other. Lock order: that lock, then the lock on the address taken
// here. A transaction takes one of each, so two of them never wait for each other.
func countInvitationMail(ctx context.Context, tx *sql.Tx, q *generated.Queries, orgID uuid.UUID, email string, limits InvitationMailLimits) error {
	email = invitationMailAddress(email)
	if err := q.LockInvitationMailAddress(ctx, email); err != nil {
		return fmt.Errorf("lock invitation mail address: %w", err)
	}

	var reached *MailLimitError // the limit with the longest wait of those reached
	for _, limit := range []struct {
		maxPerHour int
		sentSince  func(since time.Time) ([]time.Time, error)
	}{
		{limits.PerAddress, func(since time.Time) (sent []time.Time, err error) {
			err = readAcrossOrgs(ctx, tx, func() error {
				sent, err = q.ListInvitationMailTimesByAddress(ctx, generated.ListInvitationMailTimesByAddressParams{Email: email, Since: since})
				return err
			})
			return sent, err
		}},
		{limits.PerOrg, func(since time.Time) ([]time.Time, error) {
			return q.ListInvitationMailTimesByOrg(ctx, generated.ListInvitationMailTimesByOrgParams{OrgID: orgID, Since: since})
		}},
	} {
		err := requireBelowMailLimit(limit.maxPerHour, limit.sentSince)
		if over, ok := errors.AsType[*MailLimitError](err); ok {
			if reached == nil || over.RetryAfter > reached.RetryAfter {
				reached = over
			}
		} else if err != nil {
			return err
		}
	}
	if reached != nil {
		return reached
	}
	if err := q.CreateInvitationMail(ctx, generated.CreateInvitationMailParams{OrgID: orgID, Email: email}); err != nil {
		return fmt.Errorf("record invitation mail: %w", err)
	}
	return nil
}
