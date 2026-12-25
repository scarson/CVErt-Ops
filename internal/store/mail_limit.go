// ABOUTME: The hourly limit on the account mails of one kind that are sent to a user.
// ABOUTME: Checked in the transaction that stores the mail's code or link, under the lock on the user's row.
package store

import (
	"fmt"
	"time"
)

// mailLimitWindow is how long a mail counts toward the hourly limit after it was sent.
const mailLimitWindow = time.Hour

// MailLimitError reports that a user was sent the most mails of one kind allowed in an hour,
// so nothing was stored for another one.
type MailLimitError struct {
	RetryAfter time.Duration // until so few of the mails count that another one can be sent
}

func (e *MailLimitError) Error() string {
	return fmt.Sprintf("hourly mail limit reached; retry after %v", e.RetryAfter)
}

// requireBelowMailLimit returns a MailLimitError if maxPerHour or more mails were sent to the
// user in the last hour. sentSince returns when each mail after a time was sent, the latest
// first. It reads in the caller's transaction, which holds the lock on the user's row and
// stores the next mail: requests of one user then run one after the other, and each counts
// the mails of those before it.
func requireBelowMailLimit(maxPerHour int, sentSince func(since time.Time) ([]time.Time, error)) error {
	now := time.Now()
	sent, err := sentSince(now.Add(-mailLimitWindow))
	if err != nil {
		return fmt.Errorf("list recent mails: %w", err)
	}
	if len(sent) < maxPerHour {
		return nil
	}
	if maxPerHour <= 0 {
		return &MailLimitError{RetryAfter: mailLimitWindow}
	}
	return &MailLimitError{RetryAfter: sent[maxPerHour-1].Add(mailLimitWindow).Sub(now)}
}
