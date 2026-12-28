// ABOUTME: The hourly limit on mails of one kind: account mails to a user, and invitation mails.
// ABOUTME: Checked in the transaction that stores what the next mail is counted by, under a lock.
package store

import (
	"fmt"
	"time"
)

// mailLimitWindow is how long a mail counts toward the hourly limit after it was sent.
const mailLimitWindow = time.Hour

// MailLimitError reports that the most mails of one kind allowed in an hour were sent, so
// nothing was stored for another one.
type MailLimitError struct {
	RetryAfter time.Duration // until so few of the mails count that another one can be sent
}

func (e *MailLimitError) Error() string {
	return fmt.Sprintf("hourly mail limit reached; retry after %v", e.RetryAfter)
}

// requireBelowMailLimit returns a MailLimitError if maxPerHour or more of the mails that count
// were sent in the last hour. sentSince returns when each of them after a time was sent, the
// latest first. It reads in the caller's transaction, which holds the lock that every sender of
// such a mail takes (the one on the user's row for an account mail) and stores the next mail:
// the requests then run one after the other, and each counts the mails of those before it.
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
