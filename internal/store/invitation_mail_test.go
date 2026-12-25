// ABOUTME: Tests of the hourly limits on invitation mails: to one address over all orgs, and for one org.
// ABOUTME: Covers what counts, what a refusal leaves behind, concurrent requests and what an org can read.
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

// highInvitationMailLimits never refuses a mail in these tests.
var highInvitationMailLimits = store.InvitationMailLimits{PerAddress: 100, PerOrg: 100}

// invitationMailer invites people to orgs. Its store connects as the app's database role,
// which row-level security applies to, unless a test sets another.
type invitationMailer struct {
	db      *testutil.TestDB
	store   *store.Store
	inviter uuid.UUID
}

func newInvitationMailer(t *testing.T, ctx context.Context) invitationMailer {
	t.Helper()
	db := testutil.NewTestDB(t)
	return invitationMailer{db: db, store: db.AppStore, inviter: db.MustCreateUser(t, ctx, "inviter@example.com", "Inviter", "", 0).ID}
}

func (m invitationMailer) invite(ctx context.Context, orgID uuid.UUID, email string, limits *store.InvitationMailLimits) (uuid.UUID, error) {
	inv, err := m.store.InviteToOrg(ctx, orgID, -1, email, "member", uuid.NewString(), m.inviter, time.Now().Add(time.Hour), limits)
	if err != nil {
		return uuid.Nil, err
	}
	return inv.ID, nil
}

func (m invitationMailer) mustInvite(t *testing.T, ctx context.Context, orgID uuid.UUID, email string, limits *store.InvitationMailLimits) uuid.UUID {
	t.Helper()
	id, err := m.invite(ctx, orgID, email, limits)
	if err != nil {
		t.Fatalf("invite %s: %v", email, err)
	}
	return id
}

func (m invitationMailer) resend(ctx context.Context, orgID, invitationID uuid.UUID, limits *store.InvitationMailLimits) error {
	_, err := m.store.ResendOrgInvitation(ctx, orgID, invitationID, limits)
	return err
}

func (m invitationMailer) cancel(t *testing.T, ctx context.Context, orgID, invitationID uuid.UUID) {
	t.Helper()
	if ok, err := m.store.CancelInvitation(ctx, orgID, invitationID); err != nil || !ok {
		t.Fatalf("cancel invitation = %v, %v", ok, err)
	}
}

// age makes every mail recorded so far older by d.
func (m invitationMailer) age(t *testing.T, ctx context.Context, d time.Duration) {
	t.Helper()
	if _, err := m.db.DB().ExecContext(ctx,
		`UPDATE invitation_mails SET created_at = created_at - make_interval(secs => $1)`, d.Seconds()); err != nil {
		t.Fatalf("age mails: %v", err)
	}
}

func (m invitationMailer) counts(t *testing.T, ctx context.Context, orgID uuid.UUID) (invitations, mails int) {
	t.Helper()
	return countRows(t, ctx, m.db, `SELECT count(*) FROM org_invitations WHERE org_id = $1`, orgID),
		countRows(t, ctx, m.db, `SELECT count(*) FROM invitation_mails WHERE org_id = $1`, orgID)
}

// requireMailLimit requires err to be a MailLimitError with a wait of want, less at most a
// minute for a slow run.
func requireMailLimit(t *testing.T, err error, want time.Duration) {
	t.Helper()
	var limit *store.MailLimitError
	if !errors.As(err, &limit) {
		t.Fatalf("err = %v, want a MailLimitError", err)
	}
	if diff := limit.RetryAfter - want; diff < -time.Minute || diff > time.Second {
		t.Errorf("wait = %v, want %v", limit.RetryAfter, want)
	}
}

// The limit for an address counts the mails of every org, in every spelling of the address,
// first mails and resent ones, also of invitations that were cancelled since.
func TestInvitationMailLimit_OneAddressOverAllOrgs(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	m := newInvitationMailer(t, ctx)
	first, second := m.db.MustCreateOrg(t, ctx, "First"), m.db.MustCreateOrg(t, ctx, "Second")
	limits := &store.InvitationMailLimits{PerAddress: 3, PerOrg: 100}

	id := m.mustInvite(t, ctx, first.ID, "guest@example.com", limits)
	m.age(t, ctx, 20*time.Minute)
	if err := m.resend(ctx, first.ID, id, limits); err != nil {
		t.Fatalf("resend: %v", err)
	}
	m.cancel(t, ctx, first.ID, id)
	m.age(t, ctx, 10*time.Minute)
	pending := m.mustInvite(t, ctx, second.ID, " GUEST@Example.com ", limits) // sent 30, 10 and 0 minutes ago

	_, err := m.invite(ctx, first.ID, "Guest@example.com", limits)
	requireMailLimit(t, err, 30*time.Minute)
	requireMailLimit(t, m.resend(ctx, second.ID, pending, limits), 30*time.Minute)
	if invitations, mails := m.counts(t, ctx, first.ID); invitations != 0 || mails != 2 {
		t.Errorf("first org has %d invitations and %d mails after a refusal, want 0 and 2", invitations, mails)
	}
	if invitations, mails := m.counts(t, ctx, second.ID); invitations != 1 || mails != 1 {
		t.Errorf("second org has %d invitations and %d mails after a refusal, want 1 and 1", invitations, mails)
	}
	m.mustInvite(t, ctx, first.ID, "other@example.com", limits)

	m.age(t, ctx, 31*time.Minute)
	m.mustInvite(t, ctx, first.ID, "guest@example.com", limits)
	requireMailLimit(t, m.resend(ctx, second.ID, pending, limits), 19*time.Minute)
}

// A domain name with letters beyond ASCII has several spellings, and a mail server delivers to
// one mailbox for all of them.
func TestInvitationMailLimit_SpellingsOfADomain(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	m := newInvitationMailer(t, ctx)
	org, other := m.db.MustCreateOrg(t, ctx, "Org"), m.db.MustCreateOrg(t, ctx, "Other")

	for name, spellings := range map[string][]string{
		"ASCII form":            {"a@m\u00fcnchen.example", "a@xn--mnchen-3ya.example", "a@M\u00dcNCHEN.example", "a@XN--MNCHEN-3YA.Example"},
		"compatibility letters": {"b@guest.example", "b@\uff47uest.example", "b@\U0001d420uest.example"},
		"full stops":            {"c@guest.example", "c@guest\u3002example", "c@guest\uff0eexample", "c@guest.example\u3002"},
		"ignored characters":    {"d@guest.example", "d@gu\u00adest.example", "d@gu\u200best.example"},
		"not a host name":       {"e@my_guest.example", "e@my_\uff47uest.example"},
	} {
		m.mustInvite(t, ctx, org.ID, spellings[0], &highInvitationMailLimits)
		for _, email := range spellings[1:] {
			_, err := m.invite(ctx, other.ID, email, &store.InvitationMailLimits{PerAddress: 1, PerOrg: 100})
			if limit, ok := errors.AsType[*store.MailLimitError](err); !ok || limit == nil {
				t.Errorf("%s: invite %+q after %+q = %v, want a MailLimitError", name, email, spellings[0], err)
			}
		}
	}
	id := m.mustInvite(t, ctx, org.ID, "f@\uff47uest.example", &highInvitationMailLimits)
	if inv, err := m.store.ResendOrgInvitation(ctx, org.ID, id, nil); err != nil || inv == nil || inv.Email != "f@\uff47uest.example" {
		t.Errorf("invitation = %+v, %v, want the address as it was typed", inv, err)
	}
}

// The limit for an org counts its mails to every address, and none of another org,
// with row-level security and, by the query alone, without it.
func TestInvitationMailLimit_OneOrg(t *testing.T) {
	t.Parallel()
	for name, storeOf := range map[string]func(*testutil.TestDB) *store.Store{
		"app role":  func(db *testutil.TestDB) *store.Store { return db.AppStore },
		"superuser": func(db *testutil.TestDB) *store.Store { return db.Store },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			m := newInvitationMailer(t, ctx)
			m.store = storeOf(m.db)
			org, other := m.db.MustCreateOrg(t, ctx, "Org"), m.db.MustCreateOrg(t, ctx, "Other")
			limits := &store.InvitationMailLimits{PerAddress: 100, PerOrg: 2}

			m.mustInvite(t, ctx, other.ID, "x@example.com", limits)
			id := m.mustInvite(t, ctx, org.ID, "a@example.com", limits)
			m.cancel(t, ctx, org.ID, id)
			m.age(t, ctx, 15*time.Minute)
			pending := m.mustInvite(t, ctx, org.ID, "b@example.com", limits)

			_, err := m.invite(ctx, org.ID, "c@example.com", limits)
			requireMailLimit(t, err, 45*time.Minute)
			requireMailLimit(t, m.resend(ctx, org.ID, pending, limits), 45*time.Minute)
			if invitations, mails := m.counts(t, ctx, org.ID); invitations != 1 || mails != 2 {
				t.Errorf("org has %d invitations and %d mails after a refusal, want 1 and 2", invitations, mails)
			}
			m.mustInvite(t, ctx, other.ID, "c@example.com", limits)
		})
	}
}

// With both limits reached, the wait is until neither refuses the mail.
func TestInvitationMailLimit_LongerWaitOfTheTwo(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	m := newInvitationMailer(t, ctx)
	org, other := m.db.MustCreateOrg(t, ctx, "Org"), m.db.MustCreateOrg(t, ctx, "Other")
	high := &highInvitationMailLimits

	m.mustInvite(t, ctx, org.ID, "early@example.com", high)
	m.age(t, ctx, 20*time.Minute)
	m.mustInvite(t, ctx, other.ID, "guest@example.com", high)
	m.mustInvite(t, ctx, other.ID, "late@example.com", high)
	m.age(t, ctx, 10*time.Minute) // the org's mail is 30 minutes old, the mails of the other 10

	both := &store.InvitationMailLimits{PerAddress: 1, PerOrg: 1}
	_, err := m.invite(ctx, org.ID, "guest@example.com", both)
	requireMailLimit(t, err, 50*time.Minute)

	m.mustInvite(t, ctx, org.ID, "third@example.com", high)
	m.age(t, ctx, 5*time.Minute) // the org's last mail is 5 minutes old, the other's 15
	_, err = m.invite(ctx, org.ID, "guest@example.com", both)
	requireMailLimit(t, err, 55*time.Minute)

	_, err = m.invite(ctx, org.ID, "nobody@example.com", &store.InvitationMailLimits{PerAddress: 0, PerOrg: 100})
	requireMailLimit(t, err, time.Hour)
}

// Nil limits stand for a mail that is not sent, so no row is stored for it.
func TestInvitationMailLimit_NoMail(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	m := newInvitationMailer(t, ctx)
	org := m.db.MustCreateOrg(t, ctx, "Org")

	id := m.mustInvite(t, ctx, org.ID, "guest@example.com", nil)
	if err := m.resend(ctx, org.ID, id, nil); err != nil {
		t.Fatalf("resend: %v", err)
	}
	if _, mails := m.counts(t, ctx, org.ID); mails != 0 {
		t.Errorf("mails recorded = %d, want 0", mails)
	}
}

// Only a pending, unexpired invitation of the org is resent. A refused resend is no mail.
func TestResendOrgInvitation_OnlyPending(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	m := newInvitationMailer(t, ctx)
	org, other := m.db.MustCreateOrg(t, ctx, "Org"), m.db.MustCreateOrg(t, ctx, "Other")
	guest := m.db.MustCreateUser(t, ctx, "accepted@example.com", "Guest", "", 0)
	limits := &highInvitationMailLimits

	accepted := m.mustInvite(t, ctx, org.ID, guest.Email, nil)
	if _, err := m.db.AcceptOrgInvitation(ctx, org.ID, guest.ID, "member", accepted); err != nil {
		t.Fatalf("accept: %v", err)
	}
	expired, err := m.db.CreateOrgInvitation(ctx, org.ID, "expired@example.com", "member", uuid.NewString(), m.inviter, time.Now().Add(-time.Minute))
	if err != nil {
		t.Fatalf("create expired invitation: %v", err)
	}
	pending := m.mustInvite(t, ctx, org.ID, "pending@example.com", nil)

	if err := m.resend(ctx, org.ID, accepted, limits); !errors.Is(err, store.ErrInvitationAccepted) {
		t.Errorf("resend accepted = %v, want ErrInvitationAccepted", err)
	}
	if err := m.resend(ctx, org.ID, expired.ID, limits); !errors.Is(err, store.ErrInvitationExpired) {
		t.Errorf("resend expired = %v, want ErrInvitationExpired", err)
	}
	for _, s := range []*store.Store{m.db.Store, m.db.AppStore} { // with and without row-level security
		if inv, err := s.ResendOrgInvitation(ctx, other.ID, pending, limits); inv != nil || err != nil {
			t.Errorf("resend another org's invitation = %v, %v, want none", inv, err)
		}
	}
	for _, id := range []uuid.UUID{org.ID, other.ID} {
		if _, mails := m.counts(t, ctx, id); mails != 0 {
			t.Errorf("mails recorded = %d, want 0", mails)
		}
	}
	inv, err := m.db.AppStore.ResendOrgInvitation(ctx, org.ID, pending, limits)
	if err != nil || inv == nil || inv.ID != pending || inv.Email != "pending@example.com" {
		t.Fatalf("resend pending = %+v, %v", inv, err)
	}
	if _, mails := m.counts(t, ctx, org.ID); mails != 1 {
		t.Errorf("mails recorded = %d, want 1", mails)
	}
}

// Of two requests at the same moment for the last mail a limit allows, one gets it. The test
// holds the lock both need until both wait for it.
func TestInvitationMailLimit_ConcurrentRequests(t *testing.T) {
	t.Parallel()
	const (
		lockAddress = `SELECT pg_advisory_xact_lock(1296124236, hashtext('guest@example.com'))`
		// The org's lock on member slots, which its create of an invitation takes.
		lockOrg = `SELECT pg_advisory_xact_lock(x'544C0003'::int, hashtext($1::uuid::text))`
	)
	perAddress := &store.InvitationMailLimits{PerAddress: 1, PerOrg: 100}
	perOrg := &store.InvitationMailLimits{PerAddress: 100, PerOrg: 1}
	type request = func(ctx context.Context) error
	invite := func(m invitationMailer, orgID uuid.UUID, email string, limits *store.InvitationMailLimits) request {
		return func(ctx context.Context) error {
			_, err := m.invite(ctx, orgID, email, limits)
			return err
		}
	}

	for _, tc := range []struct {
		name    string
		lock    string // takes the org's ID if waiting is LockTierLimit
		waiting string
		// requests returns the two, of the one org or of both.
		requests func(t *testing.T, ctx context.Context, m invitationMailer, org, other uuid.UUID) [2]request
	}{
		{"address, two orgs", lockAddress, "LockInvitationMailAddress", func(_ *testing.T, _ context.Context, m invitationMailer, org, other uuid.UUID) [2]request {
			return [2]request{invite(m, org, "guest@example.com", perAddress), invite(m, other, "GUEST@example.com ", perAddress)}
		}},
		{"address, create and resend", lockAddress, "LockInvitationMailAddress", func(t *testing.T, ctx context.Context, m invitationMailer, org, other uuid.UUID) [2]request {
			id := m.mustInvite(t, ctx, org, "guest@example.com", nil)
			return [2]request{
				func(ctx context.Context) error { return m.resend(ctx, org, id, perAddress) },
				invite(m, other, "guest@example.com", perAddress),
			}
		}},
		{"org, two creates", lockOrg, "LockTierLimit", func(_ *testing.T, _ context.Context, m invitationMailer, org, _ uuid.UUID) [2]request {
			return [2]request{invite(m, org, "a@example.com", perOrg), invite(m, org, "b@example.com", perOrg)}
		}},
		{"org, two resends", lockOrg, "LockTierLimit", func(t *testing.T, ctx context.Context, m invitationMailer, org, _ uuid.UUID) [2]request {
			a, b := m.mustInvite(t, ctx, org, "a@example.com", nil), m.mustInvite(t, ctx, org, "b@example.com", nil)
			return [2]request{
				func(ctx context.Context) error { return m.resend(ctx, org, a, perOrg) },
				func(ctx context.Context) error { return m.resend(ctx, org, b, perOrg) },
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			m := newInvitationMailer(t, ctx)
			org, other := m.db.MustCreateOrg(t, ctx, "Org"), m.db.MustCreateOrg(t, ctx, "Other")
			requests := tc.requests(t, ctx, m, org.ID, other.ID)

			tx, err := m.db.DB().BeginTx(ctx, nil)
			if err != nil {
				t.Fatalf("begin: %v", err)
			}
			defer tx.Rollback() //nolint:errcheck // no-op once committed
			var args []any
			if tc.lock == lockOrg {
				args = append(args, org.ID)
			}
			if _, err := tx.ExecContext(ctx, tc.lock, args...); err != nil {
				t.Fatalf("take lock: %v", err)
			}
			results := make(chan error, 2)
			finished := make(chan struct{}, 2)
			for _, request := range requests {
				go func() {
					results <- request(ctx)
					finished <- struct{}{}
				}()
			}
			m.db.WaitForLockWaiters(t, ctx, "name: "+tc.waiting+" ", 2, finished)
			if err := tx.Commit(); err != nil {
				t.Fatalf("commit: %v", err)
			}

			first, second := <-results, <-results
			if first != nil {
				first, second = second, first
			}
			var limit *store.MailLimitError
			if first != nil || !errors.As(second, &limit) {
				t.Errorf("results = %v and %v, want one mail and one MailLimitError", first, second)
			}
			if n := countRows(t, ctx, m.db, `SELECT count(*) FROM invitation_mails WHERE $1::text <> ''`, "all"); n != 1 {
				t.Errorf("mails recorded = %d, want 1", n)
			}
		})
	}
}

// Counting the mails of every org shows the transaction no other org's rows afterwards.
func TestInvitationMailLimit_OrgReadsItsOwnMailsOnly(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	m := newInvitationMailer(t, ctx)
	org, other := m.db.MustCreateOrg(t, ctx, "Org"), m.db.MustCreateOrg(t, ctx, "Other")
	m.mustInvite(t, ctx, other.ID, "guest@example.com", &highInvitationMailLimits)

	err := m.db.AppStore.CountInvitationMailThen(ctx, org.ID, "guest@example.com", highInvitationMailLimits, func(tx *sql.Tx) error {
		for table, want := range map[string]int{"invitation_mails": 1, "org_invitations": 0} {
			var n int
			if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM "+table).Scan(&n); err != nil {
				return err
			}
			if n != want {
				t.Errorf("%s rows the org can read after the count = %d, want %d", table, n, want)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("count mail: %v", err)
	}
}

// A read across orgs never leaves the org filter off: not for the rest of its transaction
// after a read that failed, and not for the next user of the connection, however it ended.
func TestReadAcrossOrgs_PutsTheOrgFilterBack(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	m := newInvitationMailer(t, ctx)
	org, other := m.db.MustCreateOrg(t, ctx, "Org"), m.db.MustCreateOrg(t, ctx, "Other")
	m.mustInvite(t, ctx, other.ID, "guest@example.com", &highInvitationMailLimits)

	db := m.db.AppStore.DB()
	db.SetMaxOpenConns(1)
	mails := func(ctx context.Context, q interface {
		QueryRowContext(context.Context, string, ...any) *sql.Row
	}) (n int, err error) {
		err = q.QueryRowContext(ctx, `SELECT count(*) FROM invitation_mails`).Scan(&n)
		return n, err
	}
	errRead := errors.New("the read failed")

	for name, tc := range map[string]struct {
		// read runs without the org filter. cancel cancels the transaction's context.
		read      func(ctx context.Context, tx *sql.Tx, cancel func()) error
		wantErr   error
		wantPanic bool
	}{
		"success": {read: func(context.Context, *sql.Tx, func()) error { return nil }},
		"failure": {read: func(context.Context, *sql.Tx, func()) error { return errRead }, wantErr: errRead},
		"canceled": {read: func(ctx context.Context, _ *sql.Tx, cancel func()) error {
			cancel()
			return ctx.Err()
		}, wantErr: context.Canceled},
		"panic": {read: func(context.Context, *sql.Tx, func()) error { panic(errRead) }, wantPanic: true},
	} {
		func() {
			ctx, cancel := context.WithCancel(ctx)
			defer cancel()
			defer func() {
				if p := recover(); (p != nil) != tc.wantPanic {
					t.Errorf("%s: panic = %v, want one %v", name, p, tc.wantPanic)
				}
			}()
			err := m.db.AppStore.ReadAcrossOrgsThen(ctx, org.ID, func(tx *sql.Tx) error {
				if n, err := mails(ctx, tx); err != nil || n != 1 {
					t.Errorf("%s: mails in the read = %d, %v, want 1", name, n, err)
				}
				return tc.read(ctx, tx, cancel)
			}, func(tx *sql.Tx) {
				if n, err := mails(ctx, tx); ctx.Err() == nil && (err != nil || n != 0) {
					t.Errorf("%s: another org's mails after the read = %d, %v, want 0", name, n, err)
				}
			})
			if !errors.Is(err, tc.wantErr) {
				t.Errorf("%s: err = %v, want %v", name, err, tc.wantErr)
			}
		}()
		if n, err := mails(ctx, db); err != nil || n != 0 {
			t.Errorf("%s: mails the next user of the connection reads = %d, %v, want 0", name, n, err)
		}
	}
}
