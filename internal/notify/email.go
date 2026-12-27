// ABOUTME: SMTP email delivery using go-mail. Dial-per-send for sporadic alert traffic.
// ABOUTME: One message per send, to every recipient the mail server takes it for; the outcome names the others.
package notify

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	netmail "net/mail"
	"net/textproto"
	"slices"
	"strings"
	"time"

	"github.com/wneessen/go-mail"
	"github.com/wneessen/go-mail/smtp"

	"github.com/scarson/cvert-ops/internal/textclean"
)

// SmtpConfig holds SMTP connection parameters sourced from global env vars.
type SmtpConfig struct {
	Host     string
	Port     int
	From     string
	Username string
	Password string
	TLS      bool
}

// SMTPSource gives the mail server to send the next email through. It must be safe for
// concurrent use.
type SMTPSource func() SmtpConfig

// FixedSMTP returns a source that always gives cfg.
func FixedSMTP(cfg SmtpConfig) SMTPSource {
	return func() SmtpConfig { return cfg }
}

// ErrNoMailServer reports that the instance has no mail server to send through.
var ErrNoMailServer = errors.New("no mail server is configured on this instance (SMTP_HOST is not set)")

// emailTimeLimits bounds the steps of one email. A step that takes longer ends the
// connection.
type emailTimeLimits struct {
	dial     time.Duration // connect, greeting, STARTTLS and sign-in together
	envelope time.Duration // the sender and the recipients together
	message  time.Duration // the text, and the server's answer to it
	quit     time.Duration
	// askRecipients is how long after the start of the envelope the server is asked about
	// recipients before the message goes to those it accepted. The others wait for the next attempt, so a server that
	// answers slowly does not keep a long list from ever being sent. At least one recipient
	// is asked about.
	askRecipients time.Duration
}

func (l emailTimeLimits) total() time.Duration {
	return l.dial + l.envelope + l.message + l.quit
}

var defaultEmailTimeLimits = emailTimeLimits{
	dial:          15 * time.Second,
	envelope:      25 * time.Second,
	message:       30 * time.Second,
	quit:          5 * time.Second,
	askRecipients: 15 * time.Second,
}

// EmailOutcome is what became of one email for each of its recipients. The lists hold
// addresses without display names, in the order the recipients were given in.
type EmailOutcome struct {
	Accepted []string // the mail server took the message for them
	Refused  []string // the mail server refused them for good
	Waiting  []string // the message did not reach them, and a later attempt can

	err       error // why this attempt did not reach everyone; nil when it reached all it tried
	permanent bool  // no later attempt can succeed, not even for Waiting
	deferred  bool  // the mail server refused somebody in Waiting for the time being
}

// Err returns nil when every recipient's message was accepted, otherwise an error that
// says who did not get it.
func (o EmailOutcome) Err() error {
	if len(o.Refused)+len(o.Waiting) == 0 {
		return nil
	}
	return &recipientsError{EmailOutcome: o}
}

// recipientsError is the failure of an email that did not reach everyone.
type recipientsError struct {
	EmailOutcome
}

func (e *recipientsError) Error() string {
	if !e.concernsRecipients() {
		return e.err.Error()
	}
	if e.err == nil { // an earlier attempt met the refusals
		return e.summary()
	}
	return e.summary() + ": " + e.err.Error()
}

func (e *recipientsError) Unwrap() error { return e.err }

// concernsRecipients reports whether the outcome differs between recipients or the mail
// server answered about one of them. Otherwise the whole send failed for one reason.
func (e *recipientsError) concernsRecipients() bool {
	return len(e.Accepted)+len(e.Refused) > 0 || e.deferred
}

// summary says how many recipients did not get the message and which ones. It names only
// what the org entered itself: nothing the mail server said.
func (e *recipientsError) summary() string {
	total := len(e.Accepted) + len(e.Refused) + len(e.Waiting)
	var parts []string
	if n := len(e.Refused); n > 0 {
		parts = append(parts, fmt.Sprintf("the mail server refused %d of %d recipients: %s", n, total, addressList(e.Refused)))
	}
	if n := len(e.Waiting); n > 0 {
		parts = append(parts, fmt.Sprintf("the message has not reached %d of %d recipients: %s", n, total, addressList(e.Waiting)))
	}
	switch n := len(e.Accepted); n {
	case 0:
	case 1:
		parts = append(parts, "the other recipient has the message")
	default:
		parts = append(parts, fmt.Sprintf("the other %d have the message", n))
	}
	return strings.Join(parts, "; ")
}

func addressList(addresses []string) string {
	shown := make([]string, len(addresses))
	for i, a := range addresses {
		shown[i] = textclean.OneLine(a)
	}
	return strings.Join(shown, ", ")
}

// EmailSend sends one HTML+plaintext multipart email to all recipients. It returns nil
// only if the mail server took the message for each of them.
func EmailSend(ctx context.Context, cfg SmtpConfig, recipients []string, subject, htmlBody, textBody string) error {
	if len(recipients) == 0 {
		return errors.New("email send: no recipients")
	}
	return EmailSendToEach(ctx, cfg, recipients, subject, htmlBody, textBody).Err()
}

// EmailSendToEach sends one HTML+plaintext multipart email to every recipient that the
// mail server takes it for, and says which ones it reached: a refused recipient does not
// keep the others from the message. A single recipient is named in To. Several are in Bcc,
// so that none sees the others, and To is the empty group undisclosed-recipients (RFC 5322
// section 3.4).
// It dials for each send — no persistent SMTP connection.
func EmailSendToEach(ctx context.Context, cfg SmtpConfig, recipients []string, subject, htmlBody, textBody string) EmailOutcome {
	return emailSendToEach(ctx, cfg, defaultEmailTimeLimits, recipients, subject, htmlBody, textBody)
}

func emailSendToEach(ctx context.Context, cfg SmtpConfig, limits emailTimeLimits, recipients []string, subject, htmlBody, textBody string) EmailOutcome {
	outcome := EmailOutcome{Waiting: emailAddresses(recipients)}
	client, letter, err := connectAndCompose(ctx, cfg, limits, recipients, subject, htmlBody, textBody)
	if err != nil {
		outcome.err = err
		outcome.permanent = isPermanentDeliveryError(err, "email")
		return outcome
	}
	defer client.Close() //nolint:errcheck // a QUIT closes it too, unless the QUIT failed
	letter.send(ctx, client, limits, &outcome)
	if err := quit(ctx, client, limits.quit); err != nil && len(outcome.Accepted) > 0 {
		// The server has the message, so this is no failure of the send.
		slog.WarnContext(ctx, "the mail server's connection failed after it accepted a message", "error", err)
	}
	return outcome
}

// connectAndCompose returns a signed-in connection to cfg's mail server and the message to
// send on it. The message is written before the connection is opened, so nothing but the
// connection can fail while the server reads it.
func connectAndCompose(ctx context.Context, cfg SmtpConfig, limits emailTimeLimits, recipients []string, subject, htmlBody, textBody string) (*smtp.Client, *letter, error) {
	if cfg.Host == "" {
		return nil, nil, ErrNoMailServer
	}

	// Strip CR/LF from subject to prevent header injection.
	subject = strings.NewReplacer("\r", "", "\n", "").Replace(subject)

	m := mail.NewMsg()
	if err := m.FromFormat("CVErt Ops", cfg.From); err != nil {
		return nil, nil, fmt.Errorf("email send: set from: %w", err)
	}
	if len(recipients) == 1 {
		if err := m.To(recipients[0]); err != nil {
			return nil, nil, fmt.Errorf("email send: set to: %w", err)
		}
	} else {
		if err := m.Bcc(recipients...); err != nil {
			return nil, nil, fmt.Errorf("email send: set bcc: %w", err)
		}
		// go-mail's address headers cannot hold an empty group.
		m.SetGenHeader(mail.Header("To"), "undisclosed-recipients:;")
	}
	m.Subject(subject)
	m.SetBodyString(mail.TypeTextPlain, textBody)
	m.AddAlternativeString(mail.TypeTextHTML, htmlBody)

	l := &letter{}
	var err error
	if l.sender, err = m.GetSender(false); err != nil {
		return nil, nil, fmt.Errorf("email send: sender: %w", err)
	}
	if l.envelope, err = m.GetRecipients(); err != nil {
		return nil, nil, fmt.Errorf("email send: recipients: %w", err)
	}
	if _, err := m.WriteTo(&l.text); err != nil {
		return nil, nil, fmt.Errorf("email send: write message: %w", err)
	}

	client, err := connect(ctx, cfg, limits.dial)
	if err != nil {
		return nil, nil, err
	}
	return client, l, nil
}

// connect returns a connection to cfg's mail server that is ready for a message: greeted,
// encrypted as cfg.TLS says and signed in. All of it together takes at most limit.
func connect(ctx context.Context, cfg SmtpConfig, limit time.Duration) (*smtp.Client, error) {
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	// go-mail gives the connect, the greeting and the rest limit each, does not watch the
	// context after the connect, and leaves the connection open when a later step fails.
	var conn net.Conn
	stopWatching := func() bool { return true }
	c, err := newMailClient(cfg, mail.WithTimeout(limit), mail.WithDialContextFunc(
		func(dialCtx context.Context, network, address string) (net.Conn, error) {
			dialed, err := (&net.Dialer{}).DialContext(dialCtx, network, address)
			if err != nil {
				return nil, err
			}
			conn = dialed
			stopWatching = context.AfterFunc(ctx, func() { dialed.Close() }) //nolint:errcheck,gosec // ends the exchange
			return dialed, nil
		}))
	if err != nil {
		return nil, fmt.Errorf("email send: create client: %w", err)
	}
	client, err := c.DialToSMTPClientWithContext(ctx)
	if !stopWatching() { // the time is over, and the connection closed
		err = errorAfter(ctx.Err(), err)
	}
	if err != nil {
		if conn != nil {
			conn.Close() //nolint:errcheck,gosec // it is of no more use
		}
		return nil, fmt.Errorf("email send: dial failed: %w", err)
	}
	return client, nil
}

// errorAfter returns cause with what then failed because of it, if anything did.
func errorAfter(cause, failure error) error {
	if failure == nil {
		return cause
	}
	return fmt.Errorf("%w: %w", cause, failure)
}

// newMailClient returns a go-mail client for cfg's mail server with these further options.
func newMailClient(cfg SmtpConfig, opts ...mail.Option) (*mail.Client, error) {
	// WithTLSPortPolicy would connect to port 587 when cfg.Port is 25.
	policy := mail.TLSOpportunistic
	if cfg.TLS {
		policy = mail.TLSMandatory
	}
	opts = append(opts, mail.WithPort(cfg.Port), mail.WithTLSPolicy(policy))
	if cfg.Username != "" {
		opts = append(opts, mail.WithSMTPAuth(mail.SMTPAuthPlain))
		opts = append(opts, mail.WithUsername(cfg.Username))
		opts = append(opts, mail.WithPassword(cfg.Password))
	}
	return mail.NewClient(cfg.Host, opts...)
}

// letter is a message ready to send, with its envelope.
type letter struct {
	sender   string
	envelope []string // the recipients, each in angle brackets
	text     bytes.Buffer
}

// send sends l on client in one SMTP transaction and moves each recipient the server
// answers for out of outcome.Waiting, which holds the addresses of l.envelope. go-mail's own
// send gives up the whole message when the server refuses one recipient.
//
// The server says for each recipient whether it takes them (RFC 5321 section 3.3), and its
// answer to the text then holds for all it took. When it refuses or defers the sender or the
// text, nobody has the message. When the connection or the time ends after the whole text and
// before that answer, nobody can tell whether the server took it (RFC 1047): send counts it as
// not taken, so that a message can arrive twice but is never lost.
func (l *letter) send(ctx context.Context, client *smtp.Client, limits emailTimeLimits, outcome *EmailOutcome) {
	failed := func(step string, err error) {
		outcome.err = joinCauses(outcome.err, fmt.Errorf("%s: %w", step, err))
		code := smtpCode(err)
		outcome.permanent = code >= 500
		if code == 0 {
			// The connection failed or timed out: nothing more goes out on it, so that a
			// half-written message is never ended.
			client.Close() //nolint:errcheck,gosec // it has already failed
		}
	}
	stopAsking := time.Now().Add(limits.askRecipients)
	if err := allow(ctx, client, limits.envelope); err != nil {
		failed("connection", err)
		return
	}
	if err := client.Mail(l.sender); err != nil {
		failed("sender", err)
		return
	}

	var taken, waiting []string
	all := outcome.Waiting
	for i, address := range all {
		if i > 0 && time.Now().After(stopAsking) {
			outcome.err = joinCauses(outcome.err, fmt.Errorf("%d recipients not asked about within %v", len(all)-i, limits.askRecipients))
			waiting = append(waiting, all[i:]...)
			break
		}
		err := client.Rcpt(l.envelope[i])
		if err == nil {
			taken = append(taken, address)
			continue
		}
		code := smtpCode(err)
		if code == 0 { // the connection has ended
			outcome.Waiting = without(all, outcome.Refused)
			failed("recipient "+textclean.OneLine(address), err)
			return
		}
		outcome.err = joinCauses(outcome.err, fmt.Errorf("recipient %s: %w", textclean.OneLine(address), err))
		// A server out of room for recipients answers 452, and some answer 552, which is to
		// be read as 452 (RFC 5321 section 4.5.3.1.10).
		if code >= 500 && code != 552 {
			outcome.Refused = append(outcome.Refused, address)
		} else {
			outcome.deferred = true
			waiting = append(waiting, address)
		}
	}
	outcome.Waiting = without(all, outcome.Refused)
	if len(taken) == 0 {
		return
	}

	if err := allow(ctx, client, limits.message); err != nil {
		failed("connection", err)
		return
	}
	w, err := client.Data()
	if err != nil {
		failed("message", err)
		return
	}
	if _, err := w.Write(l.text.Bytes()); err != nil {
		failed("message", err)
		return
	}
	if err := w.Close(); err != nil {
		failed("message", err)
		return
	}
	outcome.Accepted, outcome.Waiting = taken, waiting
}

// allow gives the next exchanges on client limit from now, or less if ctx ends sooner.
func allow(ctx context.Context, client *smtp.Client, limit time.Duration) error {
	if end, ok := ctx.Deadline(); ok {
		limit = min(limit, time.Until(end))
	}
	return client.UpdateDeadline(limit)
}

// quit ends the session on client, waiting for the server's answer as allow says.
func quit(ctx context.Context, client *smtp.Client, limit time.Duration) error {
	if err := allow(ctx, client, limit); err != nil {
		return err
	}
	return client.Quit()
}

// smtpCode returns the reply code of an error that is an SMTP server's answer, or 0.
func smtpCode(err error) int {
	if reply, ok := errors.AsType[*textproto.Error](err); ok {
		return reply.Code
	}
	return 0
}

// joinCauses adds err to the causes of a send that did not reach everyone, on one line.
func joinCauses(causes, err error) error {
	if causes == nil {
		return fmt.Errorf("email send: %w", err)
	}
	return fmt.Errorf("%w; %w", causes, err)
}

// emailAddress returns a recipient's address without its display name.
func emailAddress(recipient string) string {
	parsed, err := netmail.ParseAddress(recipient)
	if err != nil {
		return recipient // refused before anything is sent
	}
	return parsed.Address
}

func emailAddresses(recipients []string) []string {
	addresses := make([]string, len(recipients))
	for i, r := range recipients {
		addresses[i] = emailAddress(r)
	}
	return addresses
}

// without returns the addresses that are not in excluded, ignoring letter case, which is
// how CheckEmailRecipients tells recipients apart.
func without(addresses, excluded []string) []string {
	return slices.DeleteFunc(slices.Clone(addresses), func(address string) bool {
		return containsAddress(excluded, address)
	})
}

func containsAddress(addresses []string, address string) bool {
	address = strings.ToLower(address)
	return slices.ContainsFunc(addresses, func(a string) bool { return strings.ToLower(a) == address })
}

// counted returns n with noun, which takes an s unless n is 1.
func counted(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}
