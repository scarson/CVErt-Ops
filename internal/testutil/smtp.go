// ABOUTME: Test helpers for email integration tests: an Inbucket SMTP sink, shared per test
// ABOUTME: binary (SharedSMTP) or per test (NewTestSMTP), with a private mailbox per test and its readers.
package testutil

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/inbucket"
)

// inbucketImage is the Inbucket image every SMTP sink runs.
const inbucketImage = "inbucket/inbucket:sha-2d409bb"

// TestSMTP holds connection details for an Inbucket SMTP test server.
type TestSMTP struct {
	Host   string
	Port   int
	WebURL string
}

// NewTestSMTP starts an Inbucket container and returns the SMTP connection details.
// The container is cleaned up via t.Cleanup.
func NewTestSMTP(t *testing.T) *TestSMTP {
	t.Helper()
	ctx := context.Background()

	ctr, err := inbucket.Run(ctx, inbucketImage, ownedContainer(t))
	// Run returns a container that was created but never became ready
	// together with the error, so termination is registered first.
	if ctr != nil {
		t.Cleanup(func() {
			if err := ctr.Terminate(ctx); err != nil {
				t.Logf("terminate inbucket container: %v", err)
			}
		})
	}
	if err != nil {
		t.Fatalf("start inbucket container: %v", err)
	}

	info, err := smtpInfo(ctx, ctr)
	if err != nil {
		t.Fatal(err)
	}
	return info
}

// smtpInfo reads a running Inbucket container's SMTP address and web URL.
func smtpInfo(ctx context.Context, ctr *inbucket.InbucketContainer) (*TestSMTP, error) {
	smtpURL, err := ctr.SmtpConnection(ctx)
	if err != nil {
		return nil, fmt.Errorf("get inbucket SMTP connection: %w", err)
	}
	host, portStr, err := net.SplitHostPort(smtpURL)
	if err != nil {
		return nil, fmt.Errorf("parse SMTP connection %q: %w", smtpURL, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return nil, fmt.Errorf("parse SMTP port %q: %w", portStr, err)
	}
	webURL, err := ctr.WebInterface(ctx)
	if err != nil {
		return nil, fmt.Errorf("get inbucket web interface: %w", err)
	}
	return &TestSMTP{Host: host, Port: port, WebURL: webURL}, nil
}

// smtpSink is an Inbucket container and its connection details.
type smtpSink struct {
	ctr  *inbucket.InbucketContainer
	info *TestSMTP
}

// smtpShare starts one sink on first use and returns it, or its start error, to
// every caller. Tests build their own with a fake start; the binary's is
// sharedSMTP.
type smtpShare struct {
	start func(ctx context.Context) (*smtpSink, error)
	once  sync.Once
	sink  *smtpSink // nil until a start succeeded; Run terminates it
	err   error
}

// sharedSMTP is the test binary's SMTP sink, started by the first SharedSMTP.
var sharedSMTP = &smtpShare{start: func(ctx context.Context) (*smtpSink, error) { return startSMTP(ctx) }}

// errSMTPStartInterrupted is the result left behind if the start panics: the
// Once is done either way, and no caller may then see a nil sink as success.
var errSMTPStartInterrupted = errors.New("shared SMTP sink start did not finish")

// get starts the sink on the first call and returns that start's result to all.
func (s *smtpShare) get(ctx context.Context) (*smtpSink, error) {
	s.once.Do(func() {
		s.err = errSMTPStartInterrupted
		s.sink, s.err = s.start(ctx)
	})
	return s.sink, s.err
}

// SharedSMTP returns the test binary's Inbucket SMTP sink, starting it on first
// use. Every caller gets the same server and its connection details, which are
// read-only; tests are kept apart by the separate mailboxes NewMailbox hands
// out. The container is terminated by Run, so the package's TestMain must call
// Run.
func SharedSMTP(t *testing.T) *TestSMTP {
	t.Helper()
	info, err := sharedSMTPInfo()
	if err != nil {
		t.Fatalf("shared SMTP sink: %v", err)
	}
	return info
}

// sharedSMTPInfo checks that TestMain called Run, then returns the binary's sink.
func sharedSMTPInfo() (*TestSMTP, error) {
	if err := checkRunner(); err != nil {
		return nil, err
	}
	sink, err := sharedSMTP.get(context.Background())
	if err != nil {
		return nil, err
	}
	return sink.info, nil
}

// startSMTP starts an owner-labelled Inbucket container. A container that was
// created but did not become ready, or whose connection details cannot be read,
// is terminated before the error is returned.
func startSMTP(ctx context.Context, opts ...testcontainers.ContainerCustomizer) (*smtpSink, error) {
	owner, err := OwnerOption()
	if err != nil {
		return nil, err
	}
	ctr, err := inbucket.Run(ctx, inbucketImage, append([]testcontainers.ContainerCustomizer{owner}, opts...)...)
	started := false
	if ctr != nil {
		defer func() {
			if started {
				return
			}
			// A fresh context: Terminate passes it to the container removal.
			termCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			if termErr := ctr.Terminate(termCtx); termErr != nil {
				fmt.Fprintf(os.Stderr, "testutil: terminate inbucket container that failed to start: %v\n", termErr)
			}
		}()
	}
	if err != nil {
		return nil, fmt.Errorf("start inbucket container: %w", err)
	}
	info, err := smtpInfo(ctx, ctr)
	if err != nil {
		return nil, err
	}
	started = true
	return &smtpSink{ctr: ctr, info: info}, nil
}

// Mailbox is one test's private Inbucket mailbox: Address receives mail, and
// the readers below read it.
type Mailbox struct {
	Address string // <Name>@cvert-ops.test
	Name    string // the address's local part, which Inbucket names the mailbox by
	webURL  string
}

// NewMailbox returns a new mailbox: its local part is "mbx" plus 16 random hex
// digits (64 random bits), so two calls, in this or another run, share a
// mailbox only with negligible probability. Inbucket names a mailbox by the
// local part, lower-cased, so the domain plays no part in isolation.
func (s *TestSMTP) NewMailbox(t *testing.T) Mailbox {
	t.Helper()
	suffix := make([]byte, 8)
	if _, err := rand.Read(suffix); err != nil {
		t.Fatalf("mailbox name: %v", err)
	}
	name := "mbx" + hex.EncodeToString(suffix)
	return Mailbox{Address: name + "@cvert-ops.test", Name: name, webURL: s.WebURL}
}

// InboxMessage is a message summary from Inbucket's list API.
type InboxMessage struct {
	ID      string `json:"id"`
	Subject string `json:"subject"`
}

// InboxMessageDetail is one message from Inbucket's get API.
type InboxMessageDetail struct {
	ID      string              `json:"id"`
	Subject string              `json:"subject"`
	Headers map[string][]string `json:"header"`
	Body    InboxMessageBody    `json:"body"`
}

// InboxMessageBody is a message's text and HTML parts, as Inbucket decodes them.
type InboxMessageBody struct {
	Text string `json:"text"`
	HTML string `json:"html"`
}

// mailboxWait is how long WaitForMessages waits in all. The sink is shared by
// every parallel test in the binary, so delivery can lag under load.
const mailboxWait = 10 * time.Second

// ListMessages returns a single snapshot of the mailbox's messages, without
// waiting for any to arrive.
func (m Mailbox) ListMessages(t *testing.T) []InboxMessage {
	t.Helper()
	msgs, err := listMessages(context.Background(), m.webURL, m.Name)
	if err != nil {
		t.Fatalf("list mailbox %s: %v", m.Name, err)
	}
	return msgs
}

// WaitForMessages waits until the mailbox holds at least n messages and returns
// them, failing the test after 10 s.
func (m Mailbox) WaitForMessages(t *testing.T, n int) []InboxMessage {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), mailboxWait)
	defer cancel()
	msgs, err := waitForMessages(ctx, m.webURL, m.Name, n)
	if err != nil {
		t.Fatalf("wait for mail: %v", err)
	}
	return msgs
}

// Message returns one message of the mailbox, headers included.
func (m Mailbox) Message(t *testing.T, id string) InboxMessageDetail {
	t.Helper()
	msg, err := fetchMessage(context.Background(), m.webURL, m.Name, id)
	if err != nil {
		t.Fatalf("read message %s of mailbox %s: %v", id, m.Name, err)
	}
	return msg
}

// waitForMessages lists the mailbox until it holds at least n messages or ctx
// ends. However ctx ends, during a request or between them, the error names the
// mailbox and the counts and wraps ctx's error; any other read error also names
// the mailbox.
func waitForMessages(ctx context.Context, webURL, name string, n int) ([]InboxMessage, error) {
	seen := 0
	for {
		msgs, err := listMessages(ctx, webURL, name)
		switch {
		case err == nil && len(msgs) >= n:
			return msgs, nil
		case err == nil:
			seen = len(msgs)
		case ctx.Err() == nil:
			return nil, fmt.Errorf("mailbox %s: %w", name, err)
		}
		timer := time.NewTimer(100 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, fmt.Errorf("mailbox %s: want %d messages, saw %d: %w", name, n, seen, ctx.Err())
		case <-timer.C:
		}
	}
}

// listMessages reads the mailbox's message summaries. Inbucket answers 200 and
// an empty list for an empty mailbox.
func listMessages(ctx context.Context, webURL, name string) ([]InboxMessage, error) {
	var msgs []InboxMessage
	if err := getJSON(ctx, fmt.Sprintf("%s/api/v1/mailbox/%s", webURL, name), &msgs); err != nil {
		return nil, err
	}
	return msgs, nil
}

// fetchMessage reads one message. Inbucket answers 404 for a missing one.
func fetchMessage(ctx context.Context, webURL, name, id string) (InboxMessageDetail, error) {
	var msg InboxMessageDetail
	err := getJSON(ctx, fmt.Sprintf("%s/api/v1/mailbox/%s/%s", webURL, name, id), &msg)
	return msg, err
}

// getJSON decodes the JSON body of a GET that must answer 200, with each request
// limited to 5 s.
func getJSON(ctx context.Context, url string, into any) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(req) //nolint:gosec // G704: URL is the test container's or httptest server's, not user input
	if err != nil {
		return err
	}
	defer resp.Body.Close() //nolint:errcheck // read-only response body
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s: status %d", url, resp.StatusCode)
	}
	return json.NewDecoder(resp.Body).Decode(into)
}
