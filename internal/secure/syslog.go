// ABOUTME: Cross-platform syslog writer for forwarding security events to SIEM systems.
// ABOUTME: Supports JSON and CEF output formats over UDP or TCP connections.
package secure

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/scarson/cvert-ops/internal/config"
	"github.com/scarson/cvert-ops/internal/metrics"
)

const (
	// syslogQueueSize is how many events wait while the collector is slow or down.
	// Events beyond it are dropped.
	syslogQueueSize = 1000

	// syslogDialTimeout and syslogWriteTimeout bound one attempt to reach the collector.
	syslogDialTimeout  = 5 * time.Second
	syslogWriteTimeout = 5 * time.Second

	// The wait between attempts doubles from syslogRetryMin to syslogRetryMax.
	syslogRetryMin = 250 * time.Millisecond
	syslogRetryMax = 30 * time.Second

	// syslogDrainTimeout caps how long Close waits for queued events to be sent.
	syslogDrainTimeout = 3 * time.Second

	// syslogMaxDetails is the longest encoding of an event's details that is forwarded.
	// With the header and the other fields it fits the 2,048 bytes that RFC 5424 §6.1
	// says every receiver should accept. It also keeps the queue small.
	syslogMaxDetails = 1000

	// syslogTimestamp is RFC 5424's timestamp format, which allows six fraction digits.
	syslogTimestamp = "2006-01-02T15:04:05.000000Z07:00"
)

var (
	errSyslogQueueFull = errors.New("syslog queue is full")
	errSyslogClosed    = errors.New("syslog writer is closed")
)

// SyslogWriter sends security events to a remote syslog endpoint via UDP or TCP, as
// JSON or CEF (Common Event Format). Send only queues an event; one goroutine
// delivers the queue in order and reconnects when the collector goes away, so a slow
// or dead collector never holds up a caller.
//
// Every event that is not delivered is counted in metrics.SecurityEventsSyslogDropped,
// except one that syslog itself cannot report: neither UDP nor plain TCP syslog
// acknowledges messages, so what was in flight when a collector died is lost unnoticed.
type SyslogWriter struct {
	network string // "udp" or "tcp"
	address string
	format  string // "json" or "cef"

	queue chan syslogMessage
	// mu orders Send against Close, which closes queue.
	mu     sync.Mutex
	closed bool

	ctx    context.Context // cancelled when Close stops waiting
	cancel context.CancelFunc
	done   chan struct{} // closed when the delivery goroutine ends

	// conn is the open connection, or nil. Only the delivery goroutine uses the field.
	conn net.Conn
}

// syslogMessage is one formatted event waiting for delivery.
type syslogMessage struct {
	eventType string
	data      []byte
}

// NewSyslogWriter creates a SyslogWriter for the given address.
// The addr format is "udp://host:port" or "tcp://host:port".
// An empty addr returns (nil, nil), indicating syslog is disabled.
// The format must be "json" or "cef".
// The collector need not be up: the writer connects when it has an event to send. The
// caller must Close the writer.
func NewSyslogWriter(addr, format string) (*SyslogWriter, error) {
	if addr == "" {
		return nil, nil
	}

	if format != "json" && format != "cef" {
		return nil, fmt.Errorf("unsupported syslog format %q: must be \"json\" or \"cef\"", format)
	}

	network, address, err := config.ParseSyslogAddr(addr)
	if err != nil {
		return nil, err
	}

	ctx, cancel := context.WithCancel(context.Background())
	sw := &SyslogWriter{ //nolint:exhaustruct // conn is opened by the delivery goroutine
		network: network,
		address: address,
		format:  format,
		queue:   make(chan syslogMessage, syslogQueueSize),
		ctx:     ctx,
		cancel:  cancel,
		done:    make(chan struct{}),
	}
	go sw.run()
	return sw, nil
}

// Send formats the event and queues it for delivery. It never waits for the network.
// It returns an error, and counts the event as dropped, if the event cannot be
// formatted, the queue is full or the writer is closed.
// It is safe for concurrent use. Returns nil if the writer is nil (disabled).
func (sw *SyslogWriter) Send(event Event) error {
	if sw == nil {
		return nil
	}

	msg, err := sw.formatMessage(event)
	if err != nil {
		metrics.SecurityEventsSyslogDropped.Inc()
		return fmt.Errorf("format syslog message: %w", err)
	}

	if err := sw.enqueue(syslogMessage{eventType: event.Type, data: msg}); err != nil {
		metrics.SecurityEventsSyslogDropped.Inc()
		return err
	}
	return nil
}

func (sw *SyslogWriter) enqueue(m syslogMessage) error {
	sw.mu.Lock()
	defer sw.mu.Unlock()
	if sw.closed {
		return errSyslogClosed
	}
	select {
	case sw.queue <- m:
		return nil
	default:
		return errSyslogQueueFull
	}
}

// Close stops accepting events, waits up to syslogDrainTimeout for the queued ones to
// be sent, drops the rest and closes the connection. Closing again is harmless.
// Returns nil if the writer is nil (disabled).
func (sw *SyslogWriter) Close() error {
	if sw == nil {
		return nil
	}

	sw.mu.Lock()
	if !sw.closed {
		sw.closed = true
		close(sw.queue)
	}
	sw.mu.Unlock()

	select {
	case <-sw.done:
	case <-time.After(syslogDrainTimeout):
	}
	// Cancelling ends a dial, a write or a wait in progress, so run returns at once.
	sw.cancel()
	<-sw.done
	return nil
}

// run delivers queued events until Close closes the queue.
func (sw *SyslogWriter) run() {
	defer close(sw.done)
	defer sw.disconnect()
	abandoned := 0
	for m := range sw.queue {
		err := sw.deliver(m.data)
		if err == nil {
			continue
		}
		metrics.SecurityEventsSyslogDropped.Inc()
		if sw.ctx.Err() != nil {
			// Close gave up on the queue, which can hold many events: log them once.
			abandoned++
			continue
		}
		slog.Error("security event not forwarded to syslog",
			"event_type", m.eventType,
			"error", err,
		)
	}
	if abandoned > 0 {
		slog.Error("syslog writer closed with undelivered security events", "count", abandoned)
	}
}

// deliver sends one message, reconnecting as needed, and returns an error only when it
// gives up. Over TCP it keeps trying until Close stops it: a failed write means the
// connection is gone. Over UDP a second failure can be the message's own, such as one
// too long for a datagram, so it does not hold up the events behind it.
func (sw *SyslogWriter) deliver(msg []byte) error {
	wait := syslogRetryMin
	for attempt := 1; ; attempt++ {
		err := sw.write(msg)
		if err == nil {
			return nil
		}
		if sw.ctx.Err() != nil || (sw.network == "udp" && attempt == 2) {
			return err
		}
		if attempt == 1 {
			// The collector may only have closed this connection: reconnect at once.
			continue
		}
		slog.Warn("syslog endpoint unreachable, retrying",
			"address", sw.address,
			"retry_in", wait.String(),
			"queued_events", len(sw.queue),
			"error", err,
		)
		select {
		case <-sw.ctx.Done():
			return err
		case <-time.After(wait):
		}
		wait = min(wait*2, syslogRetryMax)
	}
}

// write sends one message on the open connection, connecting first if there is none.
// It drops the connection if the write fails.
func (sw *SyslogWriter) write(msg []byte) error {
	if sw.conn == nil {
		if err := sw.connect(); err != nil {
			return err
		}
	}
	if err := sw.conn.SetWriteDeadline(time.Now().Add(syslogWriteTimeout)); err != nil {
		sw.disconnect()
		return fmt.Errorf("set syslog write deadline: %w", err)
	}
	if _, err := sw.conn.Write(msg); err != nil {
		sw.disconnect()
		return fmt.Errorf("write syslog: %w", err)
	}
	return nil
}

func (sw *SyslogWriter) connect() error {
	dialer := net.Dialer{Timeout: syslogDialTimeout} //nolint:exhaustruct // defaults otherwise
	conn, err := dialer.DialContext(sw.ctx, sw.network, sw.address)
	if err != nil {
		return fmt.Errorf("dial syslog: %w", err)
	}
	unwatch := context.AfterFunc(sw.ctx, func() { _ = conn.Close() })
	if sw.network == "tcp" {
		// A write to a connection the collector has closed succeeds locally and the
		// message is lost, so watch for the end of the stream and close our side: the
		// next write then fails and reconnects. Collectors send nothing back.
		go func() {
			_, _ = io.Copy(io.Discard, conn)
			_ = conn.Close()
		}()
	}
	sw.conn = &syslogConn{Conn: conn, unwatch: unwatch}
	return nil
}

func (sw *SyslogWriter) disconnect() {
	if sw.conn != nil {
		_ = sw.conn.Close()
		sw.conn = nil
	}
}

// syslogConn is a connection that Close's cancellation also closes.
type syslogConn struct {
	net.Conn
	unwatch func() bool
}

func (c *syslogConn) Close() error {
	c.unwatch()
	return c.Conn.Close()
}

// syslogPriority returns the syslog priority value (facility * 8 + severity).
// Uses facility 10 (security/authorization, LOG_AUTHPRIV).
func syslogPriority(severity string) int {
	// Facility 10 = security/authorization messages (LOG_AUTHPRIV = 80)
	facility := 80
	var sev int
	switch severity {
	case SeverityCritical:
		sev = 2 // Critical
	case SeverityWarning:
		sev = 4 // Warning
	default:
		sev = 6 // Informational
	}
	return facility + sev
}

// syslogHostname returns this host's name, or RFC 5424's "-" if it is unknown.
func syslogHostname() string {
	name, err := os.Hostname()
	if err != nil || name == "" {
		return "-"
	}
	return name
}

// formatMessage produces the syslog-formatted message bytes for the given event.
func (sw *SyslogWriter) formatMessage(event Event) ([]byte, error) {
	format := formatJSON
	if sw.format == "cef" {
		format = formatCEF
	}
	payload, err := format(event)
	if err != nil {
		return nil, err
	}

	// RFC 5424 §6: <priority>version timestamp hostname application process-ID message-ID
	// structured-data message, with "-" for a field that is not given.
	msg := fmt.Sprintf("<%d>1 %s %s cvert-ops %d - - %s", syslogPriority(event.Severity),
		time.Now().UTC().Format(syslogTimestamp), syslogHostname(), os.Getpid(), payload)
	if sw.network == "tcp" {
		// RFC 6587 §3.4.2: a line feed ends each message on a TCP stream. Neither payload
		// format leaves a line feed inside a message, so the delimiter is unambiguous.
		msg += "\n"
	}
	return []byte(msg), nil
}

// syslogEvent is the JSON structure emitted for JSON-format syslog messages.
type syslogEvent struct {
	Timestamp  string          `json:"timestamp"`
	EventType  string          `json:"event_type"`
	Severity   string          `json:"severity"`
	ActorIP    string          `json:"actor_ip,omitempty"`
	ActorEmail string          `json:"actor_email,omitempty"`
	UserID     string          `json:"user_id,omitempty"`
	OrgID      string          `json:"org_id,omitempty"`
	Details    json.RawMessage `json:"details,omitempty"`
}

// encodeDetails returns an event's details as a JSON object, or nil if it has none. In
// place of details longer than syslogMaxDetails it returns an object that says so: they can
// hold text a user chose, which must not make the event too long to arrive.
func encodeDetails(details map[string]any) (json.RawMessage, error) {
	if len(details) == 0 {
		return nil, nil
	}
	encoded, err := json.Marshal(details)
	if err != nil {
		return nil, fmt.Errorf("encode event details: %w", err)
	}
	if len(encoded) > syslogMaxDetails {
		return json.RawMessage(fmt.Sprintf(`{"omitted":"%d bytes, see the event in the database"}`, len(encoded))), nil
	}
	return encoded, nil
}

func formatJSON(event Event) (string, error) {
	details, err := encodeDetails(event.Details)
	if err != nil {
		return "", err
	}
	se := syslogEvent{
		Timestamp:  time.Now().UTC().Format(time.RFC3339),
		EventType:  event.Type,
		Severity:   event.Severity,
		ActorIP:    event.ActorIP,
		ActorEmail: event.ActorEmail,
		Details:    details,
	}
	if event.UserID != nil {
		se.UserID = event.UserID.String()
	}
	if event.OrgID != nil {
		se.OrgID = event.OrgID.String()
	}
	encoded, err := json.Marshal(se)
	if err != nil {
		return "", fmt.Errorf("encode event: %w", err)
	}
	return string(encoded), nil
}

// cefSeverity maps internal severity to CEF numeric severity (0-10).
func cefSeverity(severity string) int {
	switch severity {
	case SeverityCritical:
		return 9
	case SeverityWarning:
		return 6
	default:
		return 3
	}
}

func formatCEF(event Event) (string, error) {
	// CEF:Version|Device Vendor|Device Product|Device Version|Signature ID|Name|Severity|Extensions
	sevNum := cefSeverity(event.Severity)

	details, err := encodeDetails(event.Details)
	if err != nil {
		return "", err
	}

	var ext []string
	add := func(key, value string) {
		ext = append(ext, key+"="+cefExtensionEscaper.Replace(cefText(value)))
	}
	if event.ActorIP != "" {
		add("src", event.ActorIP)
	}
	if event.ActorEmail != "" {
		add("suser", event.ActorEmail)
	}
	if event.UserID != nil {
		add("suid", event.UserID.String())
	}
	if event.OrgID != nil {
		add("cs1Label", "org_id")
		add("cs1", event.OrgID.String())
	}
	if details != nil {
		add("cs2Label", "details")
		add("cs2", string(details))
	}

	return fmt.Sprintf("CEF:0|CVErt-Ops|Security|1.0|%s|%s|%d|%s",
		cefHeaderEscaper.Replace(cefText(event.Type)),
		cefHeaderEscaper.Replace(cefText(event.Type)),
		sevNum,
		strings.Join(ext, " "),
	), nil
}

// cefText replaces the characters CEF cannot escape and a collector may take for the end of
// a message or a line: control characters except CR and LF, and the Unicode line and
// paragraph separators, by a space, and invalid UTF-8 by U+FFFD.
func cefText(s string) string {
	return strings.Map(func(r rune) rune {
		if r != '\r' && r != '\n' && (unicode.IsControl(r) || r == '\u2028' || r == '\u2029') {
			return ' '
		}
		return r
	}, s)
}

// cefHeaderEscaper escapes a CEF header field: backslash and pipe. The header is a
// single line, so a newline becomes a space.
var cefHeaderEscaper = strings.NewReplacer(`\`, `\\`, `|`, `\|`, "\r\n", " ", "\r", " ", "\n", " ")

// cefExtensionEscaper escapes a CEF extension value: backslash, equals sign, and
// newlines as \r and \n.
var cefExtensionEscaper = strings.NewReplacer(`\`, `\\`, `=`, `\=`, "\r", `\r`, "\n", `\n`)
