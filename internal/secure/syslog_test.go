// ABOUTME: Tests for SyslogWriter — verifies JSON and CEF syslog output over UDP/TCP.
// ABOUTME: Uses local UDP/TCP listeners to capture and validate emitted syslog messages.
package secure

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/scarson/cvert-ops/internal/metrics"
	apptestutil "github.com/scarson/cvert-ops/internal/testutil"
)

func TestSyslogWriter_Disabled(t *testing.T) {
	t.Parallel()
	sw, err := NewSyslogWriter("", "json")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if sw != nil {
		t.Fatal("expected nil SyslogWriter for empty addr")
	}
}

func TestSyslogWriter_InvalidScheme(t *testing.T) {
	t.Parallel()
	_, err := NewSyslogWriter("http://localhost:514", "json")
	if err == nil {
		t.Fatal("expected error for unsupported scheme")
	}
}

func TestSyslogWriter_InvalidFormat(t *testing.T) {
	t.Parallel()
	_, err := NewSyslogWriter("udp://localhost:514", "xml")
	if err == nil {
		t.Fatal("expected error for unsupported format")
	}
}

func TestSyslogWriter_SendsEvent_JSON(t *testing.T) {
	t.Parallel()
	// Start a UDP listener.
	conn, err := net.ListenPacket("udp", "127.0.0.1:0") //nolint:noctx // test listener, not user-controlled
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	defer conn.Close()

	addr := conn.LocalAddr().String()
	sw, err := NewSyslogWriter(fmt.Sprintf("udp://%s", addr), "json")
	if err != nil {
		t.Fatalf("new syslog writer: %v", err)
	}
	defer sw.Close()

	userID := uuid.New()
	orgID := uuid.New()
	event := Event{
		Type:       EventAuthLoginFailed,
		Severity:   SeverityWarning,
		ActorIP:    "10.0.0.1",
		ActorEmail: "user@example.com",
		UserID:     &userID,
		OrgID:      &orgID,
		Details:    map[string]any{"reason": "bad password"},
	}

	if err := sw.Send(event); err != nil {
		t.Fatalf("send: %v", err)
	}

	buf := make([]byte, 4096)
	conn.SetReadDeadline(time.Now().Add(2 * time.Second)) //nolint:gosec // G104: test helper, error is not critical
	n, _, err := conn.ReadFrom(buf)
	if err != nil {
		t.Fatalf("read from udp: %v", err)
	}

	payload := string(buf[:n])

	// The payload should contain a syslog header followed by JSON.
	// Find the JSON portion (starts with '{').
	jsonIdx := strings.Index(payload, "{")
	if jsonIdx < 0 {
		t.Fatalf("no JSON found in syslog message: %q", payload)
	}

	var parsed map[string]any
	if err := json.Unmarshal([]byte(payload[jsonIdx:]), &parsed); err != nil {
		t.Fatalf("unmarshal JSON payload: %v (raw: %q)", err, payload[jsonIdx:])
	}

	if parsed["event_type"] != EventAuthLoginFailed {
		t.Errorf("event_type = %v, want %v", parsed["event_type"], EventAuthLoginFailed)
	}
	if parsed["severity"] != SeverityWarning {
		t.Errorf("severity = %v, want %v", parsed["severity"], SeverityWarning)
	}
	if parsed["actor_ip"] != "10.0.0.1" {
		t.Errorf("actor_ip = %v, want 10.0.0.1", parsed["actor_ip"])
	}
	if parsed["actor_email"] != "user@example.com" {
		t.Errorf("actor_email = %v, want user@example.com", parsed["actor_email"])
	}
}

func TestSyslogWriter_CEFFormat(t *testing.T) {
	t.Parallel()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0") //nolint:noctx // test listener, not user-controlled
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	defer conn.Close()

	addr := conn.LocalAddr().String()
	sw, err := NewSyslogWriter(fmt.Sprintf("udp://%s", addr), "cef")
	if err != nil {
		t.Fatalf("new syslog writer: %v", err)
	}
	defer sw.Close()

	event := Event{
		Type:       EventAuthLoginFailed,
		Severity:   SeverityWarning,
		ActorIP:    "10.0.0.5",
		ActorEmail: "attacker@evil.com",
		Details:    map[string]any{"reason": "brute force"},
	}

	if err := sw.Send(event); err != nil {
		t.Fatalf("send: %v", err)
	}

	buf := make([]byte, 4096)
	conn.SetReadDeadline(time.Now().Add(2 * time.Second)) //nolint:gosec // G104: test helper, error is not critical
	n, _, err := conn.ReadFrom(buf)
	if err != nil {
		t.Fatalf("read from udp: %v", err)
	}

	payload := string(buf[:n])

	// CEF format: CEF:0|CVErt-Ops|Security|1.0|<event_type>|<event_type>|<severity_num>|...
	if !strings.Contains(payload, "CEF:0|CVErt-Ops|Security|1.0|") {
		t.Errorf("missing CEF header in payload: %q", payload)
	}
	if !strings.Contains(payload, EventAuthLoginFailed) {
		t.Errorf("missing event type in CEF payload: %q", payload)
	}
	if !strings.Contains(payload, "src=10.0.0.5") {
		t.Errorf("missing src IP in CEF payload: %q", payload)
	}
	if !strings.Contains(payload, "suser=attacker@evil.com") {
		t.Errorf("missing suser in CEF payload: %q", payload)
	}
}

func TestSyslogWriter_TCP(t *testing.T) {
	t.Parallel()
	ln, err := net.Listen("tcp", "127.0.0.1:0") //nolint:noctx // test listener, not user-controlled
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	defer ln.Close()

	addr := ln.Addr().String()

	// Accept connections in a goroutine.
	resultCh := make(chan string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 4096)
		c.SetReadDeadline(time.Now().Add(2 * time.Second)) //nolint:gosec // G104: test helper, error is not critical
		n, _ := c.Read(buf)
		resultCh <- string(buf[:n])
	}()

	sw, err := NewSyslogWriter(fmt.Sprintf("tcp://%s", addr), "json")
	if err != nil {
		t.Fatalf("new syslog writer: %v", err)
	}
	defer sw.Close()

	event := Event{
		Type:     EventAuthLoginSuccess,
		Severity: SeverityInfo,
		ActorIP:  "192.168.1.1",
	}

	if err := sw.Send(event); err != nil {
		t.Fatalf("send: %v", err)
	}

	select {
	case payload := <-resultCh:
		if !strings.Contains(payload, EventAuthLoginSuccess) {
			t.Errorf("TCP payload missing event type: %q", payload)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timeout waiting for TCP syslog message")
	}
}

// syslogEventTypes reads n newline-terminated JSON syslog messages from r and returns
// their event types.
func syslogEventTypes(t *testing.T, r *bufio.Reader, n int) []string {
	t.Helper()
	var types []string
	for range n {
		line, err := r.ReadString('\n')
		if err != nil {
			t.Fatalf("read message %d: %v (got %q)", len(types)+1, err, line)
		}
		_, payload, ok := strings.Cut(line, " - - ")
		if !ok {
			t.Fatalf("message %q has no syslog header", line)
		}
		var event syslogEvent
		if err := json.Unmarshal([]byte(payload), &event); err != nil {
			t.Fatalf("message %q is not one JSON event: %v", line, err)
		}
		types = append(types, event.EventType)
	}
	return types
}

// acceptSyslog accepts one connection on ln and returns it with a reader. Both the
// accept and the reads fail after ten seconds.
func acceptSyslog(t *testing.T, ln net.Listener) (net.Conn, *bufio.Reader) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	if err := ln.(*net.TCPListener).SetDeadline(deadline); err != nil {
		t.Fatalf("set accept deadline: %v", err)
	}
	conn, err := ln.Accept()
	if err != nil {
		t.Fatalf("accept: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if err := conn.SetReadDeadline(deadline); err != nil {
		t.Fatalf("set read deadline: %v", err)
	}
	return conn, bufio.NewReader(conn)
}

func listenSyslog(t *testing.T, addr string) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", addr) //nolint:noctx // test listener, not user-controlled
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	return ln
}

// stoppedCollector returns the address of a TCP collector that has stopped: connections
// to it are refused until the test listens on it again. A connection the collector
// accepted stays open until the test ends. That keeps the port in use, so the system does
// not give it to another test's server or client in the meantime.
func stoppedCollector(t *testing.T) string {
	t.Helper()
	ln := listenSyslog(t, "127.0.0.1:0")
	addr := ln.Addr().String()
	client, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", addr)
	if err != nil {
		t.Fatalf("dial the collector: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })
	acceptSyslog(t, ln)
	if err := ln.Close(); err != nil {
		t.Fatalf("close listener: %v", err)
	}
	return addr
}

func newTestSyslogWriter(t *testing.T, addr, format string) *SyslogWriter {
	t.Helper()
	sw, err := NewSyslogWriter(addr, format)
	if err != nil {
		t.Fatalf("new syslog writer: %v", err)
	}
	t.Cleanup(func() { _ = sw.Close() })
	return sw
}

func mustSend(t *testing.T, sw *SyslogWriter, event Event) {
	t.Helper()
	if err := sw.Send(event); err != nil {
		t.Fatalf("send: %v", err)
	}
}

// TestSyslogWriter_TCPMessagesAreDelimited sends events back to back on one connection.
// The second holds newlines, which must not split it.
func TestSyslogWriter_TCPMessagesAreDelimited(t *testing.T) {
	t.Parallel()
	ln := listenSyslog(t, "127.0.0.1:0")
	sw := newTestSyslogWriter(t, "tcp://"+ln.Addr().String(), "json")

	mustSend(t, sw, Event{Type: "first"})
	mustSend(t, sw, Event{Type: "second", ActorEmail: "a\r\n<82>forged"})
	mustSend(t, sw, Event{Type: "third"})

	_, r := acceptSyslog(t, ln)
	if got, want := syslogEventTypes(t, r, 3), []string{"first", "second", "third"}; !slices.Equal(got, want) {
		t.Errorf("events = %v, want %v", got, want)
	}
}

// TestSyslogWriter_ReconnectsAfterCollectorRestart restarts the collector on the same
// address and sends while it is down. The connection the first collector accepted, which
// it ends first, keeps the port in use meanwhile, as in stoppedCollector.
func TestSyslogWriter_ReconnectsAfterCollectorRestart(t *testing.T) {
	t.Parallel()
	ln := listenSyslog(t, "127.0.0.1:0")
	addr := ln.Addr().String()
	sw := newTestSyslogWriter(t, "tcp://"+addr, "json")

	mustSend(t, sw, Event{Type: "before"})
	conn, r := acceptSyslog(t, ln)
	if got := syslogEventTypes(t, r, 1); got[0] != "before" {
		t.Fatalf("event = %v, want before", got)
	}
	if err := ln.Close(); err != nil {
		t.Fatalf("close listener: %v", err)
	}
	if err := conn.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatalf("end the collector's stream: %v", err)
	}
	// The writer closes its side when the collector ends the stream.
	if _, err := r.ReadByte(); !errors.Is(err, io.EOF) {
		t.Fatalf("read after the collector ended its stream: %v, want EOF", err)
	}

	mustSend(t, sw, Event{Type: "during"})
	mustSend(t, sw, Event{Type: "during-second"})
	_, r = acceptSyslog(t, listenSyslog(t, addr))
	if got, want := syslogEventTypes(t, r, 2), []string{"during", "during-second"}; !slices.Equal(got, want) {
		t.Errorf("events after the restart = %v, want %v", got, want)
	}
}

// TestSyslogWriter_CollectorDownAtStart starts the collector after the writer has logged
// that it could not connect. It is serial: it captures the process-wide default logger.
func TestSyslogWriter_CollectorDownAtStart(t *testing.T) {
	logs := apptestutil.CaptureDefaultLog(t, apptestutil.JSONLog, nil)
	addr := stoppedCollector(t)
	sw := newTestSyslogWriter(t, "tcp://"+addr, "json")

	mustSend(t, sw, Event{Type: "early"})
	for deadline := time.Now().Add(10 * time.Second); len(logs.JSONRecords(t, "address", addr)) == 0; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("the writer logged no failed attempt to reach the collector:\n%s", logs)
		}
	}
	_, r := acceptSyslog(t, listenSyslog(t, addr))
	if got := syslogEventTypes(t, r, 1); got[0] != "early" {
		t.Errorf("event = %v, want early", got)
	}
}

// TestSyslogWriter_FullQueueDropsAndCounts sends more events than the queue holds to a
// collector that is down. It is serial: it reads the process-wide drop counter.
func TestSyslogWriter_FullQueueDropsAndCounts(t *testing.T) {
	// Nothing listens on port 1. A port that a closed listener had can belong to a server
	// of another package's tests, which run at the same time.
	sw := newTestSyslogWriter(t, "tcp://127.0.0.1:1", "json")
	before := testutil.ToFloat64(metrics.SecurityEventsSyslogDropped)

	// One event may have left the queue for the delivery that is being retried.
	const extra = 5
	var refused int
	for range syslogQueueSize + 1 + extra {
		if err := sw.Send(Event{Type: "burst"}); err != nil {
			if !errors.Is(err, errSyslogQueueFull) {
				t.Fatalf("send error = %v, want %v", err, errSyslogQueueFull)
			}
			refused++
		}
	}
	if refused < extra || refused > extra+1 {
		t.Errorf("refused %d events, want %d or %d", refused, extra, extra+1)
	}
	if got := testutil.ToFloat64(metrics.SecurityEventsSyslogDropped) - before; got != float64(refused) {
		t.Errorf("dropped counter rose by %v, want %d", got, refused)
	}

	// Close gives up on the rest, and each is counted too.
	if err := sw.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if got, want := testutil.ToFloat64(metrics.SecurityEventsSyslogDropped)-before, float64(syslogQueueSize+1+extra); got != want {
		t.Errorf("dropped counter rose by %v after Close, want %v", got, want)
	}
	if err := sw.Send(Event{Type: "late"}); !errors.Is(err, errSyslogClosed) {
		t.Errorf("send after Close: error = %v, want %v", err, errSyslogClosed)
	}
}

// TestSyslogWriter_CloseIsBoundedWhenCollectorStalls connects to a collector that never
// reads, so writes block once the socket buffers are full.
func TestSyslogWriter_CloseIsBoundedWhenCollectorStalls(t *testing.T) {
	t.Parallel()
	ln := listenSyslog(t, "127.0.0.1:0")
	sw := newTestSyslogWriter(t, "tcp://"+ln.Addr().String(), "json")
	for range 64 {
		if err := sw.enqueue(syslogMessage{eventType: "large", data: make([]byte, 1<<20)}); err != nil {
			t.Fatalf("enqueue: %v", err)
		}
	}

	start := time.Now()
	if err := sw.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if elapsed := time.Since(start); elapsed > syslogDrainTimeout+2*time.Second {
		t.Errorf("Close took %v, want about %v at most", elapsed, syslogDrainTimeout)
	}
}

// TestSyslogWriter_CloseSendsQueuedEvents closes right after sending.
func TestSyslogWriter_CloseSendsQueuedEvents(t *testing.T) {
	t.Parallel()
	ln := listenSyslog(t, "127.0.0.1:0")
	sw := newTestSyslogWriter(t, "tcp://"+ln.Addr().String(), "json")
	want := make([]string, 50)
	for i := range want {
		want[i] = fmt.Sprintf("event-%d", i)
		mustSend(t, sw, Event{Type: want[i]})
	}
	if err := sw.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	_, r := acceptSyslog(t, ln)
	if got := syslogEventTypes(t, r, len(want)); !slices.Equal(got, want) {
		t.Errorf("events = %v, want %v", got, want)
	}
}

func TestNewSyslogWriter_RefusesAddressWithoutHostOrPort(t *testing.T) {
	t.Parallel()
	for _, addr := range []string{"tcp://", "tcp://collector", "udp://:514", "collector:514"} {
		if sw, err := NewSyslogWriter(addr, "json"); err == nil {
			_ = sw.Close()
			t.Errorf("NewSyslogWriter(%q) succeeded, want an error", addr)
		}
	}
}

// TestFormatCEF_Escaping covers the characters the CEF specification escapes: backslash
// and pipe in the header, backslash, equals sign and newlines in extension values. The
// header is one line and has no encoding for a newline.
func TestFormatCEF_Escaping(t *testing.T) {
	t.Parallel()
	got := mustFormatCEF(t, Event{
		Type:       "a|b\\c=d\r\ne",
		Severity:   SeverityInfo,
		ActorIP:    "10.0.0.1",
		ActorEmail: "x|y\\z=1\r\nCEF:0|forged\ntail",
	})
	want := `CEF:0|CVErt-Ops|Security|1.0|a\|b\\c=d e|a\|b\\c=d e|3|` +
		`src=10.0.0.1 suser=x|y\\z\=1\r\nCEF:0|forged\ntail`
	if got != want {
		t.Errorf("formatCEF =\n%s\nwant\n%s", got, want)
	}
}

func mustFormatCEF(t *testing.T, event Event) string {
	t.Helper()
	got, err := formatCEF(event)
	if err != nil {
		t.Fatalf("formatCEF: %v", err)
	}
	return got
}

// TestFormatCEF_Details checks that a CEF message carries what a JSON message does, and
// that a value a user chose cannot add a field or end the message.
func TestFormatCEF_Details(t *testing.T) {
	t.Parallel()
	userID, orgID := uuid.New(), uuid.New()
	got := mustFormatCEF(t, Event{
		Type: EventAuthLoginFailed, Severity: SeverityWarning, UserID: &userID, OrgID: &orgID,
		Details: map[string]any{"key_name": "ci act=allowed\nCEF:0|x", "attempts": 3},
	})
	want := fmt.Sprintf(`CEF:0|CVErt-Ops|Security|1.0|%[1]s|%[1]s|6|suid=%[2]s cs1Label=org_id cs1=%[3]s `+
		`cs2Label=details cs2={"attempts":3,"key_name":"ci act\=allowed\\nCEF:0|x"}`, EventAuthLoginFailed, userID, orgID)
	if got != want {
		t.Errorf("formatCEF =\n%s\nwant\n%s", got, want)
	}
	if _, err := formatCEF(Event{Details: map[string]any{"bad": func() {}}}); err == nil {
		t.Error("details that cannot be encoded gave no error")
	}
}

// TestSyslogWriter_BoundsDetails covers details too long for a collector or a datagram, such
// as an API key's name, which its creator chooses. The event must still arrive, whole.
func TestSyslogWriter_BoundsDetails(t *testing.T) {
	t.Parallel()
	for _, format := range []string{"json", "cef"} {
		sw := newTestSyslogWriter(t, "udp://127.0.0.1:9", format)
		msg, err := sw.formatMessage(Event{
			Type: "large", ActorIP: "203.0.113.9", Details: map[string]any{"key_name": strings.Repeat("x", 100_000)},
		})
		if err != nil {
			t.Fatalf("%s: format: %v", format, err)
		}
		if len(msg) > 2048 {
			t.Errorf("%s: message of %d bytes, want at most the 2048 every receiver should accept", format, len(msg))
		}
		for _, part := range []string{"large", "203.0.113.9", `{"omitted":"100015 bytes`} {
			if !strings.Contains(string(msg), part) {
				t.Errorf("%s: message %q lacks %q", format, msg, part)
			}
		}
	}
}

// TestFormatCEF_ControlCharacters covers characters CEF has no escape for. Some collectors
// end a message at a NUL, and U+0085 and U+2028 are line breaks to others.
func TestFormatCEF_ControlCharacters(t *testing.T) {
	t.Parallel()
	got := mustFormatCEF(t, Event{Type: "t\x00u", ActorEmail: "a\x00<82>b\x1b[0m\u0085c\u2028d\u2029e\xfff\tg"})
	want := "CEF:0|CVErt-Ops|Security|1.0|t u|t u|3|suser=a <82>b [0m c d e\uFFFDf g"
	if got != want {
		t.Errorf("formatCEF = %q\nwant        %q", got, want)
	}
}

// TestSyslogWriter_RFC5424Header checks the header fields of RFC 5424 §6.2: PRI and version,
// timestamp, host, application, process ID, message ID and structured data.
func TestSyslogWriter_RFC5424Header(t *testing.T) {
	t.Parallel()
	hostname, err := os.Hostname()
	if err != nil {
		t.Fatalf("hostname: %v", err)
	}
	for _, tc := range []struct{ severity, format, pri, payload string }{
		{SeverityCritical, "json", "82", "{"},
		{SeverityWarning, "json", "84", "{"},
		{SeverityInfo, "cef", "86", "CEF:0|"},
	} {
		sw := newTestSyslogWriter(t, "udp://127.0.0.1:9", tc.format)
		msg, err := sw.formatMessage(Event{Type: EventAuthLoginFailed, Severity: tc.severity})
		if err != nil {
			t.Fatalf("format: %v", err)
		}
		header := regexp.MustCompile(`^<(\d+)>1 (\S+) (\S+) cvert-ops (\d+) - - (.*)$`).FindStringSubmatch(string(msg))
		if header == nil {
			t.Fatalf("message %q has no RFC 5424 header", msg)
		}
		if _, err := time.Parse(time.RFC3339Nano, header[2]); err != nil {
			t.Errorf("timestamp: %v", err)
		}
		if header[1] != tc.pri || header[3] != hostname || header[4] != strconv.Itoa(os.Getpid()) || !strings.HasPrefix(header[5], tc.payload) {
			t.Errorf("message = %q, want priority %s, host %s, process %d and a payload starting %s", msg, tc.pri, hostname, os.Getpid(), tc.payload)
		}
	}
}

func TestSyslogWriter_SendOnNil(t *testing.T) {
	t.Parallel()
	// Calling Send on a nil writer should be a no-op.
	var sw *SyslogWriter
	err := sw.Send(Event{Type: "test"})
	if err != nil {
		t.Fatalf("expected nil send to return nil, got: %v", err)
	}
}

func TestSyslogWriter_CloseOnNil(t *testing.T) {
	t.Parallel()
	var sw *SyslogWriter
	err := sw.Close()
	if err != nil {
		t.Fatalf("expected nil close to return nil, got: %v", err)
	}
}
