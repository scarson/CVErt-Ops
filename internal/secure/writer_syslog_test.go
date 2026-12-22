// ABOUTME: Tests that EventWriter.ConfigureSyslog switches syslog forwarding while events flow.
// ABOUTME: Uses local TCP collectors; no database, so they call the forwarding step directly.
package secure

import (
	"bufio"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func mustConfigureSyslog(t *testing.T, w *EventWriter, addr, format string) {
	t.Helper()
	if err := w.ConfigureSyslog(addr, format); err != nil {
		t.Fatalf("configure syslog %q: %v", addr, err)
	}
}

func TestEventWriter_ConfigureSyslog(t *testing.T) {
	t.Parallel()
	firstLn, secondLn := listenSyslog(t, "127.0.0.1:0"), listenSyslog(t, "127.0.0.1:0")
	first, second := "tcp://"+firstLn.Addr().String(), "tcp://"+secondLn.Addr().String()
	w := NewEventWriter(nil)
	t.Cleanup(w.Stop)

	mustConfigureSyslog(t, w, first, "json")
	w.forward(Event{Type: "one"})
	_, r := acceptSyslog(t, firstLn)

	// The same settings, and settings that cannot be used, leave the connection open.
	mustConfigureSyslog(t, w, first, "json")
	if err := w.ConfigureSyslog("http://collector:514", "json"); err == nil {
		t.Error("an unusable address was accepted")
	}
	w.forward(Event{Type: "two"})
	if got, want := syslogEventTypes(t, r, 2), []string{"one", "two"}; !slices.Equal(got, want) {
		t.Errorf("first collector's events = %v, want %v", got, want)
	}

	mustConfigureSyslog(t, w, second, "cef")
	w.forward(Event{Type: "three"})
	_, r2 := acceptSyslog(t, secondLn)
	line, err := r2.ReadString('\n')
	if err != nil || !strings.Contains(line, "CEF:0|CVErt-Ops|Security|1.0|three|") {
		t.Errorf("second collector got %q, %v, want event three as CEF", line, err)
	}
	if line, err := r.ReadString('\n'); err == nil {
		t.Errorf("first collector got %q after it was replaced", line)
	}

	mustConfigureSyslog(t, w, "", "cef")
	w.forward(Event{Type: "four"})
	if line, err := r2.ReadString('\n'); err == nil {
		t.Errorf("second collector got %q after forwarding was turned off", line)
	}
}

// TestEventWriter_ConfigureSyslogLosesNoEvent switches collectors while events are
// forwarded: each event must reach one of them.
func TestEventWriter_ConfigureSyslogLosesNoEvent(t *testing.T) {
	t.Parallel()
	const senders, perSender = 8, 50
	received := make(chan string, senders*perSender)
	var addrs []string
	for range 2 {
		ln := listenSyslog(t, "127.0.0.1:0")
		addrs = append(addrs, "tcp://"+ln.Addr().String())
		go func() {
			for {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				go func() {
					defer conn.Close() //nolint:errcheck // test collector
					for lines := bufio.NewScanner(conn); lines.Scan(); {
						received <- lines.Text()
					}
				}()
			}
		}()
	}

	w := NewEventWriter(nil)
	mustConfigureSyslog(t, w, addrs[0], "json")
	var wg sync.WaitGroup
	for s := range senders {
		wg.Go(func() {
			for i := range perSender {
				w.forward(Event{Type: fmt.Sprintf("event-%d-%d", s, i)})
			}
		})
	}
	wg.Go(func() {
		for i := range 20 {
			if err := w.ConfigureSyslog(addrs[(i+1)%2], "json"); err != nil {
				t.Errorf("configure syslog: %v", err)
			}
		}
	})
	wg.Wait()
	w.Stop()

	deadline := time.After(10 * time.Second)
	for n := range senders * perSender {
		select {
		case <-received:
		case <-deadline:
			t.Fatalf("collectors received %d events, want %d", n, senders*perSender)
		}
	}

	// A stopped writer opens no connection that nothing would close.
	if err := w.ConfigureSyslog("udp://127.0.0.1:9", "json"); err != nil {
		t.Errorf("configure after Stop: %v", err)
	}
	if w.syslogAddr == "udp://127.0.0.1:9" {
		t.Error("a stopped event writer took on a syslog endpoint")
	}
}
