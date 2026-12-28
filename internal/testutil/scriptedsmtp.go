// ABOUTME: An in-process SMTP server whose answers a test chooses: it refuses, defers, hangs up or accepts.
// ABOUTME: It records every message it accepted, with the envelope recipients, and every recipient it was asked about.
package testutil

import (
	"context"
	"net"
	"net/textproto"
	"strings"
	"sync"
	"testing"
)

// HangUp is returned in place of an SMTP reply to make a ScriptedSMTP close the connection
// without answering.
const HangUp = "hang up"

// NoAnswer is returned in place of an SMTP reply to make a ScriptedSMTP answer nothing and
// go on reading.
const NoAnswer = "no answer"

// SMTPScript chooses a ScriptedSMTP's replies, such as "550 5.1.1 no such user", HangUp
// or NoAnswer. A nil function, an empty reply and a 2xx reply accept. The functions run on the connections'
// goroutines, one call at a time.
type SMTPScript struct {
	// Greeting gives the reply to a client that connects.
	Greeting func() string
	// Hello gives the reply to EHLO and HELO.
	Hello func() string
	// Mail gives the reply to MAIL FROM.
	Mail func() string
	// Rcpt gives the reply to RCPT TO. asked counts how often this address was asked about,
	// this time included, on every connection.
	Rcpt func(address string, asked int) string
	// Data gives the reply to the DATA command.
	Data func() string
	// Message gives the reply to the end of a message for recipients.
	Message func(recipients []string) string
	// AfterMessage gives the reply to every command that follows an accepted message on the
	// same connection. HangUp closes the connection as soon as the message is accepted.
	AfterMessage string
}

// AcceptedMail is one message a ScriptedSMTP accepted.
type AcceptedMail struct {
	Recipients []string // the envelope's, without angle brackets
	Raw        string   // the headers and the body, with lines ending in \n
}

// ScriptedSMTP is an SMTP server on 127.0.0.1 that answers as its script says.
type ScriptedSMTP struct {
	Host string
	Port int

	script SMTPScript
	mu     sync.Mutex // guards the fields below and serializes the script's functions
	asked  []string
	mails  []AcceptedMail
	conns  int
}

// NewScriptedSMTP starts a ScriptedSMTP that is stopped when the test ends.
func NewScriptedSMTP(t testing.TB, script SMTPScript) *ScriptedSMTP {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("scripted SMTP server: listen: %v", err)
	}
	s := &ScriptedSMTP{Host: "127.0.0.1", Port: ln.Addr().(*net.TCPAddr).Port, script: script}
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Go(func() {
				stop := context.AfterFunc(t.Context(), func() { conn.Close() }) //nolint:errcheck,gosec // ends a client that went away
				defer stop()
				defer conn.Close() //nolint:errcheck // test server
				s.serve(textproto.NewConn(conn))
			})
		}
	})
	t.Cleanup(func() {
		ln.Close() //nolint:errcheck,gosec // test server
		wg.Wait()
	})
	return s
}

// Mails returns the messages accepted so far, in order.
func (s *ScriptedSMTP) Mails() []AcceptedMail {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]AcceptedMail(nil), s.mails...)
}

// Received returns how many messages each address has received.
func (s *ScriptedSMTP) Received() map[string]int {
	counts := map[string]int{}
	for _, m := range s.Mails() {
		for _, r := range m.Recipients {
			counts[r]++
		}
	}
	return counts
}

// Asked returns every address that a client asked about with RCPT TO, in order.
func (s *ScriptedSMTP) Asked() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.asked...)
}

// Connections returns how many connections clients have opened.
func (s *ScriptedSMTP) Connections() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.conns
}

// serve answers one connection until the client quits, a reply is HangUp or the
// connection ends.
func (s *ScriptedSMTP) serve(c *textproto.Conn) {
	s.mu.Lock()
	s.conns++
	s.mu.Unlock()
	// reply sends text, or accepted when text is empty, and reports whether to go on.
	reply := func(text, accepted string) bool {
		if text == HangUp {
			return false
		}
		if text == NoAnswer {
			return true
		}
		if text == "" {
			text = accepted
		}
		return c.PrintfLine("%s", text) == nil && !strings.HasPrefix(text, "421")
	}
	if !reply(s.call(s.script.Greeting), "220 scripted ESMTP") {
		return
	}
	var recipients []string
	accepted := false // a message was accepted on this connection
	for {
		line, err := c.ReadLine()
		if err != nil {
			return
		}
		verb, arg, _ := strings.Cut(line, " ")
		if accepted && s.script.AfterMessage != "" {
			if !reply(s.script.AfterMessage, "") {
				return
			}
			continue
		}
		ok := true
		switch strings.ToUpper(verb) {
		case "EHLO", "HELO":
			ok = reply(s.call(s.script.Hello), "250 scripted")
		case "MAIL":
			recipients = nil
			ok = reply(s.call(s.script.Mail), "250 sender ok")
		case "RCPT":
			address := arg[strings.Index(arg, "<")+1 : strings.LastIndex(arg, ">")]
			answer := s.answerRcpt(address)
			if accepts(answer) {
				recipients = append(recipients, address)
			}
			ok = reply(answer, "250 recipient ok")
		case "DATA":
			answer := s.call(s.script.Data)
			if ok = reply(answer, "354 go ahead"); !ok || answer != "" {
				break
			}
			raw, err := c.ReadDotLines()
			if err != nil {
				return
			}
			answer = s.answerMessage(AcceptedMail{Recipients: recipients, Raw: strings.Join(raw, "\n") + "\n"})
			accepted = accepts(answer)
			ok = reply(answer, "250 queued") && (!accepted || s.script.AfterMessage != HangUp)
		case "QUIT":
			reply("", "221 bye")
			return
		default: // RSET, NOOP
			ok = reply("", "250 scripted")
		}
		if !ok {
			return
		}
	}
}

// accepts reports whether a script's reply takes the recipient or the message.
func accepts(answer string) bool {
	return answer == "" || strings.HasPrefix(answer, "2")
}

// call returns answer's reply, or "" when answer is nil.
func (s *ScriptedSMTP) call(answer func() string) string {
	if answer == nil {
		return ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return answer()
}

// answerRcpt records that address was asked about and returns the script's reply.
func (s *ScriptedSMTP) answerRcpt(address string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.asked = append(s.asked, address)
	if s.script.Rcpt == nil {
		return ""
	}
	asked := 0
	for _, a := range s.asked {
		if a == address {
			asked++
		}
	}
	return s.script.Rcpt(address, asked)
}

// answerMessage returns the script's reply to m and records m if the reply accepts it.
func (s *ScriptedSMTP) answerMessage(m AcceptedMail) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	answer := ""
	if s.script.Message != nil {
		answer = s.script.Message(m.Recipients)
	}
	if accepts(answer) {
		s.mails = append(s.mails, m)
	}
	return answer
}
