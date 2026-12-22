// ABOUTME: The standard error of a running cvert mcp session: whole records written by one goroutine, so a host that
// ABOUTME: does not read them blocks neither a tool call nor the exit, and a record holding a supplied secret is withheld.
package main

import (
	"bytes"
	"fmt"
	"io"
	"sync"
	"time"
)

// stderrQueueLength is how many records wait for a standard error that is not being read; a
// record that finds the queue full is dropped and counted.
const stderrQueueLength = 256

// sessionStderr takes whole records, one per Write, and never blocks its writer. Records written
// before start wait in the queue.
type sessionStderr struct {
	holdsSecret func(record []byte) bool
	records     chan []byte
	// written is closed when every queued record has been written after close.
	written chan struct{}

	mu      sync.Mutex
	closed  bool
	dropped int
	// last is written after every queued record, once the stream is closed.
	last []byte
}

func newSessionStderr(holdsSecret func([]byte) bool) *sessionStderr {
	return &sessionStderr{holdsSecret: holdsSecret, records: make(chan []byte, stderrQueueLength), written: make(chan struct{})}
}

// start begins writing the queued records to out.
func (s *sessionStderr) start(out io.Writer) {
	go func() {
		defer close(s.written)
		for record := range s.records {
			_, _ = out.Write(record)
		}
		s.mu.Lock()
		dropped, last := s.dropped, s.last
		s.mu.Unlock()
		if dropped > 0 {
			_, _ = fmt.Fprintf(out, "cvert: mcp: %d log records were dropped because standard error was not read\n", dropped)
		}
		if len(last) > 0 {
			_, _ = out.Write(last)
		}
	}()
}

// Write queues a copy of p. A record that holds a supplied secret is replaced by the fixed
// message; one written after close is discarded.
func (s *sessionStderr) Write(p []byte) (int, error) {
	record := s.checked(p)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return len(p), nil
	}
	select {
	case s.records <- record:
	default:
		s.dropped++
	}
	return len(p), nil
}

// checked returns a copy of p, or the fixed message when p holds a supplied secret.
func (s *sessionStderr) checked(p []byte) []byte {
	if s.holdsSecret(p) {
		return []byte(withheldMessage + "\n")
	}
	return bytes.Clone(p)
}

// close takes no further record and waits, at most for wait, until the queued ones are written,
// and then last, which a full queue does not displace. An empty last writes nothing.
func (s *sessionStderr) close(last string, wait time.Duration) {
	record := s.checked([]byte(last))
	s.mu.Lock()
	s.closed = true
	s.last = record
	close(s.records)
	s.mu.Unlock()
	select {
	case <-s.written:
	case <-time.After(wait):
	}
}
