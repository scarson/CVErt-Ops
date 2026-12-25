// ABOUTME: Gives the external tests of the package access to the event writer's queues and summaries.
// ABOUTME: Compiled only into the test binary.
package secure

import (
	"context"
	"time"
)

// FillQueue takes the places in the queue of events that are not critical, except free of
// them, and returns a function that gives them back.
func (w *EventWriter) FillQueue(free int) (release func()) {
	taken := cap(w.others.places) - free
	for range taken {
		w.others.places <- struct{}{}
	}
	return func() {
		for range taken {
			<-w.others.places
		}
	}
}

// WaitForBusyConnections waits until background writes use every connection they may, and
// returns that number, or 0 if they do not within half a minute.
func (w *EventWriter) WaitForBusyConnections() int {
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		if len(w.critical.conns) == cap(w.critical.conns) && len(w.others.conns) == cap(w.others.conns) {
			return cap(w.critical.conns) + cap(w.others.conns)
		}
	}
	return 0
}

// Drain waits for the background writes that have begun.
func (w *EventWriter) Drain() { w.wg.Wait() }

// StoreSummaries stores the summaries that are due every minute.
func (w *EventWriter) StoreSummaries() { w.storeSummaries(context.Background()) }
