// ABOUTME: The stdio process's one-request lane: every API attempt of the process, tool calls and identity lookups alike,
// ABOUTME: waits its turn in the order it entered, and a waiter whose context ends leaves without sending or stranding anyone.
package mcpserver

import (
	"context"
	"slices"
	"sync"

	"github.com/scarson/cvert-ops/internal/apiclient"
)

// lane admits one API attempt at a time, in the order the attempts entered it. The order is
// that of entry, not of the requests on the wire: the SDK dispatches calls concurrently before
// any of them reaches the lane. A release hands the lane straight to the first waiter, so no
// later entrant can overtake it.
type lane struct {
	// onQueue and onLeave, when set, run each time an attempt joins the queue, and each time a
	// queued attempt leaves it because its context ended.
	onQueue, onLeave func()

	mu      sync.Mutex
	held    bool
	waiters []*laneWaiter
}

// laneWaiter is one queued attempt; ready is closed when the lane is handed to it.
type laneWaiter struct {
	ready chan struct{}
}

// acquire waits for the lane under ctx and returns its release, which may be called more than
// once and releases the lane only the first time. It refuses at once when ctx has ended, and a
// waiter whose ctx ends leaves the queue, or, when the lane was handed to it in the same
// instant, passes the lane on: either way it sends nothing and strands no one.
func (l *lane) acquire(ctx context.Context) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	l.mu.Lock()
	if !l.held && len(l.waiters) == 0 {
		l.held = true
		l.mu.Unlock()
		return l.releaser(), nil
	}
	w := &laneWaiter{ready: make(chan struct{})}
	l.waiters = append(l.waiters, w)
	l.mu.Unlock()
	if l.onQueue != nil {
		l.onQueue()
	}
	select {
	case <-w.ready:
		if err := ctx.Err(); err != nil {
			l.release()
			return nil, err
		}
		return l.releaser(), nil
	case <-ctx.Done():
		l.mu.Lock()
		if i := slices.Index(l.waiters, w); i >= 0 {
			l.waiters = slices.Delete(l.waiters, i, i+1)
			l.mu.Unlock()
			if l.onLeave != nil {
				l.onLeave()
			}
			return nil, ctx.Err()
		}
		l.mu.Unlock()
		// The lane was handed to this waiter as its context ended.
		l.release()
		return nil, ctx.Err()
	}
}

// releaser returns a release of the lane that takes effect once.
func (l *lane) releaser() func() {
	var once sync.Once
	return func() { once.Do(l.release) }
}

// release hands the lane to the first waiter, or frees it when none waits.
func (l *lane) release() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.waiters) > 0 {
		w := l.waiters[0]
		l.waiters = l.waiters[1:]
		close(w.ready)
		return
	}
	l.held = false
}

// hook is the lane as an apiclient.AttemptHook: each attempt, a /cves one included, waits for
// the lane under the attempt's context and releases it when the attempt has ended, on every
// path, a panic included (the client defers the release).
func (l *lane) hook(ctx context.Context, _ apiclient.Operation) (func(), error) {
	return l.acquire(ctx)
}
