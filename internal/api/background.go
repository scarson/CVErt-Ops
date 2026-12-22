// ABOUTME: Runs the server's short background work, which outlives the request that started it,
// ABOUTME: and lets Close wait for the work in flight, up to a bound.
package api

import (
	"context"
	"log/slog"
	"sync"
	"time"
)

const (
	// backgroundWorkTimeout bounds one piece of background work.
	backgroundWorkTimeout = 10 * time.Second
	// backgroundStopTimeout bounds Close's wait for the work in flight.
	backgroundStopTimeout = 10 * time.Second
)

// backgroundWork tracks the goroutines that handlers leave running after they answer.
type backgroundWork struct {
	mu          sync.Mutex
	stopped     bool // guarded by mu, which run also holds while it adds to wg
	wg          sync.WaitGroup
	stopTimeout time.Duration // how long Close waits; backgroundStopTimeout outside tests
}

// run calls work in a goroutine with the values of ctx, without its cancellation, for at
// most backgroundWorkTimeout. After stop it only logs a warning: the database is closing, and
// a WaitGroup must not grow while stop's Wait returns.
func (b *backgroundWork) run(ctx context.Context, work func(context.Context)) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.stopped {
		slog.WarnContext(ctx, "background work refused: the server is closing")
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), backgroundWorkTimeout)
	b.wg.Go(func() {
		defer cancel()
		work(ctx)
	})
}

// stop refuses further work, waits for the work in flight for at most timeout, and reports
// whether it finished.
func (b *backgroundWork) stop(timeout time.Duration) bool {
	b.mu.Lock()
	b.stopped = true
	b.mu.Unlock()
	done := make(chan struct{})
	go func() {
		b.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		return true
	case <-time.After(timeout):
		return false
	}
}
