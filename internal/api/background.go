// ABOUTME: Runs the server's short background work, which outlives the request that started it,
// ABOUTME: and lets Close wait for the work in flight, up to a bound.
package api

import (
	"context"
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
	wg          sync.WaitGroup
	stopTimeout time.Duration // how long Close waits; backgroundStopTimeout outside tests
}

// run calls work in a goroutine with the values of ctx, without its cancellation, for at
// most backgroundWorkTimeout.
func (b *backgroundWork) run(ctx context.Context, work func(context.Context)) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), backgroundWorkTimeout)
	b.wg.Go(func() {
		defer cancel()
		work(ctx)
	})
}

// wait waits for the work in flight for at most timeout, and reports whether it finished.
func (b *backgroundWork) wait(timeout time.Duration) bool {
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
