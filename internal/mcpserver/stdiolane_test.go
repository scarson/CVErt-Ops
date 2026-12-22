// ABOUTME: Tests of the stdio process's one-request lane: entry order, a cancelled waiter that sends nothing and
// ABOUTME: strands no one, a grant that meets a cancellation, and release on a panic inside an attempt.
package mcpserver

import (
	"context"
	"errors"
	"net"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"

	"github.com/scarson/cvert-ops/internal/apiclient"
)

// laneOrder records, in order, which attempts the lane admitted.
type laneOrder struct {
	mu    sync.Mutex
	order []int
}

func (o *laneOrder) add(i int) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.order = append(o.order, i)
}

func (o *laneOrder) all() []int {
	o.mu.Lock()
	defer o.mu.Unlock()
	return slices.Clone(o.order)
}

// quietContext is a context whose end shows in Err alone: Done never fires, so only the lane's
// hand-over can wake a waiter that holds it.
type quietContext struct {
	context.Context
	ended atomic.Bool
}

func (*quietContext) Done() <-chan struct{} { return nil }

func (c *quietContext) Err() error {
	if c.ended.Load() {
		return context.Canceled
	}
	return nil
}

func TestStdioLane(t *testing.T) {
	t.Parallel()

	t.Run("attempts are admitted one at a time in the order they entered", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			l := &lane{}
			release, err := l.acquire(t.Context())
			if err != nil {
				t.Fatalf("first acquire: %v", err)
			}
			order := &laneOrder{}
			hold := make(chan struct{})
			var wg sync.WaitGroup
			for i := range 4 {
				wg.Go(func() {
					rel, err := l.acquire(t.Context())
					if err != nil {
						t.Errorf("attempt %d: %v", i, err)
						return
					}
					order.add(i)
					<-hold
					rel()
				})
				// Each attempt enters the lane before the next one starts.
				synctest.Wait()
			}
			if got := order.all(); len(got) != 0 {
				t.Fatalf("admitted %v while the lane was held", got)
			}
			release()
			synctest.Wait()
			if got := order.all(); !slices.Equal(got, []int{0}) {
				t.Fatalf("after one release admitted %v, want only the first entrant", got)
			}
			close(hold)
			wg.Wait()
			if got := order.all(); !slices.Equal(got, []int{0, 1, 2, 3}) {
				t.Errorf("admitted %v, want entry order", got)
			}
			// A release function runs once: calling it again admits nothing twice.
			release()
			again, err := l.acquire(t.Context())
			if err != nil {
				t.Fatalf("acquire after all released: %v", err)
			}
			again()
		})
	})

	t.Run("a waiter cancelled in the queue leaves it and strands no one", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			l := &lane{}
			release, _ := l.acquire(t.Context())
			ctx, cancel := context.WithCancel(t.Context())
			cancelled := make(chan error, 1)
			go func() {
				_, err := l.acquire(ctx)
				cancelled <- err
			}()
			synctest.Wait()
			admitted := make(chan struct{})
			go func() {
				rel, err := l.acquire(t.Context())
				if err != nil {
					t.Errorf("the waiter behind: %v", err)
					return
				}
				close(admitted)
				rel()
			}()
			synctest.Wait()
			cancel()
			if err := <-cancelled; !errors.Is(err, context.Canceled) {
				t.Errorf("cancelled waiter got %v, want context.Canceled", err)
			}
			release()
			<-admitted
		})
	})

	t.Run("an entry with an ended context is refused at once", func(t *testing.T) {
		l := &lane{}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if _, err := l.acquire(ctx); !errors.Is(err, context.Canceled) {
			t.Errorf("acquire with an ended context: %v, want context.Canceled", err)
		}
		rel, err := l.acquire(t.Context())
		if err != nil {
			t.Fatalf("the lane is held after a refused entry: %v", err)
		}
		rel()
	})

	t.Run("a winner whose context ended passes the lane on", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			l := &lane{}
			release, _ := l.acquire(t.Context())
			ctx, cancel := context.WithCancel(t.Context())
			// The waiter's context ends while it is queued and the lane is handed to it in the same
			// instant: either path must leave the lane free for the next entrant.
			done := make(chan error, 1)
			go func() {
				_, err := l.acquire(ctx)
				done <- err
			}()
			synctest.Wait()
			cancel()
			release()
			if err := <-done; !errors.Is(err, context.Canceled) {
				t.Errorf("the cancelled winner got %v, want context.Canceled", err)
			}
			rel, err := l.acquire(t.Context())
			if err != nil {
				t.Fatalf("the lane was stranded: %v", err)
			}
			rel()
		})
	})

	t.Run("a waiter woken by the lane checks its context before taking it", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			l := &lane{}
			release, _ := l.acquire(t.Context())
			ctx := &quietContext{Context: t.Context()}
			done := make(chan error, 1)
			go func() {
				_, err := l.acquire(ctx)
				done <- err
			}()
			synctest.Wait()
			ctx.ended.Store(true)
			release()
			if err := <-done; !errors.Is(err, context.Canceled) {
				t.Errorf("the winner whose context had ended got %v, want context.Canceled", err)
			}
			rel, err := l.acquire(t.Context())
			if err != nil {
				t.Fatalf("the lane was stranded: %v", err)
			}
			rel()
		})
	})

	t.Run("an attempt that panics releases the lane", func(t *testing.T) {
		l := &lane{}
		func() {
			defer func() { _ = recover() }()
			finished, err := l.hook(t.Context(), "")
			if err != nil {
				t.Fatalf("hook: %v", err)
			}
			defer finished()
			panic("attempt failed")
		}()
		rel, err := l.acquire(t.Context())
		if err != nil {
			t.Fatalf("the lane is still held after the panic: %v", err)
		}
		rel()
	})

	t.Run("a retry re-enters the lane behind the work that waited", func(t *testing.T) {
		l := &lane{}
		var mu sync.Mutex
		var order []string
		record := func(s string) {
			mu.Lock()
			defer mu.Unlock()
			order = append(order, s)
		}
		firstEntered, failFirst := make(chan struct{}), make(chan struct{})
		var aCalls atomic.Int32
		a := newTestClient(t, roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if aCalls.Add(1) == 1 {
				record("A1")
				close(firstEntered)
				<-failFirst
				return nil, &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}
			}
			record("A2")
			return answerWith(jsonResponse(200, identityBody(usableFields())))(r)
		}))
		b := newTestClient(t, roundTripFunc(func(r *http.Request) (*http.Response, error) {
			record("B")
			return answerWith(jsonResponse(200, identityBody(usableFields())))(r)
		}))
		queued := make(chan struct{}, 4)
		l.onQueue = func() { queued <- struct{}{} }
		policy := apiclient.MCPPolicy()
		policy.BeforeAttempt = l.hook
		done := make(chan error, 2)
		go func() {
			_, err := a.Whoami(apiclient.NewExecution(t.Context(), policy))
			done <- err
		}()
		within(t, firstEntered, "the first attempt to be sent")
		go func() {
			_, err := b.Whoami(apiclient.NewExecution(t.Context(), policy))
			done <- err
		}()
		within(t, queued, "the second request to queue")
		close(failFirst)
		for range 2 {
			if err := within(t, done, "a request to end"); err != nil {
				t.Errorf("request: %v", err)
			}
		}
		mu.Lock()
		defer mu.Unlock()
		if !slices.Equal(order, []string{"A1", "B", "A2"}) {
			t.Errorf("attempts in order %v, want the retry after the request that waited", order)
		}
	})
}
