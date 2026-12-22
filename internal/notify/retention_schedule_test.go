// ABOUTME: Tests when the delivery worker checks whether a retention cleanup is due.
// ABOUTME: Runs on a synctest clock, without a database.
package notify

import (
	"context"
	"slices"
	"testing"
	"testing/synctest"
	"time"
)

func TestCheckAtStartAndEvery(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		start := time.Now()
		var checks []time.Duration
		done := make(chan struct{})
		go func() {
			defer close(done)
			checkAtStartAndEvery(ctx, time.Hour, func(context.Context) {
				checks = append(checks, time.Since(start))
			})
		}()
		time.Sleep(2*time.Hour + time.Minute)
		cancel()
		<-done
		if want := []time.Duration{0, time.Hour, 2 * time.Hour}; !slices.Equal(checks, want) {
			t.Errorf("checks at %v, want %v", checks, want)
		}
	})
}
