// ABOUTME: Tests of the check runner's last check on a batch, which no response can reach once the earlier checks hold.
// ABOUTME: An item left pending after a batch is answered is made unanswered with a decode cause, and the run stops.
package apiclient

import (
	"errors"
	"testing"

	"github.com/scarson/cvert-ops/internal/apiclient/gen"
)

func TestSettleLeavesAPendingItemUnanswered(t *testing.T) {
	r := &checkRunner{
		req:   gen.CheckRequest{Items: make([]gen.CheckItem, 3)},
		state: []itemState{itemAnswered, itemPending, itemPending},
		sent:  []bool{true, true, false},
	}
	invalid := func(err error) error { return &DecodeError{Operation: OpCheckComponents, Err: err} }

	err := r.settle([]int{0, 1}, invalid)
	var de *DecodeError
	if !errors.As(err, &de) {
		t.Fatalf("settle = %v, want a DecodeError", err)
	}
	if r.state[1] != itemUnanswered || len(r.run.Unanswered) != 1 {
		t.Fatalf("state %v, unanswered %+v; want item 1 unanswered", r.state, r.run.Unanswered)
	}
	if u := r.run.Unanswered[0]; u.Index != 1 || !u.Sent || !errors.Is(u.Cause, err) {
		t.Fatalf("unanswered = %+v, want item 1, sent, with the settle error", u)
	}
	if r.state[2] != itemPending {
		t.Fatalf("item 2, outside the batch, changed state to %v", r.state[2])
	}
	if err := r.settle([]int{0, 1}, invalid); err != nil {
		t.Fatalf("settle of a settled batch = %v, want nil", err)
	}
}
