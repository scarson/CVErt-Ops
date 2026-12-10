// ABOUTME: Unit test of NewWorker's check of its configuration: a per-org delivery limit
// ABOUTME: below 1 would deliver nothing (or panic sizing the slots), so it is refused.
package notify

import (
	"strings"
	"testing"
)

func TestNewWorker_RefusesMaxConcurrentPerOrgBelowOne(t *testing.T) {
	t.Parallel()
	for _, limit := range []int{0, -1} {
		func() {
			defer func() {
				r := recover()
				msg, _ := r.(string)
				if !strings.Contains(msg, "MaxConcurrentPerOrg") {
					t.Errorf("NewWorker with MaxConcurrentPerOrg %d: recovered %v, want a panic naming MaxConcurrentPerOrg", limit, r)
				}
			}()
			NewWorker(nil, nil, WorkerConfig{MaxConcurrentPerOrg: limit}, SmtpConfig{}, "")
		}()
	}
	if w := NewWorker(nil, nil, WorkerConfig{MaxConcurrentPerOrg: 1}, SmtpConfig{}, ""); w == nil {
		t.Error("NewWorker with MaxConcurrentPerOrg 1 returned nil")
	}
}
