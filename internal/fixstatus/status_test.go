// ABOUTME: Tests the package and release fix statuses: their JSON values, the mappings
// ABOUTME: from OSV ranges and Red Hat fix states, and the worst-first release order.
package fixstatus

import (
	"encoding/json"
	"slices"
	"testing"
)

func TestStatusJSONValues(t *testing.T) {
	t.Parallel()
	tests := []struct {
		status Status
		want   string
	}{
		{StatusFixed, `"fixed"`},
		{StatusFixedVersionUnknown, `"fixed_version_unknown"`},
		{StatusAffectedNoFix, `"affected_no_fix"`},
		{StatusNotAffected, `"not_affected"`},
		{StatusFixDeferred, `"fix_deferred"`},
		{StatusWillNotFix, `"will_not_fix"`},
		{StatusOutOfSupport, `"out_of_support"`},
		{StatusUnderInvestigation, `"under_investigation"`},
	}
	for _, tt := range tests {
		t.Run(tt.want, func(t *testing.T) {
			t.Parallel()
			got, err := json.Marshal(tt.status)
			if err != nil {
				t.Fatalf("marshal: %v", err)
			}
			if string(got) != tt.want {
				t.Errorf("json = %s, want %s", got, tt.want)
			}
		})
	}
}

func TestFromRange(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name         string
		introduced   string
		fixed        string
		lastAffected string
		want         Status
	}{
		{"fixed version", "0", "3.0.15-1~deb12u1", "", StatusFixed},
		{"last affected without fixed", "0", "", "3.0.14-1", StatusFixedVersionUnknown},
		{"neither fixed nor last affected", "0", "", "", StatusAffectedNoFix},
		{"fixed wins over last affected", "0", "3.0.15-1", "3.0.14-1", StatusFixed},
		{"fixed without introduced", "", "3.0.15-1", "", StatusFixed},
		{"no bound at all", "", "", "", StatusFixedVersionUnknown},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := FromRange(tt.introduced, tt.fixed, tt.lastAffected); got != tt.want {
				t.Errorf("FromRange(%q, %q, %q) = %q, want %q", tt.introduced, tt.fixed, tt.lastAffected, got, tt.want)
			}
		})
	}
}

func TestFromRedHatFixState(t *testing.T) {
	t.Parallel()
	tests := []struct {
		state string
		want  Status
	}{
		{"Not affected", StatusNotAffected},
		{"Fix deferred", StatusFixDeferred},
		{"Affected", StatusAffectedNoFix},
		{"Out of support scope", StatusOutOfSupport},
		{"Will not fix", StatusWillNotFix},
		{"Under investigation", StatusUnderInvestigation},

		// Values Red Hat does not send map to affected_no_fix: a package_state
		// entry is never a fixed package, and an unread state must not read as safe.
		{"New state", StatusAffectedNoFix},
		{"not affected", StatusAffectedNoFix},
		{" Not affected", StatusAffectedNoFix},
		{"", StatusAffectedNoFix},
	}
	for _, tt := range tests {
		t.Run(tt.state, func(t *testing.T) {
			t.Parallel()
			if got := FromRedHatFixState(tt.state); got != tt.want {
				t.Errorf("FromRedHatFixState(%q) = %q, want %q", tt.state, got, tt.want)
			}
		})
	}
}

func TestWorst(t *testing.T) {
	t.Parallel()

	// releaseOrder is the documented worst-first order.
	releaseOrder := []Status{
		StatusAffectedNoFix,
		StatusUnderInvestigation,
		StatusFixDeferred,
		StatusWillNotFix,
		StatusOutOfSupport,
		StatusFixedVersionUnknown,
		StatusFixed,
		StatusNotAffected,
	}

	// Each status is worse than every status after it, in either argument order.
	for i, worse := range releaseOrder {
		for _, better := range releaseOrder[i+1:] {
			if got := Worst([]Status{better, worse}); got != worse {
				t.Errorf("Worst(%q, %q) = %q, want %q", better, worse, got, worse)
			}
			if got := Worst([]Status{worse, better}); got != worse {
				t.Errorf("Worst(%q, %q) = %q, want %q", worse, better, got, worse)
			}
		}
	}

	tests := []struct {
		name     string
		statuses []Status
		want     Status
	}{
		{"single status", []Status{StatusFixed}, StatusFixed},
		{"all fixed", []Status{StatusFixed, StatusFixed}, StatusFixed},
		{"one unfixed package makes the release unfixed", []Status{StatusFixed, StatusNotAffected, StatusFixDeferred, StatusFixed}, StatusFixDeferred},
		{"fixed beats not affected", []Status{StatusNotAffected, StatusFixed}, StatusFixed},
		{"unknown value ranks worst", []Status{StatusAffectedNoFix, Status("bogus")}, Status("bogus")},
		{"no packages", nil, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := Worst(tt.statuses); got != tt.want {
				t.Errorf("Worst(%v) = %q, want %q", tt.statuses, got, tt.want)
			}
		})
	}
}

// TestStatusesWorstFirst: the exported order is Worst's order, holds every status
// once, and is a copy the caller cannot use to change Worst.
func TestStatusesWorstFirst(t *testing.T) {
	t.Parallel()
	want := []Status{
		StatusAffectedNoFix, StatusUnderInvestigation, StatusFixDeferred, StatusWillNotFix,
		StatusOutOfSupport, StatusFixedVersionUnknown, StatusFixed, StatusNotAffected,
	}
	got := StatusesWorstFirst()
	if !slices.Equal(got, want) {
		t.Fatalf("StatusesWorstFirst() = %v, want %v", got, want)
	}
	got[0] = StatusNotAffected
	if again := StatusesWorstFirst(); again[0] != StatusAffectedNoFix {
		t.Errorf("changing the returned slice changed the order: %v", again)
	}
}
