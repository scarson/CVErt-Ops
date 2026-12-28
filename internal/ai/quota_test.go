// ABOUTME: Tests for AI quota resolution logic.
// ABOUTME: Validates per-org override > tier default > fallback precedence.
package ai_test

import (
	"fmt"
	"testing"

	"github.com/scarson/cvert-ops/internal/ai"
)

func TestResolveLimit_Override(t *testing.T) {
	t.Parallel()
	got := ai.ResolveLimit(500, true, ai.TierLimits{Free: 10, Pro: 100, Enterprise: 1000}, "free")
	if got != 500 {
		t.Errorf("ResolveLimit with override = %d, want 500", got)
	}
}

func TestResolveLimit_TierDefault(t *testing.T) {
	t.Parallel()
	limits := ai.TierLimits{Free: 10, Pro: 100, Enterprise: 1000}
	tests := []struct {
		tier string
		want int
	}{
		{"free", 10},
		{"pro", 100},
		{"enterprise", 1000},
		{"unknown", 10}, // falls back to Free
		{"", 10},        // empty tier falls back to Free
	}
	for _, tt := range tests {
		t.Run(fmt.Sprintf("tier=%q", tt.tier), func(t *testing.T) {
			t.Parallel()
			got := ai.ResolveLimit(0, false, limits, tt.tier)
			if got != tt.want {
				t.Errorf("ResolveLimit(tier=%q) = %d, want %d", tt.tier, got, tt.want)
			}
		})
	}
}

func TestResolveLimit_OverrideZero(t *testing.T) {
	t.Parallel()
	// override=0 with hasOverride=true should return 0 (disables the feature).
	got := ai.ResolveLimit(0, true, ai.TierLimits{Free: 10, Pro: 100, Enterprise: 1000}, "pro")
	if got != 0 {
		t.Errorf("ResolveLimit(override=0, hasOverride=true) = %d, want 0", got)
	}
}
