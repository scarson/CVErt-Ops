// ABOUTME: Unit tests for integralValue, which reads a JSON number literal exactly and reports
// ABOUTME: whether it is an integer, clamping one beyond the int range, for lookback_days.
package api

import (
	"math"
	"strings"
	"testing"
)

func TestIntegralValue(t *testing.T) {
	t.Parallel()
	maxInt := "9223372036854775807" // math.MaxInt on the 64-bit platforms the server is built for
	for _, tc := range []struct {
		lit      string
		want     int
		integral bool
	}{
		{"30", 30, true},
		{"30.0", 30, true},
		{"3e1", 30, true},
		{"3E+1", 30, true},
		{"300e-1", 30, true},
		{"0.30e2", 30, true},
		{"-0.5e1", -5, true},
		{"0", 0, true},
		{"-0", 0, true},
		{"0.000e-9", 0, true},
		{maxInt, math.MaxInt, true},
		{maxInt + "0e-1", math.MaxInt, true},
		{"9223372036854775808", math.MaxInt, true},
		{"-9223372036854775808", math.MinInt, true},
		{"-9223372036854775809", math.MinInt, true},
		{"1e400", math.MaxInt, true},
		{"-1e400", math.MinInt, true},
		{"1e99999999999999999999", math.MaxInt, true},
		{"1" + strings.Repeat("0", 100_000), math.MaxInt, true},
		{"1.5", 0, false},
		{"30.000000000000000000001", 0, false},
		{"1e-400", 0, false},
		{"1e-99999999999999999999", 0, false},
		{"12345678901234567890.5", 0, false},
		{"1" + strings.Repeat("0", 100_000) + ".5", 0, false},
	} {
		got, integral := integralValue(tc.lit)
		if integral != tc.integral || (integral && got != tc.want) {
			t.Errorf("integralValue(%.40s) = %d, %t; want %d, %t", tc.lit, got, integral, tc.want, tc.integral)
		}
	}
}
