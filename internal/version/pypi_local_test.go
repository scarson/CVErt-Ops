// ABOUTME: Tests how a PyPI version with a local label, such as 2.5.1+cu118, compares with each kind of range bound.
// ABOUTME: The expected answers are those of PEP 440 and of the packaging library's specifiers.
package version

import "testing"

func TestCheck_PyPILocalVersions(t *testing.T) {
	t.Parallel()
	exact := func(v string) Range { return Range{Introduced: v, LastAffected: v} }
	tests := []struct {
		name, version string
		r             Range
		want          Status
	}{
		// A bound with no label: the version's label is ignored.
		{"last_affected equal", "2.5.1+cu118", Range{Introduced: "0", LastAffected: "2.5.1"}, Affected},
		{"last_affected equal, other spelling", "v2.5.1.0+CU118", Range{Introduced: "0", LastAffected: "2.5.1"}, Affected},
		{"last_affected below", "2.5.2+cu118", Range{Introduced: "0", LastAffected: "2.5.1"}, NotAffected},
		{"last_affected below by a post release", "2.5.1.post1+cu118", Range{Introduced: "0", LastAffected: "2.5.1"}, NotAffected},
		{"exact", "2.5.1+cu118", exact("2.5.1"), Affected},
		{"exact, other version", "2.5.0+cu118", exact("2.5.1"), NotAffected},
		{"fixed equal", "2.5.1+cu118", Range{Introduced: "0", Fixed: "2.5.1"}, NotAffected},
		{"fixed above", "2.5.0+cu118", Range{Introduced: "0", Fixed: "2.5.1"}, Affected},
		{"introduced equal", "2.5.1+cu118", Range{Introduced: "2.5.1"}, Affected},
		{"introduced above", "2.5.0+cu118", Range{Introduced: "2.5.1"}, NotAffected},
		{"introduced above its release candidate", "2.5.1rc1+cu118", Range{Introduced: "2.5.1"}, NotAffected},

		// A bound with a label: labels are compared, and no label sorts first.
		{"exact label equal", "2.5.1+cu118", exact("2.5.1+cu118"), Affected},
		{"exact label, other label", "2.5.1+cu121", exact("2.5.1+cu118"), NotAffected},
		{"exact label, no label", "2.5.1", exact("2.5.1+cu118"), NotAffected},
		{"last_affected label, no label", "2.5.1", Range{Introduced: "0", LastAffected: "2.5.1+cu118"}, Affected},
		{"last_affected label, higher label", "2.5.1+cu121", Range{Introduced: "0", LastAffected: "2.5.1+cu118"}, NotAffected},
		{"fixed label, no label", "2.5.1", Range{Introduced: "0", Fixed: "2.5.1+patched"}, Affected},
		{"fixed label equal", "2.5.1+patched", Range{Introduced: "0", Fixed: "2.5.1+patched"}, NotAffected},
		{"introduced label, no label", "2.5.1", Range{Introduced: "2.5.1+cu118"}, NotAffected},
		{"introduced label equal", "2.5.1+cu118", Range{Introduced: "2.5.1+cu118"}, Affected},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got, err := Check("PyPI", tt.version, tt.r); got != tt.want {
				t.Errorf("Check(PyPI, %q, %+v) = %v (%v), want %v", tt.version, tt.r, got, err, tt.want)
			}
		})
	}
}

// TestBoundOrder: only an ecosystem whose rules treat a bound specially differs from
// its plain order, and the plain order still separates two labels.
func TestBoundOrder(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		ecosystem, version, bound string
		wantBound, wantPlain      int
	}{
		{"PyPI", "2.5.1+cu118", "2.5.1", 0, 1},
		{"PyPI", "2.5.1", "2.5.1+cu118", -1, -1},
		{"Debian", "1.0+dfsg", "1.0", 1, 1},
	} {
		for name, c := range map[string]struct {
			order Order
			want  int
		}{"BoundOrder": {BoundOrder(tt.ecosystem), tt.wantBound}, "EcosystemOrder": {EcosystemOrder(tt.ecosystem), tt.wantPlain}} {
			if got, err := c.order(tt.version, tt.bound); err != nil || sign(got) != c.want {
				t.Errorf("%s(%s)(%q, %q) = (%d, %v), want sign %d", name, tt.ecosystem, tt.version, tt.bound, got, err, c.want)
			}
		}
	}
	if BoundOrder("Bitnami") != nil {
		t.Error("BoundOrder of an ecosystem with no comparator is not nil")
	}
}
