// ABOUTME: Tests of the package entry stored for one whose ecosystem is too long to index.
// ABOUTME: Covers where the ecosystem ends and which of the entry's values are kept.
package merge

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/scarson/cvert-ops/internal/feed"
)

func TestCoveringEntry(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("x", 300)
	atBound := "Debian:" + strings.Repeat("y", maxIndexedLabelBytes-len("Debian:"))
	for _, tc := range []struct{ ecosystem, want string }{
		{"Debian:12:" + long, "Debian:12"},
		{atBound + ":" + long, atBound},
		{atBound + "y:" + long, "Debian"},
		{long, ""},
		{":" + long, ""},
	} {
		got, ok := coveringEntry(feed.AffectedPackage{
			Ecosystem: tc.ecosystem, PackageName: "openssl", Namespace: "ns", RangeType: "SEMVER",
			Introduced: "0", Fixed: "3.0", LastAffected: "2.9", Events: json.RawMessage(`[]`),
		})
		want := feed.AffectedPackage{Ecosystem: tc.want, PackageName: "openssl", Namespace: "ns", RangeType: "SEMVER"}
		if tc.want == "" {
			want = feed.AffectedPackage{}
		}
		if ok != (tc.want != "") || !reflect.DeepEqual(got, want) {
			t.Errorf("coveringEntry for %.20q of %d bytes = %+v, %v; want %+v", tc.ecosystem, len(tc.ecosystem), got, ok, want)
		}
	}
}
