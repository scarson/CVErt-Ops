// ABOUTME: Checks that the SQL which finds the packages of versioned watchlist items builds the keys the version check looks up.
// ABOUTME: A key that differed would lose a candidate, and so an alert.
package store_test

import (
	"context"
	"slices"
	"testing"

	"github.com/lib/pq"

	"github.com/scarson/cvert-ops/internal/ecosystem"
	"github.com/scarson/cvert-ops/internal/testutil"
)

func TestVersionItemKeys_SQLAgreesWithGo(t *testing.T) {
	t.Parallel()
	tdb := testutil.NewTestDB(t)
	ctx := context.Background()
	compared := 0
	for _, eco := range append(ecosystem.Names(), ecosystem.DrupalPackages) {
		if ecosystem.IsDistro(eco) {
			continue // an item of a distribution has no version
		}
		for _, name := range []string{"lodash", "@Scope/Foo_Bar", "Foo--Bar_.baz", "org.example:Lib", "drupal/Web_Form"} {
			var streams []string
			var key string
			if err := tdb.DB().QueryRowContext(ctx, `SELECT `+ecosystem.ReleaseStreamsSQL("eco")+`, `+ecosystem.PackageKeyForSQL("eco", "name")+`
				FROM (SELECT $1::text AS eco, $2::text AS name) item`, eco, name).Scan(pq.Array(&streams), &key); err != nil {
				t.Fatalf("%s %s: %v", eco, name, err)
			}
			want := ecosystem.ReleaseStreams(eco)
			slices.Sort(streams)
			slices.Sort(want)
			if !slices.Equal(streams, want) {
				t.Errorf("%s: streams in SQL %q, in Go %q", eco, streams, want)
			}
			if want := ecosystem.PackageKeyFor(eco, name); key != want {
				t.Errorf("%s %s: key in SQL %q, in Go %q", eco, name, key, want)
			}
			compared++
		}
	}
	if compared < 50 {
		t.Fatalf("compared %d names, want at least 50", compared)
	}
}
