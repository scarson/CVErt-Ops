// ABOUTME: Compares the networks the outbound client's policy blocks with safeurl's own list.
// ABOUTME: Reads that list from safeurl's source, because safeurl does not export it.
package notify

import (
	"go/ast"
	"go/parser"
	"go/token"
	"net/netip"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"testing"

	"github.com/doyensec/safeurl"
)

// TestBlockedNetworks_AreThoseOfSafeurl fails when a safeurl upgrade blocks other IPv4
// networks than blockedNetworks names. Until the two agree again, CheckDestination passes
// an address that the client refuses, or both refuse one that safeurl allows.
func TestBlockedNetworks_AreThoseOfSafeurl(t *testing.T) {
	t.Parallel()
	configFile, _ := runtime.FuncForPC(reflect.ValueOf(safeurl.GetConfigBuilder).Pointer()).FileLine(0)
	file, err := parser.ParseFile(token.NewFileSet(), filepath.Join(filepath.Dir(configFile), "ip.go"), nil, 0)
	if err != nil {
		t.Fatalf("parse safeurl's source: %v", err)
	}
	var want []string
	ast.Inspect(file, func(n ast.Node) bool {
		spec, ok := n.(*ast.ValueSpec)
		if !ok || spec.Names[0].Name != "privateNetworks" {
			return true
		}
		ast.Inspect(spec, func(n ast.Node) bool {
			lit, ok := n.(*ast.BasicLit)
			if !ok {
				return true
			}
			text, err := strconv.Unquote(lit.Value)
			if err != nil {
				t.Fatalf("unquote %s: %v", lit.Value, err)
			}
			if netip.MustParsePrefix(text).Addr().Is4() {
				want = append(want, text)
			}
			return true
		})
		return false
	})
	slices.Sort(want)
	if len(want) == 0 {
		t.Fatal("no IPv4 network found in safeurl's privateNetworks")
	}
	if got := slices.Sorted(slices.Values(blockedNetworks)); !slices.Equal(got, want) {
		t.Errorf("blockedNetworks = %v\nsafeurl blocks    %v", got, want)
	}
}
