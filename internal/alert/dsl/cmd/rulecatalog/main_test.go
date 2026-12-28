// ABOUTME: Drift test of the rule language reference: the file committed in internal/mcpserver must be exactly
// ABOUTME: what the generator writes from the live field registry, so a field change cannot leave the tools behind.
package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestRuleCatalogCurrent(t *testing.T) {
	t.Parallel()
	committed, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "mcpserver", referenceFile))
	if err != nil {
		t.Fatalf("read the committed reference: %v (regenerate it: go generate ./internal/mcpserver/)", err)
	}
	if want := render(); !bytes.Equal(committed, want) {
		t.Errorf("internal/mcpserver/%s is not the generator's output for the current field registry: "+
			"regenerate it with go generate ./internal/mcpserver/ (committed %d bytes, generated %d)", referenceFile, len(committed), len(want))
	}
}
