// ABOUTME: Guards that client.gen.go is what the pinned generator makes from openapi.json and the committed configuration.
// ABOUTME: Also guards that the generated client never calls the runtime's JSON merge.
package gen_test

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"testing"
	"time"

	"go.yaml.in/yaml/v4"
)

const (
	regenerateCommand = "go generate ./internal/apiclient/gen/"
	generatorModule   = "github.com/oapi-codegen/oapi-codegen/v2 v2.9.0 and its dependencies"
	generatorTimeout  = 4 * time.Minute
)

// requireNoOutputKey fails the test when oapi-codegen.yaml names an output
// file. With one, the generator would write into the checkout instead of to
// standard output, before anything is compared.
func requireNoOutputKey(t *testing.T) {
	t.Helper()
	raw, err := os.ReadFile("oapi-codegen.yaml")
	if err != nil {
		t.Fatalf("read oapi-codegen.yaml: %v", err)
	}
	var cfg map[string]any
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		t.Fatalf("parse oapi-codegen.yaml: %v", err)
	}
	if v, ok := cfg["output"]; ok {
		t.Fatalf("oapi-codegen.yaml has an output key (%v); remove it: generate.go passes -o, and this test reads the generator's standard output", v)
	}
}

// TestClientInStep runs the generator pinned in tools/go.mod with the
// committed configuration and overlay against the committed openapi.json, and
// compares its standard output with client.gen.go byte for byte. It runs in
// the package directory, as go generate does, because the configuration's
// overlay path resolves against the working directory.
//
// The generator is built from the module cache. When its modules are not
// there, go downloads them, so the first run needs network access to the
// module proxy; the run is bounded by generatorTimeout so a stalled download
// fails the test instead of hanging it.
func TestClientInStep(t *testing.T) {
	root := repoRoot(t)
	pkgDir, err := os.Getwd()
	if err != nil {
		t.Fatalf("working directory: %v", err)
	}
	requireNoOutputKey(t)

	ctx, cancel := context.WithTimeout(t.Context(), generatorTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "go", "tool", //nolint:gosec // G204: the arguments are fixed paths under the repository root, not outside input
		"-modfile="+filepath.Join(root, "tools", "go.mod"),
		"oapi-codegen",
		"-config", "oapi-codegen.yaml",
		filepath.Join(root, "openapi.json"),
	)
	cmd.Dir = pkgDir
	// go tool runs the built generator as a child process; if the deadline
	// kills go, stop waiting for the child's output after this long.
	cmd.WaitDelay = 10 * time.Second
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			err = fmt.Errorf("%w (no result within %s)", ctx.Err(), generatorTimeout)
		}
		t.Fatalf("could not run the generator: %v\n"+
			"go tool builds %s from tools/go.mod using the module cache, and downloads "+
			"its modules from the module proxy when the cache lacks them.\n"+
			"go tool output:\n%s", err, generatorModule, stderr.String())
	}

	committed, err := os.ReadFile(filepath.Join(pkgDir, "client.gen.go"))
	if err != nil {
		t.Fatalf("read client.gen.go: %v (regenerate with %s)", err, regenerateCommand)
	}
	generated := stdout.Bytes()
	if !bytes.Equal(committed, generated) {
		line, want, got := firstDifference(generated, committed)
		t.Fatalf("client.gen.go is not what the generator makes from openapi.json; regenerate with %s and commit it.\n"+
			"first difference at line %d:\n  generator: %q\n  committed: %q\n"+
			"(generator output %d bytes, committed %d bytes)\ngenerator stderr:\n%s",
			regenerateCommand, line, want, got, len(generated), len(committed), stderr.String())
	}
}

// firstDifference returns the 1-based number of the first line at which a and
// b differ, and that line of each.
func firstDifference(a, b []byte) (int, string, string) {
	al := bytes.Split(a, []byte("\n"))
	bl := bytes.Split(b, []byte("\n"))
	for i := 0; i < len(al) || i < len(bl); i++ {
		var x, y []byte
		if i < len(al) {
			x = al[i]
		}
		if i < len(bl) {
			y = bl[i]
		}
		if !bytes.Equal(x, y) || i >= len(al) || i >= len(bl) {
			return i + 1, string(x), string(y)
		}
	}
	return 0, "", ""
}

// TestClientMakesNoUnionMerge checks that client.gen.go has no union type and
// no call into the runtime's JSON merge. Sam accepted the unmaintained
// github.com/apapsch/go-jsonmerge/v2 module, which the runtime imports, on the
// condition that the generated client never reaches it.
func TestClientMakesNoUnionMerge(t *testing.T) {
	src, err := os.ReadFile("client.gen.go")
	if err != nil {
		t.Fatalf("read client.gen.go: %v", err)
	}
	for _, re := range []*regexp.Regexp{
		regexp.MustCompile(`(?i)jsonmerge`),
		regexp.MustCompile(`\bunion\s+json\.RawMessage`),
	} {
		if loc := re.FindIndex(src); loc != nil {
			line := bytes.Count(src[:loc[0]], []byte("\n")) + 1
			t.Errorf("client.gen.go line %d matches %s: %q", line, re, src[loc[0]:loc[1]])
		}
	}
}
