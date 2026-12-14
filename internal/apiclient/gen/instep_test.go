// ABOUTME: Guards that client.gen.go is what the pinned generator makes from openapi.json and the committed configuration.
// ABOUTME: Also guards that the generated client never calls the runtime's JSON merge.
package gen_test

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"testing"
)

const regenerateCommand = "go generate ./internal/apiclient/gen/"

// TestClientInStep runs the generator pinned in tools/go.mod with the
// committed configuration and overlay against the committed openapi.json, and
// compares its standard output with client.gen.go byte for byte. It runs in
// the package directory, as go generate does, because the configuration's
// overlay path resolves against the working directory.
func TestClientInStep(t *testing.T) {
	root := repoRoot(t)
	pkgDir, err := os.Getwd()
	if err != nil {
		t.Fatalf("working directory: %v", err)
	}

	cmd := exec.CommandContext(t.Context(), "go", "tool", //nolint:gosec // G204: the arguments are fixed paths under the repository root, not outside input
		"-modfile="+filepath.Join(root, "tools", "go.mod"),
		"oapi-codegen",
		"-config", "oapi-codegen.yaml",
		filepath.Join(root, "openapi.json"),
	)
	cmd.Dir = pkgDir
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("generator failed: %v\nstderr:\n%s", err, stderr.String())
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
