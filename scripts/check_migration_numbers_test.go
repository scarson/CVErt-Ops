// ABOUTME: Tests the check of migration numbers against git repositories made for each case.
// ABOUTME: Needs only git and bash.
package scripts_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckMigrationNumbers(t *testing.T) {
	t.Parallel()
	script, err := filepath.Abs("check-migration-numbers.sh")
	if err != nil {
		t.Fatal(err)
	}
	pair := func(name string) []string { return []string{name + ".up.sql", name + ".down.sql"} }

	for _, tc := range []struct {
		name        string
		add, remove []string
		want        string // part of the refusal, "" if the change is fine
	}{
		{"no migration", nil, nil, ""},
		{"next number", pair("000003_c"), nil, ""},
		{"two in one change, with a gap", append(pair("000004_c"), pair("000005_d")...), nil, ""},
		{"number of a base migration", pair("000002_c"), nil, "migrations/000002_c.up.sql must have a number above 000002"},
		{"number below the base", pair("000000_c"), nil, "must have a number above 000002"},
		{"one number twice", append(pair("000003_c"), pair("000003_d")...), nil, "two migrations have the number 000003 (up)"},
		{"no way down", []string{"000003_c.up.sql"}, nil, "migration 000003_c has no .up.sql or no .down.sql"},
		{"short number", pair("3_c"), nil, "is not named NNNNNN_name"},
		{"base migration renamed", pair("000003_b"), pair("000002_b"), "migrations/000002_b.up.sql is in the base and is gone or renamed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			run := func(name string, args ...string) (string, error) {
				cmd := exec.CommandContext(t.Context(), name, args...) //nolint:gosec // G204: commands of this test
				cmd.Dir = dir
				cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_CONFIG_NOSYSTEM=1")
				out, err := cmd.CombinedOutput()
				return string(out), err
			}
			git := func(args ...string) {
				t.Helper()
				if out, err := run("git", append([]string{"-c", "user.name=t", "-c", "user.email=t@example.com"}, args...)...); err != nil {
					t.Fatalf("git %v: %v\n%s", args, err, out)
				}
			}
			write := func(files []string) {
				t.Helper()
				for _, file := range files {
					if err := os.WriteFile(filepath.Join(dir, "migrations", file), []byte("SELECT 1;\n"), 0o600); err != nil {
						t.Fatal(err)
					}
				}
			}
			if err := os.Mkdir(filepath.Join(dir, "migrations"), 0o700); err != nil {
				t.Fatal(err)
			}
			git("init", "-q", "-b", "main")
			write(append(pair("000001_a"), pair("000002_b")...))
			if err := os.WriteFile(filepath.Join(dir, "migrations", "embed.go"), []byte("package migrations\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			git("add", ".")
			git("commit", "-q", "-m", "base")
			for _, file := range tc.remove {
				git("rm", "-q", "migrations/"+file)
			}
			write(tc.add)
			git("add", ".")
			git("commit", "-q", "--allow-empty", "-m", "change")

			out, err := run("bash", script)
			switch {
			case tc.want == "" && err != nil:
				t.Errorf("refused: %v\n%s", err, out)
			case tc.want != "" && (err == nil || !strings.Contains(out, tc.want)):
				t.Errorf("error %v, output %q; want a refusal with %q", err, out, tc.want)
			}
		})
	}
}
