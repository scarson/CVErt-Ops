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
		released    bool     // the base has a release tag
		unreleased  []string // on the base after that release
		add, remove []string
		want        string // part of the refusal, "" if the change is fine
	}{
		{"no migration", true, nil, nil, nil, ""},
		{"next number", true, nil, pair("000003_c"), nil, ""},
		{"next number before the first release", false, nil, pair("000003_c"), nil, ""},
		{"two in one change, with a gap", true, nil, append(pair("000004_c"), pair("000005_d")...), nil, ""},
		{"number of a base migration", true, nil, pair("000002_c"), nil, "migrations/000002_c.up.sql must have a number above 000002"},
		{"number below the base", true, nil, pair("000000_c"), nil, "must have a number above 000002"},
		{"one number twice", true, nil, append(pair("000003_c"), pair("000003_d")...), nil, "two migrations have the number 000003 (up)"},
		{"no way down", true, nil, []string{"000003_c.up.sql"}, nil, "migration 000003_c has no .up.sql or no .down.sql"},
		{"short number", true, nil, pair("3_c"), nil, "is not named NNNNNN_name"},
		{"released migration renamed", true, nil, pair("000003_b"), pair("000002_b"), "migrations/000002_b.up.sql is in release v0.1.0 and was changed"},
		{"released migration edited", true, nil, []string{"000002_b.up.sql"}, nil, "migrations/000002_b.up.sql is in release v0.1.0 and was changed"},
		{"collision on the base put right", true, append(pair("000003_c"), pair("000003_d")...), pair("000004_d"), pair("000003_d"), ""},
		{"collision on the base left alone", true, append(pair("000003_c"), pair("000003_d")...), nil, nil, "two migrations have the number 000003 (up)"},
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
			write := func(sql string, files []string) {
				t.Helper()
				for _, file := range files {
					if err := os.WriteFile(filepath.Join(dir, "migrations", file), []byte(sql), 0o600); err != nil {
						t.Fatal(err)
					}
				}
			}
			if err := os.Mkdir(filepath.Join(dir, "migrations"), 0o700); err != nil {
				t.Fatal(err)
			}
			git("init", "-q", "-b", "main")
			write("SELECT 1;\n", append(pair("000001_a"), pair("000002_b")...))
			if err := os.WriteFile(filepath.Join(dir, "migrations", "embed.go"), []byte("package migrations\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			git("add", ".")
			git("commit", "-q", "-m", "release")
			if tc.released {
				git("tag", "-a", "v0.1.0", "-m", "v0.1.0")
			}
			write("SELECT 1;\n", tc.unreleased)
			git("add", ".")
			git("commit", "-q", "--allow-empty", "-m", "base")
			for _, file := range tc.remove {
				git("rm", "-q", "migrations/"+file)
			}
			write("SELECT 2;\n", tc.add)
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
