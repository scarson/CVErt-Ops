// ABOUTME: Tests for the validate-feeds CLI subcommand.
// ABOUTME: Verifies exit codes and output for valid, invalid, and missing feed configs.
package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateFeeds_ValidDir(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "good.yaml"), []byte(`
name: my-scanner
url: http://example.com/api
format: json
mapping:
  root: items
  fields:
    cve_id: id
`), 0o600); err != nil {
		t.Fatal(err)
	}

	err := runValidateFeeds(dir, nil, false)
	if err != nil {
		t.Fatalf("expected no error for valid config, got: %v", err)
	}
}

func TestValidateFeeds_InvalidConfig(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	// Missing required fields.
	if err := os.WriteFile(filepath.Join(dir, "bad.yaml"), []byte(`
name: bad-feed
`), 0o600); err != nil {
		t.Fatal(err)
	}

	err := runValidateFeeds(dir, nil, false)
	if err == nil {
		t.Fatal("expected error for invalid config, got nil")
	}
}

func TestValidateFeeds_EmptyDir(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	err := runValidateFeeds(dir, nil, false)
	if err == nil {
		t.Fatal("expected error for empty directory, got nil")
	}
}

func TestValidateFeeds_MixedConfigs(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "good.yaml"), []byte(`
name: good-feed
url: http://example.com/api
format: json
mapping:
  root: items
  fields:
    cve_id: id
`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "bad.yaml"), []byte(`
name: bad-feed
`), 0o600); err != nil {
		t.Fatal(err)
	}

	err := runValidateFeeds(dir, nil, false)
	if err == nil {
		t.Fatal("expected error when any config is invalid, got nil")
	}
}

func TestValidateFeeds_ReservedName(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "reserved.yaml"), []byte(`
name: nvd
url: http://example.com/api
format: json
mapping:
  root: items
  fields:
    cve_id: id
`), 0o600); err != nil {
		t.Fatal(err)
	}

	err := runValidateFeeds(dir, nil, false)
	if err == nil {
		t.Fatal("expected error for reserved feed name, got nil")
	}
}

func TestValidateFeeds_NonexistentDir(t *testing.T) {
	t.Parallel()
	err := runValidateFeeds("/nonexistent/path", nil, false)
	if err == nil {
		t.Fatal("expected error for nonexistent directory, got nil")
	}
}

func TestValidateFeeds_DryRunReturnsError(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "good.yaml"), []byte(`
name: my-scanner
url: http://example.com/api
format: json
mapping:
  root: items
  fields:
    cve_id: id
`), 0o600); err != nil {
		t.Fatal(err)
	}

	err := runValidateFeeds(dir, nil, true)
	if err == nil {
		t.Fatal("expected error for --dry-run, got nil")
	}
	if !strings.Contains(err.Error(), "not yet implemented") {
		t.Fatalf("expected error to mention 'not yet implemented', got: %v", err)
	}
}

func TestValidateFeeds_PresetsWithoutDirectory(t *testing.T) {
	t.Parallel()
	if err := runValidateFeeds("", []string{"oracle", "paloalto"}, false); err != nil {
		t.Fatalf("expected selected presets to validate, got: %v", err)
	}
}

func TestValidateFeeds_UnknownPreset(t *testing.T) {
	t.Parallel()
	err := runValidateFeeds("", []string{"oracle", "nope"}, false)
	if err == nil {
		t.Fatal("expected error for an unknown preset, got nil")
	}
}

func TestValidateFeeds_NothingConfigured(t *testing.T) {
	t.Parallel()
	if err := runValidateFeeds("", nil, false); err == nil {
		t.Fatal("expected error with neither a feeds directory nor presets, got nil")
	}
}

func TestListPresets(t *testing.T) {
	t.Parallel()
	var out strings.Builder
	if err := listPresets(&out); err != nil {
		t.Fatalf("listPresets: %v", err)
	}
	for _, want := range []string{
		"oracle", "paloalto", "cisco", "fortinet", "siemens", "schneider", "hpe-aruba", "cisa-ics",
		"https://security.paloaltonetworks.com/.well-known/csaf/changes.csv", "changes_csv",
		"Palo Alto Networks Security Advisories",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("preset list missing %q:\n%s", want, out.String())
		}
	}
}
