// ABOUTME: Tests for the embedded vendor feed presets and for resolving the effective generic feed set.
// ABOUTME: Covers preset validity, preset inheritance in YAML files, preset selection and duplicate names.
package generic

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPresets_AllValid(t *testing.T) {
	t.Parallel()
	presets, err := Presets()
	require.NoError(t, err)

	var names []string
	for _, p := range presets {
		names = append(names, p.Name)
		assert.NoError(t, p.Validate(), p.Name)
		assert.NotEmpty(t, p.Title, p.Name)
		assert.NotEmpty(t, p.Schedule, "%s: a preset is scheduled", p.Name)
		assert.Equal(t, "csaf", p.Format, p.Name)
		assert.NotEqual(t, csafIndexDocument, p.csafIndex(), "%s: a preset lists a vendor's documents", p.Name)
		assert.True(t, strings.HasPrefix(p.URL, "https://"), p.Name)
		assert.Empty(t, p.Preset, p.Name)
	}
	assert.Equal(t, []string{"cisa-ics", "cisco", "fortinet", "hpe-aruba", "oracle", "paloalto", "schneider", "siemens"}, names,
		"presets are listed by name")
}

func TestPreset_Lookup(t *testing.T) {
	t.Parallel()
	p, ok := Preset("paloalto")
	require.True(t, ok)
	assert.Equal(t, "https://security.paloaltonetworks.com/.well-known/csaf/changes.csv", p.URL)

	// The golden test serves whatever path a preset names, so the vendor
	// endpoint itself is pinned here.
	cisco, ok := Preset("cisco")
	require.True(t, ok)
	assert.Equal(t, "https://www.cisco.com/.well-known/csaf/changes.csv", cisco.URL)
	assert.Equal(t, csafIndexChangesCSV, cisco.CSAF.Index)
	assert.Equal(t, "https://www.cisco.com/.well-known/csaf/", cisco.CSAF.DocumentPrefix)

	_, ok = Preset("nope")
	assert.False(t, ok)
}

func TestParseConfig_PresetInheritsAndOverrides(t *testing.T) {
	t.Parallel()
	cfg, err := ParseConfig([]byte("preset: paloalto\nschedule: \"0 */12 * * *\"\ncsaf:\n  documents_per_page: 10\n"))
	require.NoError(t, err)
	assert.Equal(t, "paloalto", cfg.Name, "the name defaults to the preset's")
	assert.Equal(t, "0 */12 * * *", cfg.Schedule)
	assert.Equal(t, "https://security.paloaltonetworks.com/.well-known/csaf/changes.csv", cfg.URL)
	assert.Equal(t, csafIndexChangesCSV, cfg.CSAF.Index, "fields the file does not set come from the preset")
	assert.Equal(t, 10, cfg.CSAF.DocumentsPerPage)
	require.NoError(t, cfg.Validate())

	renamed, err := ParseConfig([]byte("preset: oracle\nname: oracle-weekly\n"))
	require.NoError(t, err)
	assert.Equal(t, "oracle-weekly", renamed.Name)
}

func TestParseConfig_UnknownPreset(t *testing.T) {
	t.Parallel()
	_, err := ParseConfig([]byte("preset: nope\n"))
	assert.ErrorContains(t, err, `unknown preset "nope"`)
}

func writeFeedFile(t *testing.T, dir, name, body string) {
	t.Helper()
	require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600))
}

func TestResolveFeeds_PresetsAndFiles(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeFeedFile(t, dir, "scanner.yaml", "name: scanner\nurl: https://scanner.test/api\nformat: json\nmapping:\n  root: items\n  fields:\n    cve_id: cve\n")
	writeFeedFile(t, dir, "oracle.yaml", "preset: oracle\nschedule: \"0 0 * * *\"\n")

	configs, errs := ResolveFeeds(dir, []string{" paloalto ", "siemens", ""})
	require.Empty(t, errs)
	byName := map[string]Config{}
	for _, c := range configs {
		byName[c.Name] = c
	}
	assert.Len(t, configs, 4)
	assert.Contains(t, byName, "paloalto")
	assert.Contains(t, byName, "siemens")
	assert.Contains(t, byName, "scanner")
	assert.Equal(t, "0 0 * * *", byName["oracle"].Schedule)
}

func TestResolveFeeds_PresetsWithoutDirectory(t *testing.T) {
	t.Parallel()
	configs, errs := ResolveFeeds("", []string{"fortinet"})
	require.Empty(t, errs)
	require.Len(t, configs, 1)
	assert.Equal(t, "fortinet", configs[0].Name)
}

func TestResolveFeeds_UnknownPresetIsAnError(t *testing.T) {
	t.Parallel()
	configs, errs := ResolveFeeds("", []string{"oracle", "nope"})
	require.Len(t, errs, 1)
	assert.ErrorContains(t, errs[0], `"nope"`)
	require.Len(t, configs, 1, "the known preset still loads")
}

func TestResolveFeeds_DuplicateNamesRejected(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	// Both files define a feed named oracle, and so does the selected preset.
	writeFeedFile(t, dir, "a.yaml", "preset: oracle\n")
	writeFeedFile(t, dir, "b.yaml", "preset: oracle\nschedule: \"0 0 * * *\"\n")

	configs, errs := ResolveFeeds(dir, []string{"oracle"})
	require.Len(t, errs, 2)
	for _, err := range errs {
		assert.ErrorContains(t, err, `feed "oracle" is already defined`)
	}
	require.Len(t, configs, 1, "the first definition loads")
}
