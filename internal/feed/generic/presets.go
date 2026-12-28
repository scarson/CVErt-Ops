// ABOUTME: Embedded vendor feed presets (complete generic feed configs) and the resolver for the effective feed set.
// ABOUTME: Presets are turned on by name (CVERTOPS_FEED_PRESETS) or extended by a feed file's preset key.
package generic

import (
	"embed"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strings"
	"sync"
)

//go:embed presets/*.yaml
var presetFiles embed.FS

// loadPresets parses every embedded preset once. A preset that does not parse
// or validate is a build defect, caught by the package tests.
var loadPresets = sync.OnceValues(func() ([]Config, error) {
	names, err := fs.Glob(presetFiles, "presets/*.yaml")
	if err != nil {
		return nil, fmt.Errorf("list presets: %w", err)
	}
	presets := make([]Config, 0, len(names))
	for _, name := range names {
		data, err := presetFiles.ReadFile(name)
		if err != nil {
			return nil, fmt.Errorf("read preset %s: %w", name, err)
		}
		cfg, err := parseConfig(data, nil)
		if err != nil {
			return nil, fmt.Errorf("preset %s: %w", name, err)
		}
		if want := strings.TrimSuffix(path.Base(name), ".yaml"); cfg.Name != want {
			return nil, fmt.Errorf("preset %s: name %q does not match its file name", name, cfg.Name)
		}
		if err := cfg.Validate(); err != nil {
			return nil, fmt.Errorf("preset %s: %w", name, err)
		}
		presets = append(presets, *cfg)
	}
	slices.SortFunc(presets, func(a, b Config) int { return strings.Compare(a.Name, b.Name) })
	return presets, nil
})

// Presets returns the embedded vendor feed presets, sorted by name.
func Presets() ([]Config, error) {
	presets, err := loadPresets()
	if err != nil {
		return nil, err
	}
	return slices.Clone(presets), nil
}

// Preset returns the embedded preset with the given name.
func Preset(name string) (Config, bool) {
	presets, err := loadPresets()
	if err != nil {
		return Config{}, false
	}
	for _, p := range presets {
		if p.Name == name {
			return p, true
		}
	}
	return Config{}, false
}

// ResolveFeeds returns the generic feeds to run: the presets named in
// presetNames (blank names are ignored), then the feed files in dir (none when
// dir is empty). A feed whose name is already defined is an error and is not
// loaded, so one name never maps to two configurations. The returned configs
// are valid; each problem is one error.
func ResolveFeeds(dir string, presetNames []string) ([]Config, []error) {
	var configs []Config
	var errs []error
	definedBy := make(map[string]string)
	add := func(cfg Config, source string) {
		if first, dup := definedBy[cfg.Name]; dup {
			errs = append(errs, fmt.Errorf("%s: feed %q is already defined by %s", source, cfg.Name, first))
			return
		}
		definedBy[cfg.Name] = source
		configs = append(configs, cfg)
	}

	for _, name := range presetNames {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		p, ok := Preset(name)
		if !ok {
			errs = append(errs, fmt.Errorf("CVERTOPS_FEED_PRESETS: unknown preset %q", name))
			continue
		}
		add(p, "preset "+name)
	}

	if dir != "" {
		files, fileErrs := loadDirFiles(dir)
		errs = append(errs, fileErrs...)
		for _, f := range files {
			add(f.cfg, f.name)
		}
	}
	return configs, errs
}
