// ABOUTME: The build's version, which cvert --version prints and the User-Agent carries as cvert/<version>.
// ABOUTME: A linker flag sets it (the Dockerfile does); otherwise it comes from the build information Go records.
package main

import "runtime/debug"

// version is the build's version when set with
// -ldflags "-X main.version=<version>"; empty means buildVersion reads it from
// the build information.
var version string

// buildVersion returns version when set; otherwise the main module's version
// (a go install of a tagged or pseudo version, or a build in a checkout), then
// the VCS revision Go recorded, then "dev".
func buildVersion() string {
	if version != "" {
		return version
	}
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return "dev"
	}
	if v := info.Main.Version; v != "" && v != "(devel)" {
		return v
	}
	revision, modified := "", false
	for _, s := range info.Settings {
		switch s.Key {
		case "vcs.revision":
			revision = s.Value
		case "vcs.modified":
			modified = s.Value == "true"
		}
	}
	switch {
	case revision == "":
		return "dev"
	case modified:
		return revision + "-dirty"
	default:
		return revision
	}
}
