// ABOUTME: Identifies the release line named by a package version.
// ABOUTME: Version order remains specific to each ecosystem.
package version

import (
	"regexp"
	"strings"
)

var linePrefix = regexp.MustCompile(`^[vV]?(?:([0-9]+)!)?([0-9]+)(?:\.([0-9]+))?`)

// ReleaseLine returns an equality key for the epoch and first two release
// numbers, or "" without a numeric prefix. A missing minor number means zero.
func ReleaseLine(v string) string {
	if len(v) > maxVersionLen {
		return ""
	}
	m := linePrefix.FindStringSubmatch(v)
	if m == nil {
		return ""
	}
	epoch := strings.TrimLeft(m[1], "0")
	if epoch != "" {
		epoch += "!"
	}
	return epoch + lineNumber(m[2]) + "." + lineNumber(m[3])
}

func lineNumber(n string) string {
	if n = strings.TrimLeft(n, "0"); n == "" {
		return "0"
	}
	return n
}
