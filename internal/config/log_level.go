// ABOUTME: Parses LOG_LEVEL, for startup and for a config reload.
// ABOUTME: Both refuse a name that is no level rather than choosing one.
package config

import (
	"fmt"
	"log/slog"
	"strings"
)

// ParseLogLevel returns the level a LOG_LEVEL value names, in any letter case. An empty
// value means info, the setting's default.
func ParseLogLevel(name string) (slog.Level, error) {
	switch strings.ToLower(name) {
	case "debug":
		return slog.LevelDebug, nil
	case "info", "":
		return slog.LevelInfo, nil
	case "warn":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	default:
		return 0, fmt.Errorf("LOG_LEVEL must be debug, info, warn or error, got %q", name)
	}
}
