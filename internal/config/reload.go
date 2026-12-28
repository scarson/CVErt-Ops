// ABOUTME: Reloads hot-reloadable configuration from the secrets file.
// ABOUTME: Called by SIGHUP handler (Unix) and the admin API endpoint.
package config

import "log/slog"

// ReloadConfig reads the secrets file and atomically updates the config holder.
// If apply is non-nil, it is called after a successful reload to pass the settings on to
// components that do not read the holder themselves. Concurrent calls run one after
// another. Panics are recovered so callers (signal handlers, HTTP handlers) never crash
// the process.
func ReloadConfig(holder *Holder, secretsFile string, apply func()) {
	defer func() {
		if r := recover(); r != nil {
			slog.Error("config reload panicked", "panic", r)
		}
	}()

	if secretsFile == "" {
		slog.Info("config reload requested but CVERTOPS_SECRETS_FILE not configured — no-op")
		return
	}

	holder.reloading.Lock()
	defer holder.reloading.Unlock()
	newCfg, err := LoadFromSecretsFile(secretsFile, holder.Load())
	if err != nil {
		slog.Error("config reload failed — keeping current config", "error", err)
		return
	}

	holder.Store(newCfg)
	slog.Info("config reloaded successfully")

	if apply != nil {
		apply()
	}
}
