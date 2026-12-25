// ABOUTME: Admin endpoint to reload configuration from the secrets file.
// ABOUTME: Cross-platform alternative to SIGHUP for triggering config reload.
package api

import (
	"log/slog"
	"net/http"

	"github.com/scarson/cvert-ops/internal/config"
	"github.com/scarson/cvert-ops/internal/secure"
)

// adminReloadConfigHandler handles POST /api/v1/admin/reload-config.
// Re-reads the secrets file and atomically updates the config holder via
// config.ReloadConfig, which also calls applyReload on success.
// Does not accept secrets in the request body (avoids leaking secrets in HTTP logs).
func (srv *Server) adminReloadConfigHandler(w http.ResponseWriter, r *http.Request) {
	secretsFile := srv.cfg.SecretsFile
	if secretsFile == "" {
		writeJSON(w, http.StatusOK, map[string]string{"message": "no secrets file configured"})
		return
	}

	if srv.configHolder == nil {
		slog.ErrorContext(r.Context(), "admin reload-config: config holder not initialized")
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}

	// Use ReloadConfig for parity with SIGHUP handler (includes applyReload).
	oldCfg := srv.configHolder.Load()
	config.ReloadConfig(srv.configHolder, secretsFile, srv.applyReload)
	newCfg := srv.configHolder.Load()

	// If the pointer didn't change, reload failed — config was kept.
	if oldCfg == newCfg {
		writeProblem(w, http.StatusBadRequest, "config reload failed: check server logs for details")
		return
	}

	// The configuration is already in force here, so the caller hears of a missing event, not of a
	// failure. Record has put the event into the server log.
	message := "config reloaded"
	if err := srv.eventWriter.Record(r.Context(), actionEvent(r, secure.EventAdminConfigReloaded, nil, nil)); err != nil {
		message = "config reloaded, but the security event could not be stored: the server log has it"
	}
	writeJSON(w, http.StatusOK, map[string]string{"message": message})
}
