// ABOUTME: Applies reloaded settings to the parts of serve and worker that do not read the reloadable config themselves.
// ABOUTME: Covers the log level and syslog forwarding; also gives the delivery worker its mail server settings.
package main

import (
	"log/slog"

	"github.com/scarson/cvert-ops/internal/config"
	"github.com/scarson/cvert-ops/internal/notify"
	"github.com/scarson/cvert-ops/internal/secure"
)

// reloadApplier returns the function to call after each config reload, by SIGHUP or the
// admin API. It sets the log level and the syslog forwarding from holder.
func reloadApplier(holder *config.Holder, eventWriter *secure.EventWriter) func() {
	return func() {
		rc := holder.Load()
		if rc == nil {
			return
		}
		applyLogLevel(rc)
		configureSyslog(eventWriter, rc)
	}
}

// applyLogLevel sets the process's log level to rc's. A value that is no level is logged and
// changes nothing.
func applyLogLevel(rc *config.ReloadableConfig) {
	level, err := config.ParseLogLevel(rc.LogLevel)
	if err != nil {
		slog.Error("log level not updated", "error", err)
		return
	}
	logLevel.Set(level)
	slog.Info("log level updated", "level", level)
}

// configureSyslog applies rc's SIEM settings to eventWriter. A failure is logged and
// leaves the forwarding in place as it is: at startup, events go to the database only.
func configureSyslog(eventWriter *secure.EventWriter, rc *config.ReloadableConfig) {
	if err := eventWriter.ConfigureSyslog(rc.SIEMSyslogAddr, rc.SIEMSyslogFormat); err != nil {
		slog.Error("SIEM syslog configuration failed", "error", err)
		return
	}
	slog.Info("SIEM syslog forwarding", "enabled", rc.SIEMSyslogAddr != "", "addr", rc.SIEMSyslogAddr, "format", rc.SIEMSyslogFormat)
}

// reloadableSMTP returns a mail server source that reads holder at each email, so a
// reload takes effect at the next one.
func reloadableSMTP(holder *config.Holder) notify.SMTPSource {
	return func() notify.SmtpConfig {
		return notify.SmtpConfig(holder.Load().SMTP())
	}
}
