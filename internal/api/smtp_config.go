// ABOUTME: The mail server settings every API email is sent with.
// ABOUTME: Follows a config reload; a sender reads them once per email.
package api

import "github.com/scarson/cvert-ops/internal/notify"

// smtpConfig returns the mail server settings to send the next email with: the reloadable
// config's, or the startup config's when the server has no reloadable config.
func (srv *Server) smtpConfig() notify.SmtpConfig {
	if srv.configHolder != nil {
		if rc := srv.configHolder.Load(); rc != nil {
			return notify.SmtpConfig(rc.SMTP())
		}
	}
	return notify.SmtpConfig(srv.cfg.SMTP())
}
