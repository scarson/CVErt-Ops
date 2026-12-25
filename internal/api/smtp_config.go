// ABOUTME: The mail server settings every API email is sent with.
// ABOUTME: Follows a config reload; a sender reads them once per email.
package api

import (
	"github.com/danielgtaylor/huma/v2"

	"github.com/scarson/cvert-ops/internal/notify"
)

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

// requireMailServer returns the refusal of a mail that a signed-in or signing-in user asks for
// when no mail server is configured. Endpoints that anyone can call with an address, such as
// forgot-password, answer the same for every address and do not use it.
func (srv *Server) requireMailServer() error {
	if srv.smtpConfig().Host != "" {
		return nil
	}
	return huma.Error503ServiceUnavailable(
		"This server cannot send email because no mail server is configured. Ask its administrator to set one up.")
}
