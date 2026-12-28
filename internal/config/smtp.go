// ABOUTME: The mail server settings, as one value read from the startup or the reloadable config.
// ABOUTME: A sender takes one value per email, so a reload never mixes two servers' settings.
package config

// SMTPSettings says how to reach the mail server and who sends. Its fields are those of
// notify.SmtpConfig, so that one converts to the other.
type SMTPSettings struct {
	Host     string
	Port     int
	From     string
	Username string
	Password string
	TLS      bool
}

// SMTP returns the mail server settings the process started with.
func (c *Config) SMTP() SMTPSettings {
	return SMTPSettings{
		Host:     c.SMTPHost,
		Port:     c.SMTPPort,
		From:     c.SMTPFrom,
		Username: c.SMTPUsername,
		Password: c.SMTPPassword,
		TLS:      c.SMTPTLS,
	}
}

// SMTP returns the mail server settings in rc.
func (rc *ReloadableConfig) SMTP() SMTPSettings {
	return SMTPSettings{
		Host:     rc.SMTPHost,
		Port:     rc.SMTPPort,
		From:     rc.SMTPFrom,
		Username: rc.SMTPUsername,
		Password: rc.SMTPPassword,
		TLS:      rc.SMTPTLS,
	}
}
