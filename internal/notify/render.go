// ABOUTME: Template rendering for notification and transactional emails.
// ABOUTME: Templates parsed once at init from embedded FS; rendered per delivery.
package notify

import (
	"bytes"
	"embed"
	"fmt"
	htmltpl "html/template"
	"regexp"
	"strings"
	texttpl "text/template"
	"unicode"

	"github.com/scarson/cvert-ops/internal/textclean"
)

//go:embed templates/*.tmpl
var templateFS embed.FS

// Template function maps shared by both HTML and text templates.
var funcMap = map[string]any{
	// deref dereferences a *float64 for use in printf. Returns 0 if nil.
	"deref": func(v *float64) float64 {
		if v == nil {
			return 0
		}
		return *v
	},
	// pct converts a 0-1 float to 0-100 for percentage display.
	"pct": func(v float64) float64 {
		return v * 100
	},
	// sevColor returns a CSS background color for a severity level.
	"sevColor": func(sev string) string {
		switch strings.ToLower(sev) {
		case "critical":
			return "#7b2d8b"
		case "high":
			return "#dc3545"
		case "medium":
			return "#fd7e14"
		case "low":
			return "#ffc107"
		default:
			return "#6c757d"
		}
	},
}

// PasswordResetData holds template data for password reset emails.
type PasswordResetData struct {
	Email     string
	ResetURL  string
	ExpiresIn string // e.g., "1 hour"
}

// EmailVerificationData holds template data for email verification emails.
type EmailVerificationData struct {
	Email     string
	VerifyURL string
	ExpiresIn string // e.g., "24 hours"
}

// MFAOTPData holds template data for MFA verification code emails.
type MFAOTPData struct {
	Code      string
	ExpiresIn string // e.g., "10 minutes"
}

// InvitationData holds template data for invitation emails.
type InvitationData struct {
	OrgName     string
	InviterName string
	Role        string
	InviteURL   string
	ExpiresAt   string
}

// Parsed templates — one per file to avoid {{define}} namespace collisions.
var (
	alertHTML      *htmltpl.Template
	alertText      *texttpl.Template
	digestHTML     *htmltpl.Template
	digestText     *texttpl.Template
	resolutionHTML *htmltpl.Template
	resolutionText *texttpl.Template
	resetHTML      *htmltpl.Template
	resetText      *texttpl.Template
	verifyHTML     *htmltpl.Template
	verifyText     *texttpl.Template
	inviteHTML     *htmltpl.Template
	inviteText     *texttpl.Template
	mfaOTPHTML     *htmltpl.Template
	mfaOTPText     *texttpl.Template
)

func init() {
	alertHTML = htmltpl.Must(htmltpl.New("").Funcs(htmltpl.FuncMap(funcMap)).ParseFS(templateFS, "templates/email_alert.html.tmpl"))
	alertText = texttpl.Must(texttpl.New("").Funcs(texttpl.FuncMap(funcMap)).ParseFS(templateFS, "templates/email_alert.txt.tmpl"))
	digestHTML = htmltpl.Must(htmltpl.New("").Funcs(htmltpl.FuncMap(funcMap)).ParseFS(templateFS, "templates/email_digest.html.tmpl"))
	digestText = texttpl.Must(texttpl.New("").Funcs(texttpl.FuncMap(funcMap)).ParseFS(templateFS, "templates/email_digest.txt.tmpl"))
	resolutionHTML = htmltpl.Must(htmltpl.New("").Funcs(htmltpl.FuncMap(funcMap)).ParseFS(templateFS, "templates/email_resolution.html.tmpl"))
	resolutionText = texttpl.Must(texttpl.New("").Funcs(texttpl.FuncMap(funcMap)).ParseFS(templateFS, "templates/email_resolution.txt.tmpl"))
	resetHTML = htmltpl.Must(htmltpl.New("").ParseFS(templateFS, "templates/email_password_reset.html.tmpl"))
	resetText = texttpl.Must(texttpl.New("").ParseFS(templateFS, "templates/email_password_reset.txt.tmpl"))
	verifyHTML = htmltpl.Must(htmltpl.New("").ParseFS(templateFS, "templates/email_verification.html.tmpl"))
	verifyText = texttpl.Must(texttpl.New("").ParseFS(templateFS, "templates/email_verification.txt.tmpl"))
	inviteHTML = htmltpl.Must(htmltpl.New("").Funcs(htmltpl.FuncMap(funcMap)).ParseFS(templateFS, "templates/email_invitation.html.tmpl"))
	inviteText = texttpl.Must(texttpl.New("").Funcs(texttpl.FuncMap(funcMap)).ParseFS(templateFS, "templates/email_invitation.txt.tmpl"))
	mfaOTPHTML = htmltpl.Must(htmltpl.New("").ParseFS(templateFS, "templates/email_mfa_otp.html.tmpl"))
	mfaOTPText = texttpl.Must(texttpl.New("").ParseFS(templateFS, "templates/email_mfa_otp.txt.tmpl"))
}

// RenderAlert renders an alert notification email. Returns subject, HTML body, and plaintext body.
// The rule's name is shown on one line.
func RenderAlert(data AlertTemplateData) (string, string, string, error) {
	data.RuleName = textclean.OneLine(data.RuleName)
	return renderPair(alertHTML, alertText, data)
}

// RenderResolution renders a resolution email. Returns subject, HTML body, and plaintext body.
// The rule's name is shown on one line.
func RenderResolution(data ResolutionTemplateData) (string, string, string, error) {
	data.RuleName = textclean.OneLine(data.RuleName)
	return renderPair(resolutionHTML, resolutionText, data)
}

// RenderDigest renders a digest email. Returns subject, HTML body, and plaintext body.
// The org's and the report's name are shown on one line.
func RenderDigest(data DigestTemplateData) (string, string, string, error) {
	data.OrgName, data.ReportName = textclean.OneLine(data.OrgName), textclean.OneLine(data.ReportName)
	return renderPair(digestHTML, digestText, data)
}

// RenderPasswordReset renders a password reset email. Returns subject, HTML body, and plaintext body.
func RenderPasswordReset(data PasswordResetData) (string, string, string, error) {
	return renderPair(resetHTML, resetText, data)
}

// RenderEmailVerification renders an email verification email. Returns subject, HTML body, and plaintext body.
func RenderEmailVerification(data EmailVerificationData) (string, string, string, error) {
	return renderPair(verifyHTML, verifyText, data)
}

// RenderInvitation renders an invitation email. Returns subject, HTML body, and plaintext body.
// The org's and the inviter's name are shown as invitationName gives them.
func RenderInvitation(data InvitationData) (string, string, string, error) {
	data.OrgName, data.InviterName = invitationName(data.OrgName), invitationName(data.InviterName)
	return renderPair(inviteHTML, inviteText, data)
}

// maxInvitationNameLen is the most characters of a name that an invitation shows.
const maxInvitationNameLen = 100

// domainDot matches a full stop inside a domain name or IP address, in each of the forms that
// browsers accept (RFC 3490 section 3.1), with the character after it.
var domainDot = regexp.MustCompile(`([.\x{3002}\x{FF0E}\x{FF61}])([\pL\pN])`)

// invitationName returns name as an invitation shows it: one line of at most
// maxInvitationNameLen characters without control or format characters, with a space inside
// every URL, domain name and email address, so that mail programs make no link of them. The
// inviter chooses both names and the reader may not know them, so the invitation's own link
// must be the only one.
func invitationName(name string) string {
	name = strings.Map(func(r rune) rune {
		switch {
		case unicode.IsSpace(r):
			return ' '
		case unicode.IsControl(r) || unicode.Is(unicode.Cf, r):
			return -1
		}
		return r
	}, name)
	name = strings.Join(strings.Fields(name), " ")
	name = strings.ReplaceAll(name, ":/", ": /")
	name = domainDot.ReplaceAllString(name, "$1 $2")
	if runes := []rune(name); len(runes) > maxInvitationNameLen {
		cut := maxInvitationNameLen - 1
		for cut > 0 && unicode.IsMark(runes[cut]) { // a letter goes with the accents that follow it
			cut--
		}
		name = string(runes[:cut]) + "…"
	}
	return name
}

// RenderMFAOTP renders an MFA verification code email. Returns subject, HTML body, and plaintext body.
func RenderMFAOTP(data MFAOTPData) (string, string, string, error) {
	return renderPair(mfaOTPHTML, mfaOTPText, data)
}

func renderPair(html *htmltpl.Template, text *texttpl.Template, data any) (string, string, string, error) {
	// Render subject from the text template's "subject" block.
	var subjectBuf bytes.Buffer
	if err := text.ExecuteTemplate(&subjectBuf, "subject", data); err != nil {
		return "", "", "", fmt.Errorf("render subject: %w", err)
	}
	subject := sanitizeSubject(subjectBuf.String())

	// Render HTML body.
	var htmlBuf bytes.Buffer
	if err := html.ExecuteTemplate(&htmlBuf, "body", data); err != nil {
		return "", "", "", fmt.Errorf("render html: %w", err)
	}

	// Render text body.
	var textBuf bytes.Buffer
	if err := text.ExecuteTemplate(&textBuf, "body", data); err != nil {
		return "", "", "", fmt.Errorf("render text: %w", err)
	}

	return subject, htmlBuf.String(), textBuf.String(), nil
}

// sanitizeSubject strips CR/LF to prevent email header injection.
func sanitizeSubject(s string) string {
	s = strings.TrimSpace(s)
	return strings.NewReplacer("\r", "", "\n", "").Replace(s)
}
