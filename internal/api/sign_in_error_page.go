// ABOUTME: The page a browser shows when a sign-in through GitHub, Google or SSO, or an SSO link, fails.
// ABOUTME: Middleware turns a handler's plain-text error into it, with a link back into the web app.
package api

import (
	"bytes"
	"html/template"
	"log/slog"
	"net/http"
	"strings"
)

var browserErrorTemplate = template.Must(template.New("browser error").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{.Title}} - CVErt Ops</title>
<style>:root { color-scheme: light dark } body { font: 1rem/1.5 system-ui, sans-serif; max-width: 32rem; margin: 15vh auto; padding: 0 1rem }</style>
</head>
<body>
<main>
<h1>{{.Title}}</h1>
<p>{{.Message}}</p>
<p><a href="{{.BackURL}}">{{.BackText}}</a></p>
</main>
</body>
</html>
`))

// signInErrorPage gives the errors of a sign-in through a provider a page that leads back to the
// sign-in page (browserErrorPage).
func (srv *Server) signInErrorPage(next http.Handler) http.Handler {
	return srv.browserErrorPage(next, "Sign-in failed", "/login", "Back to the sign-in page")
}

// ssoLinkErrorPage gives the errors of the SSO link callback a page that leads to the account
// page (browserErrorPage).
func (srv *Server) ssoLinkErrorPage(next http.Handler) http.Handler {
	return srv.browserErrorPage(next, "Linking failed", "/settings/account", "Go to your account")
}

// browserErrorPage answers an error that next writes in plain text (http.Error) as an HTML page
// with the title, the same status and message, and a link with backText to the web app's page at
// backPath. The person's browser is at the address of next then, outside the SPA, so without the
// link they are stuck there. Every other answer passes unchanged.
func (srv *Server) browserErrorPage(next http.Handler, title, backPath, backText string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		held := &plainErrorHolder{ResponseWriter: w}
		next.ServeHTTP(held, r)
		if held.status == 0 {
			return
		}
		var page bytes.Buffer
		if err := browserErrorTemplate.Execute(&page, struct{ Title, Message, BackURL, BackText string }{
			Title:    title,
			Message:  strings.TrimSpace(held.message.String()),
			BackURL:  srv.frontendURL(r.Context(), backPath, nil),
			BackText: backText,
		}); err != nil {
			slog.ErrorContext(r.Context(), "browser error page", "error", err)
			page.Reset()
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		// A callback's address holds the authorization code, which the link must not pass on.
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.WriteHeader(held.status)
		_, _ = page.WriteTo(w)
	})
}

// plainErrorHolder keeps back a plain-text answer with an error status and passes every other
// answer through.
type plainErrorHolder struct {
	http.ResponseWriter
	status  int // 0 until such an answer starts
	message bytes.Buffer
}

func (h *plainErrorHolder) WriteHeader(status int) {
	if status >= http.StatusBadRequest && strings.HasPrefix(h.Header().Get("Content-Type"), "text/plain") {
		h.status = status
		return
	}
	h.ResponseWriter.WriteHeader(status)
}

func (h *plainErrorHolder) Write(p []byte) (int, error) {
	if h.status != 0 {
		return h.message.Write(p)
	}
	return h.ResponseWriter.Write(p)
}
