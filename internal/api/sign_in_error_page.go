// ABOUTME: The page a browser shows when a sign-in through GitHub, Google or SSO fails.
// ABOUTME: Middleware turns a handler's plain-text error into it, with a link back to the sign-in page.
package api

import (
	"bytes"
	"html/template"
	"log/slog"
	"net/http"
	"strings"
)

var signInErrorTemplate = template.Must(template.New("sign-in error").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sign-in failed - CVErt Ops</title>
<style>:root { color-scheme: light dark } body { font: 1rem/1.5 system-ui, sans-serif; max-width: 32rem; margin: 15vh auto; padding: 0 1rem }</style>
</head>
<body>
<main>
<h1>Sign-in failed</h1>
<p>{{.Message}}</p>
<p><a href="{{.LoginURL}}">Back to the sign-in page</a></p>
</main>
</body>
</html>
`))

// signInErrorPage answers an error that next writes in plain text (http.Error) as an HTML page
// with the same status and message and a link to the sign-in page. The person's browser is at
// the address of next then, outside the SPA, so without the link they are stuck there. Every
// other answer passes unchanged.
func (srv *Server) signInErrorPage(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		held := &plainErrorHolder{ResponseWriter: w}
		next.ServeHTTP(held, r)
		if held.status == 0 {
			return
		}
		var page bytes.Buffer
		if err := signInErrorTemplate.Execute(&page, struct{ Message, LoginURL string }{
			Message:  strings.TrimSpace(held.message.String()),
			LoginURL: srv.frontendURL(r.Context(), "/login", nil),
		}); err != nil {
			slog.ErrorContext(r.Context(), "sign-in error page", "error", err)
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
