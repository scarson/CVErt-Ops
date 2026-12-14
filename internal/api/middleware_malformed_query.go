// ABOUTME: Middleware that refuses a request whose query string does not parse.
// ABOUTME: Keeps a malformed pair from being dropped silently, which would run the request without that parameter.
package api

import (
	"net/http"
	"net/url"
)

// rejectMalformedQuery answers 400 with an untyped problem when the request's query string
// does not parse (a semicolon separator, a bad percent escape). r.URL.Query() drops such a
// pair and keeps the rest, so without this check a filter or cursor could vanish and the
// request run without it. A percent-encoded semicolon (%3B) is a well-formed value.
func rejectMalformedQuery(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := url.ParseQuery(r.URL.RawQuery); err != nil {
			writeProblem(w, http.StatusBadRequest, "malformed query string")
			return
		}
		next.ServeHTTP(w, r)
	})
}
