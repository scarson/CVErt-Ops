// ABOUTME: Middleware that refuses a request whose path or query holds a null byte or bytes that are not UTF-8.
// ABOUTME: PostgreSQL text can hold neither. null_character.go is the same check on JSON bodies.
package api

import (
	"net/http"
	"strings"
	"unicode/utf8"
)

// rejectUnstorableText answers 400 with an untyped problem when the request's path, or a key or
// value of its query, holds a null byte or is not valid UTF-8. PostgreSQL refuses both in text
// (SQLSTATE 22021), and no parameter has a use for them. net/http has already decoded the
// percent escapes in r.URL.Path, and r.URL.Query() decodes the query. It runs after
// rejectMalformedQuery, which refuses a query string that does not parse.
func rejectUnstorableText(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if problem := unstorableParameterText(r); problem != "" {
			writeProblem(w, http.StatusBadRequest, problem)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// unstorableParameterText says what keeps the text of r's path and query out of the database,
// or returns "".
func unstorableParameterText(r *http.Request) string {
	texts := []string{r.URL.Path}
	for key, values := range r.URL.Query() {
		texts = append(append(texts, key), values...)
	}
	problem := ""
	for _, text := range texts {
		if strings.IndexByte(text, 0) >= 0 {
			return "the request path or query holds a null byte"
		}
		if !utf8.ValidString(text) {
			problem = "the request path or query holds text that is not valid UTF-8"
		}
	}
	return problem
}
