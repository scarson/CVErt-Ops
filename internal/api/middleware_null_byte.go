// ABOUTME: Middleware that refuses a request whose path or query holds a null byte.
// ABOUTME: PostgreSQL text cannot hold one, so such a parameter would reach the store and fail there.
package api

import (
	"net/http"
	"strings"
)

// rejectNullBytes answers 400 with an untyped problem when the request's path, or
// a key or value of its query, holds a null byte. A null byte is never valid in a
// parameter, and PostgreSQL refuses it in text (SQLSTATE 22021), so a handler that
// passed one to the store would answer 500. net/http has already decoded %00 in
// r.URL.Path, and r.URL.Query() decodes the query. It runs after
// rejectMalformedQuery, which refuses a query string that does not parse.
func rejectNullBytes(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.IndexByte(r.URL.Path, 0) >= 0 || queryHoldsNullByte(r) {
			writeProblem(w, http.StatusBadRequest, "the request path or query holds a null byte")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// queryHoldsNullByte reports whether a key or value of r's query holds a null byte.
func queryHoldsNullByte(r *http.Request) bool {
	for key, values := range r.URL.Query() {
		if strings.IndexByte(key, 0) >= 0 {
			return true
		}
		for _, value := range values {
			if strings.IndexByte(value, 0) >= 0 {
				return true
			}
		}
	}
	return false
}
