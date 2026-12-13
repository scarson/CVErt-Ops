// ABOUTME: Builds addresses in the SPA from FRONTEND_URL, for redirects that end a sign-in.
// ABOUTME: Joins paths with url.JoinPath so FRONTEND_URL "/" never yields a network-path reference.
package api

import (
	"log/slog"
	"net/url"
)

// frontendURL returns the address of path in the SPA, with query as its query
// string. An empty path means the SPA root. The SPA is served at the root of
// FRONTEND_URL, which is "/" (same origin as the API) or an absolute origin
// with or without a trailing slash; hosting the SPA under a subpath is not
// supported. The path is joined, never concatenated: with FRONTEND_URL "/",
// "/" + "/login" would give "//login", a reference to a host named "login".
func (srv *Server) frontendURL(path string, query url.Values) string {
	if path == "" {
		path = "/"
	}
	base, err := url.Parse(srv.cfg.FrontendURL)
	if err != nil {
		// Startup does not validate FRONTEND_URL. Fall back to the API's own
		// origin, which serves the SPA, rather than redirect to a broken address.
		slog.Error("frontend url: FRONTEND_URL does not parse, using the API origin", "error", err)
		base = &url.URL{Path: "/"}
	}
	u := base.JoinPath(path)
	u.RawQuery = query.Encode()
	return u.String()
}
