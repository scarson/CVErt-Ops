// ABOUTME: Builds addresses in the SPA from FRONTEND_URL, for redirects that end a sign-in.
// ABOUTME: Joins paths with url.JoinPath so FRONTEND_URL "/" never yields a network-path reference.
package api

import (
	"context"
	"log/slog"
	"net/url"
)

// frontendURL returns the address of path in the SPA, with query as its query
// string. An empty path means the SPA root. The SPA is served at the root of
// FRONTEND_URL, which is "/" (same origin as the API) or an absolute origin
// with or without a trailing slash; an empty FRONTEND_URL means "/". Hosting
// the SPA under a subpath is not supported. The path is joined, never
// concatenated: with FRONTEND_URL "/", "/" + "/login" would give "//login", a
// reference to a host named "login".
func (srv *Server) frontendURL(ctx context.Context, path string, query url.Values) string {
	if path == "" {
		path = "/"
	}
	frontend := srv.cfg.FrontendURL
	if frontend == "" {
		// An empty base would make the joined path relative ("login").
		frontend = "/"
	}
	base, err := url.Parse(frontend)
	if err != nil {
		// FRONTEND_URL is not validated; a value that does not parse falls
		// back to the API's own origin, which serves the SPA.
		slog.ErrorContext(ctx, "frontend url: FRONTEND_URL does not parse, using the API origin", "error", err)
		base = &url.URL{Path: "/"}
	}
	u := base.JoinPath(path)
	u.RawQuery = query.Encode()
	return u.String()
}
