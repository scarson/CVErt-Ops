// ABOUTME: Keeps a feed's credential on the origin it is meant for.
// ABOUTME: Compares origins, and is the redirect policy of clients whose requests carry a credential.
package feed

import (
	"cmp"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// SameOrigin reports whether a and b have one scheme, host and port. A default port counts as the
// same whether or not it is spelled out.
func SameOrigin(a, b *url.URL) bool {
	return a.Scheme == b.Scheme && strings.EqualFold(a.Hostname(), b.Hostname()) && originPort(a) == originPort(b)
}

// originPort returns u's port, or the default port of its scheme.
func originPort(u *url.URL) string {
	return cmp.Or(u.Port(), map[string]string{"http": "80", "https": "443"}[u.Scheme])
}

// RedirectOnOrigin is a CheckRedirect policy that refuses a redirect away from the origin of the
// first request. Go's client drops the Authorization header on a redirect to another host, but
// passes on a credential in any other header.
func RedirectOnOrigin(req *http.Request, via []*http.Request) error {
	if len(via) >= 5 {
		return errors.New("stopped after 5 redirects")
	}
	if first := via[0].URL; !SameOrigin(req.URL, first) {
		return fmt.Errorf("redirect from %s to %s leaves the origin of a feed with a credential", OriginForLog(first), OriginForLog(req.URL))
	}
	return nil
}

// OriginForLog returns the scheme and host of u for an error or a log record, cut like CutForLog.
func OriginForLog(u *url.URL) string {
	return CutForLog((&url.URL{Scheme: u.Scheme, Host: u.Host}).String()) //nolint:exhaustruct // the rest of the address is left out
}
