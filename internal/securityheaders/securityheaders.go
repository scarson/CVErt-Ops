// ABOUTME: Security response headers the main HTTP router sets on its responses.
// ABOUTME: Shared by the server's middleware and the doctor check that verifies them.
package securityheaders

// ContentSecurityPolicy is the policy for responses from the main router,
// including the SPA it serves. The SPA loads its scripts and stylesheet from
// /assets/, uses the system's fonts, and has no inline script. style-src allows 'unsafe-inline'
// because reka-ui's select popup adds a <style> element, which a browser check
// of the built SPA showed blocked without it; inline styles cannot run script.
// frame-ancestors 'none' matches X-Frame-Options: DENY. huma's documentation
// page replaces this policy with its own, which allows the documentation
// renderer from unpkg.
const ContentSecurityPolicy = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"

// Header is one response header name and its value.
type Header struct {
	Name  string
	Value string
}

// All returns every security header the server sets, in a fixed order.
func All() []Header {
	return []Header{
		{"X-Content-Type-Options", "nosniff"},
		{"X-Frame-Options", "DENY"},
		{"Referrer-Policy", "strict-origin-when-cross-origin"},
		{"Content-Security-Policy", ContentSecurityPolicy},
	}
}
