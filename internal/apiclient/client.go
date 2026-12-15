// ABOUTME: Client construction: the network constructor (URL rules, key format, private CA) and the in-process one.
// ABOUTME: The client sends through its transport alone (no redirects, no cookies) and never shows its key in any formatting.
package apiclient

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
)

// InProcessOrigin is the fixed origin of an in-process client's requests. The
// .invalid name cannot resolve, and the in-process client sends only through
// the transport it was given.
const InProcessOrigin = "http://in-process.invalid"

// apiPath is the path, below the deployment URL, that the spec's paths are
// relative to.
const apiPath = "/api/v1"

// redacted stands in for the key wherever a configuration or client is shown.
const redacted = "[REDACTED]"

// Config is the network client's configuration.
type Config struct {
	// URL is the deployment's base URL, such as https://cvert.example.internal.
	// A path prefix is kept and /api/v1 is appended once.
	URL string
	// APIKey is the caller's key: cvo_ and 64 lower-case hex characters.
	APIKey string
	// CAFile optionally names a PEM file whose certificates are trusted in
	// addition to the system roots.
	CAFile string
	// UserAgent is sent on every request when not empty.
	UserAgent string
}

// String shows the configuration with the key redacted.
func (c Config) String() string {
	return fmt.Sprintf("apiclient.Config{URL: %q, APIKey: %s, CAFile: %q, UserAgent: %q}",
		c.URL, keyMarker(c.APIKey), c.CAFile, c.UserAgent)
}

// GoString shows the configuration with the key redacted.
func (c Config) GoString() string { return c.String() }

// Format shows the configuration with the key redacted, for every verb.
func (c Config) Format(f fmt.State, verb rune) { formatRedacted(f, verb, c.String()) }

// MarshalJSON encodes the configuration with the key redacted.
func (c Config) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		URL       string `json:"url"`
		APIKey    string `json:"api_key"`
		CAFile    string `json:"ca_file,omitempty"`
		UserAgent string `json:"user_agent,omitempty"`
	}{c.URL, keyMarker(c.APIKey), c.CAFile, c.UserAgent})
}

// keyMarker is what a configuration shows in place of a key.
func keyMarker(key string) string {
	if key == "" {
		return `""`
	}
	return redacted
}

// formatRedacted writes s for any verb, so no verb can reach a field that the
// String form leaves out.
func formatRedacted(f fmt.State, verb rune, s string) {
	switch verb {
	case 'q':
		_, _ = fmt.Fprintf(f, "%q", s)
	default:
		_, _ = fmt.Fprint(f, s)
	}
}

// Client calls the CVErt Ops API with one key. It holds no state that changes
// per request, so concurrent calls on one Client are safe.
type Client struct {
	base      string
	key       string
	userAgent string
	transport http.RoundTripper
}

// New builds a client that reaches a deployment over the network. It sends no
// request. The key must be well formed, the URL must have no userinfo, query or
// fragment, and plain http is allowed only to a literal loopback IP address.
func New(cfg Config) (*Client, error) {
	if err := checkKey(cfg.APIKey); err != nil {
		return nil, err
	}
	base, err := apiBase(cfg.URL)
	if err != nil {
		return nil, err
	}
	transport, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		return nil, errors.New("apiclient: the default HTTP transport is not an *http.Transport")
	}
	transport = transport.Clone()
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	if cfg.CAFile != "" {
		pool, err := caPool(cfg.CAFile)
		if err != nil {
			return nil, err
		}
		tlsConfig.RootCAs = pool
	}
	transport.TLSClientConfig = tlsConfig
	return newClient(base, cfg.APIKey, cfg.UserAgent, transport), nil
}

// NewInProcess builds a client whose every request goes to transport, at the
// fixed origin InProcessOrigin. It has no network fallback: a nil transport is
// refused. It sends no request.
func NewInProcess(transport http.RoundTripper, apiKey, userAgent string) (*Client, error) {
	if transport == nil {
		return nil, errors.New("apiclient: the in-process client needs a transport")
	}
	if err := checkKey(apiKey); err != nil {
		return nil, err
	}
	return newClient(InProcessOrigin+apiPath+"/", apiKey, userAgent, transport), nil
}

func newClient(base, key, userAgent string, transport http.RoundTripper) *Client {
	return &Client{
		base:      base,
		key:       key,
		userAgent: userAgent,
		// Requests go straight to the transport, with no http.Client: nothing
		// parses or follows a redirect before the response is judged, and no
		// cookie is stored or sent. Timeouts come from each attempt's context.
		transport: transport,
	}
}

// ContainsKey reports whether s contains the key the client sends. It lets a
// caller refuse an input that would store or show the key, without the client
// ever handing the key out. An issued key is cvo_ and 64 lower-case hex
// characters, so no quoted or escaped form of it needs comparing.
func (c *Client) ContainsKey(s string) bool {
	return c.key != "" && strings.Contains(s, c.key)
}

// red returns the redactor for the client's key.
func (c *Client) red() redactor { return redactor(c.key) }

// BaseURL returns the URL the spec's paths are resolved against: the
// deployment URL with /api/v1/ appended once, ending in a slash.
func (c *Client) BaseURL() string { return c.base }

// String shows the client with the key redacted.
func (c Client) String() string {
	return fmt.Sprintf("apiclient.Client{BaseURL: %q, APIKey: %s}", c.base, keyMarker(c.key))
}

// GoString shows the client with the key redacted.
func (c Client) GoString() string { return c.String() }

// Format shows the client with the key redacted, for every verb.
func (c Client) Format(f fmt.State, verb rune) { formatRedacted(f, verb, c.String()) }

// MarshalJSON encodes the client as its base URL alone.
func (c Client) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		BaseURL string `json:"base_url"`
	}{c.base})
}

// checkKey applies the format internal/auth issues: GenerateAPIKey in
// internal/auth/apikey.go writes APIKeyPrefix ("cvo_") followed by
// hex.EncodeToString of 32 random bytes, which is 64 lower-case hex characters.
// A key of any other form cannot authenticate. The error never repeats the key.
func checkKey(key string) error {
	const prefix = "cvo_"
	const hexLen = 64
	if !strings.HasPrefix(key, prefix) || len(key) != len(prefix)+hexLen {
		return errors.New("apiclient: the API key is malformed: want cvo_ and 64 lower-case hex characters")
	}
	for _, r := range key[len(prefix):] {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return errors.New("apiclient: the API key is malformed: want cvo_ and 64 lower-case hex characters")
		}
	}
	return nil
}

// apiBase checks a deployment URL and returns the API base, ending in a slash.
func apiBase(raw string) (string, error) {
	if strings.ContainsAny(raw, "?#") {
		return "", errors.New("apiclient: the server URL must not have a query string or fragment")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("apiclient: the server URL does not parse: %w", err)
	}
	if u.Opaque != "" || u.Host == "" {
		return "", errors.New("apiclient: the server URL must be absolute, as https://host")
	}
	if u.User != nil {
		return "", errors.New("apiclient: the server URL must not carry userinfo")
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !isLoopbackIP(u.Hostname()) {
			return "", errors.New("apiclient: plain http is allowed only to a literal loopback address, such as http://127.0.0.1:8080; use https for any other host, localhost included")
		}
	default:
		return "", errors.New("apiclient: the server URL must use https (or http to a literal loopback address)")
	}
	path := strings.TrimRight(u.EscapedPath(), "/")
	if !strings.HasSuffix(path, apiPath) {
		path += apiPath
	}
	return u.Scheme + "://" + u.Host + path + "/", nil
}

// isLoopbackIP reports whether host is a literal loopback IP address
// (127.0.0.0/8 or ::1). A name, localhost included, is not: it can resolve to
// an address that is not loopback, and the key would then cross the network
// in clear text.
func isLoopbackIP(host string) bool {
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// caPool returns the system roots with the certificates of the PEM file added.
func caPool(path string) (*x509.CertPool, error) {
	pemBytes, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("apiclient: read the CA file: %w", err)
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if !pool.AppendCertsFromPEM(pemBytes) {
		return nil, fmt.Errorf("apiclient: the CA file %s holds no PEM certificate", path)
	}
	return pool, nil
}
