// ABOUTME: Constructs the production SSRF-safe HTTP client for webhook delivery and SSO requests.
// ABOUTME: Uses doyensec/safeurl with redirect following disabled and 10s timeout; can cap response body size.
package notify

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/doyensec/safeurl"
)

// PrivateDestinations names the hosts an operator allows on private networks
// (webhook receivers, or SSO identity providers), the networks those hosts may
// resolve into, and any ports beyond 80 and 443 they may use. The zero value
// allows no private destinations.
type PrivateDestinations struct {
	hosts map[string]struct{}
	cidrs []string
	ports []int
}

// ParsePrivateDestinations parses the comma-separated WEBHOOK_PRIVATE_HOSTS,
// WEBHOOK_PRIVATE_CIDRS and WEBHOOK_PRIVATE_PORTS settings. Hosts are exact DNS
// names or IPv4 literals, matched against the URL's host. Hosts and networks must
// be set together. IPv6 entries are rejected because safeurl's IPv6 dialing is
// disabled, so they could never be delivered to.
func ParsePrivateDestinations(hosts, cidrs, ports string) (PrivateDestinations, error) {
	return parsePrivateDestinations("WEBHOOK_PRIVATE", "webhook delivery does", hosts, cidrs, ports)
}

// ParseSSOPrivateDestinations parses the comma-separated SSO_PRIVATE_HOSTS,
// SSO_PRIVATE_CIDRS and SSO_PRIVATE_PORTS settings, which name the identity
// providers an operator allows on private networks. The rules are those of
// ParsePrivateDestinations; errors name the SSO settings.
func ParseSSOPrivateDestinations(hosts, cidrs, ports string) (PrivateDestinations, error) {
	return parsePrivateDestinations("SSO_PRIVATE", "SSO requests do", hosts, cidrs, ports)
}

// parsePrivateDestinations parses one group of private-destination settings.
// prefix names the settings (prefix + "_HOSTS", "_CIDRS", "_PORTS") and requester
// names what makes the requests, for the error that refuses IPv6 entries.
func parsePrivateDestinations(prefix, requester, hosts, cidrs, ports string) (PrivateDestinations, error) {
	hostsName, cidrsName, portsName := prefix+"_HOSTS", prefix+"_CIDRS", prefix+"_PORTS"
	var d PrivateDestinations
	for _, h := range splitList(hosts) {
		h = canonicalHost(h)
		if ip := net.ParseIP(h); ip != nil {
			if ip.To4() == nil {
				return PrivateDestinations{}, fmt.Errorf("%s: %q is IPv6, which %s not dial", hostsName, h, requester)
			}
		} else if strings.ContainsAny(h, ":/@ []") {
			return PrivateDestinations{}, fmt.Errorf("%s: %q is not a bare host name or IP address", hostsName, h)
		}
		if d.hosts == nil {
			d.hosts = make(map[string]struct{})
		}
		d.hosts[h] = struct{}{}
	}
	for _, c := range splitList(cidrs) {
		_, network, err := net.ParseCIDR(c)
		if err != nil {
			return PrivateDestinations{}, fmt.Errorf("%s: %q is not a CIDR network", cidrsName, c)
		}
		if network.IP.To4() == nil {
			return PrivateDestinations{}, fmt.Errorf("%s: %q is IPv6, which %s not dial", cidrsName, c, requester)
		}
		d.cidrs = append(d.cidrs, c)
	}
	for _, p := range splitList(ports) {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return PrivateDestinations{}, fmt.Errorf("%s: %q is not a port number", portsName, p)
		}
		d.ports = append(d.ports, n)
	}
	if len(d.hosts) == 0 && (len(d.cidrs) > 0 || len(d.ports) > 0) {
		return PrivateDestinations{}, fmt.Errorf("%s and %s require %s", cidrsName, portsName, hostsName)
	}
	if len(d.hosts) > 0 && len(d.cidrs) == 0 {
		return PrivateDestinations{}, fmt.Errorf("%s requires %s", hostsName, cidrsName)
	}
	return d, nil
}

// Allows reports whether host (as url.URL.Hostname returns it) is a listed private destination.
func (d PrivateDestinations) Allows(host string) bool {
	_, ok := d.hosts[canonicalHost(host)]
	return ok
}

// canonicalHost lowercases a host name and rewrites an IP literal in its
// canonical form, so "0:0:0:0:0:0:0:1" and "::1" compare equal.
func canonicalHost(h string) string {
	if ip := net.ParseIP(h); ip != nil {
		return ip.String()
	}
	return strings.ToLower(h)
}

func splitList(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}

// outboundClientTimeout bounds one request of a BuildSafeClient client (a webhook
// delivery or an SSO request), from dial to the end of the response body
// (PLAN.md §11.2, webhook outbound HTTP client timeout; §7.2, SSO outbound requests).
const outboundClientTimeout = 10 * time.Second

// BuildSafeClient returns an SSRF-safe *http.Client for outbound requests to
// URLs that org users configure: webhook delivery, and the SSO requests (OIDC
// discovery, key fetches, the code exchange) that an org's SSO connection
// directs. Each use passes its own private destinations.
// Redirect following is disabled per PLAN.md §11.3; timeout is 10 seconds.
// MaxConnsPerHost is capped at 50 to prevent ephemeral port exhaustion under alert load.
//
// Requests to a listed private destination dial through a second safeurl client
// whose IP allowlist is exactly the listed networks (and whose ports add the
// listed ports), so a listed host that resolves anywhere else is refused. All
// other requests use the default policy, which blocks private addresses and
// allows only ports 80 and 443. Redirects are disabled, so the host a request
// is routed by cannot change mid-request.
func BuildSafeClient(private PrivateDestinations) (*http.Client, error) {
	public := buildSafeurlClient(safeurl.GetConfigBuilder().
		SetTimeout(outboundClientTimeout).
		SetCheckRedirect(rejectRedirect).
		Build())
	if len(private.hosts) == 0 {
		return public, nil
	}

	// SetAllowedPorts replaces safeurl's default of 80 and 443, so restate them.
	privateClient := buildSafeurlClient(safeurl.GetConfigBuilder().
		SetTimeout(outboundClientTimeout).
		SetCheckRedirect(rejectRedirect).
		SetAllowedIPsCIDR(private.cidrs...).
		SetAllowedPorts(append([]int{80, 443}, private.ports...)...).
		Build())

	return &http.Client{
		Timeout:       public.Timeout,
		CheckRedirect: public.CheckRedirect,
		Transport: &destinationTransport{
			public:  public.Transport,
			private: privateClient.Transport,
			dests:   private,
		},
	}, nil
}

func rejectRedirect(*http.Request, []*http.Request) error {
	return http.ErrUseLastResponse
}

func buildSafeurlClient(cfg *safeurl.Config) *http.Client {
	client := safeurl.Client(cfg).Client
	if t, ok := client.Transport.(*http.Transport); ok {
		t.MaxConnsPerHost = 50
	}
	return client
}

// destinationTransport sends requests for listed private hosts through the
// private transport and everything else through the public one.
type destinationTransport struct {
	public, private http.RoundTripper
	dests           PrivateDestinations
}

func (t *destinationTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if t.dests.Allows(r.URL.Hostname()) {
		return t.private.RoundTrip(r)
	}
	return t.public.RoundTrip(r)
}

// ErrResponseTooLarge is the error a response body read returns once the body
// passes the limit LimitResponseBody set.
var ErrResponseTooLarge = errors.New("response body exceeds the size limit")

// LimitResponseBody returns a RoundTripper that sends requests through next and
// lets callers read at most limit bytes of each response body. A read past the
// limit fails with an error wrapping ErrResponseTooLarge rather than ending the
// body early, so a caller that reads the whole body (go-oidc uses io.ReadAll)
// gets an error, not a truncated document.
func LimitResponseBody(next http.RoundTripper, limit int64) http.RoundTripper {
	return &limitedBodyTransport{next: next, limit: limit}
}

type limitedBodyTransport struct {
	next  http.RoundTripper
	limit int64
}

func (t *limitedBodyTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := t.next.RoundTrip(r)
	if err != nil {
		return nil, err
	}
	resp.Body = &limitedBody{body: resp.Body, remaining: t.limit, limit: t.limit}
	return resp, nil
}

// limitedBody passes through up to limit bytes of body, then fails if any byte remains.
type limitedBody struct {
	body             io.ReadCloser
	remaining, limit int64
}

func (b *limitedBody) Read(p []byte) (int, error) {
	if b.remaining <= 0 {
		// The limit is reached: the body is acceptable only if nothing follows.
		var probe [1]byte
		n, err := b.body.Read(probe[:])
		if n > 0 {
			return 0, fmt.Errorf("%w of %d bytes", ErrResponseTooLarge, b.limit)
		}
		return 0, err
	}
	if int64(len(p)) > b.remaining {
		p = p[:b.remaining]
	}
	n, err := b.body.Read(p)
	b.remaining -= int64(n)
	return n, err
}

func (b *limitedBody) Close() error {
	return b.body.Close()
}
