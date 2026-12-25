// ABOUTME: Tests for the outbound client's private-destination allowlist (webhooks and SSO).
// ABOUTME: Covers settings parsing, that only listed hosts may reach listed private networks, and the response size cap.
package notify_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/scarson/cvert-ops/internal/notify"
)

func TestParsePrivateDestinations_Empty(t *testing.T) {
	dests, err := notify.ParsePrivateDestinations("", "", "")
	require.NoError(t, err)
	assert.False(t, dests.Allows("ntfy.example.test"))
}

func TestParsePrivateDestinations_NormalizesHosts(t *testing.T) {
	dests, err := notify.ParsePrivateDestinations(" NTFY.Example.test ,hooks.example.test, 10.0.0.5,::ffff:10.0.0.7", "10.0.0.0/8", "")
	require.NoError(t, err)
	assert.True(t, dests.Allows("ntfy.example.test"))
	assert.True(t, dests.Allows("NTFY.EXAMPLE.TEST"))
	assert.True(t, dests.Allows("hooks.example.test"))
	assert.True(t, dests.Allows("10.0.0.5"))
	assert.True(t, dests.Allows("10.0.0.7"), "IP literals compare in canonical form")
	assert.False(t, dests.Allows("other.example.test"))
	assert.False(t, dests.Allows("example.test"))
	assert.False(t, dests.Allows("10.0.0.6"))
}

func TestParsePrivateDestinations_Invalid(t *testing.T) {
	cases := []struct{ name, hosts, cidrs, ports string }{
		{"hosts without networks", "ntfy.example.test", "", ""},
		{"networks without hosts", "", "10.0.0.0/8", ""},
		{"ports without hosts", "", "", "8080"},
		{"bad network", "ntfy.example.test", "10.0.0.0/33", ""},
		{"bare address as network", "ntfy.example.test", "10.0.0.5", ""},
		{"host with port", "ntfy.example.test:8443", "10.0.0.0/8", ""},
		{"host with scheme", "https://ntfy.example.test", "10.0.0.0/8", ""},
		// Webhook delivery never dials IPv6, so IPv6 entries could never be used.
		{"IPv6 host", "fd00::5", "10.0.0.0/8", ""},
		{"IPv6 network", "ntfy.example.test", "fd00::/8", ""},
		{"non-numeric port", "ntfy.example.test", "10.0.0.0/8", "https"},
		{"port out of range", "ntfy.example.test", "10.0.0.0/8", "70000"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := notify.ParsePrivateDestinations(tc.hosts, tc.cidrs, tc.ports)
			assert.Error(t, err)
		})
	}
}

// privateDestinationErrorCases are invalid settings, each with the error the
// webhook parser and the SSO parser give for it.
var privateDestinationErrorCases = []struct{ name, hosts, cidrs, ports, webhookErr, ssoErr string }{
	{"hosts without networks", "ntfy.example.test", "", "",
		"WEBHOOK_PRIVATE_HOSTS requires WEBHOOK_PRIVATE_CIDRS",
		"SSO_PRIVATE_HOSTS requires SSO_PRIVATE_CIDRS"},
	{"networks without hosts", "", "10.0.0.0/8", "",
		"WEBHOOK_PRIVATE_CIDRS and WEBHOOK_PRIVATE_PORTS require WEBHOOK_PRIVATE_HOSTS",
		"SSO_PRIVATE_CIDRS and SSO_PRIVATE_PORTS require SSO_PRIVATE_HOSTS"},
	{"bad network", "ntfy.example.test", "10.0.0.0/33", "",
		`WEBHOOK_PRIVATE_CIDRS: "10.0.0.0/33" is not a CIDR network`,
		`SSO_PRIVATE_CIDRS: "10.0.0.0/33" is not a CIDR network`},
	{"host with port", "ntfy.example.test:8443", "10.0.0.0/8", "",
		`WEBHOOK_PRIVATE_HOSTS: "ntfy.example.test:8443" is not a bare host name or IP address`,
		`SSO_PRIVATE_HOSTS: "ntfy.example.test:8443" is not a bare host name or IP address`},
	{"IPv6 host", "fd00::5", "10.0.0.0/8", "",
		`WEBHOOK_PRIVATE_HOSTS: "fd00::5" is IPv6, which webhook delivery does not dial`,
		`SSO_PRIVATE_HOSTS: "fd00::5" is IPv6, which SSO requests do not dial`},
	{"IPv6 network", "ntfy.example.test", "fd00::/8", "",
		`WEBHOOK_PRIVATE_CIDRS: "fd00::/8" is IPv6, which webhook delivery does not dial`,
		`SSO_PRIVATE_CIDRS: "fd00::/8" is IPv6, which SSO requests do not dial`},
	{"non-numeric port", "ntfy.example.test", "10.0.0.0/8", "https",
		`WEBHOOK_PRIVATE_PORTS: "https" is not a port number`,
		`SSO_PRIVATE_PORTS: "https" is not a port number`},
}

func TestParsePrivateDestinations_ErrorsNameWebhookSettings(t *testing.T) {
	for _, tc := range privateDestinationErrorCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := notify.ParsePrivateDestinations(tc.hosts, tc.cidrs, tc.ports)
			require.Error(t, err)
			assert.Equal(t, tc.webhookErr, err.Error())
		})
	}
}

func TestParseSSOPrivateDestinations_ErrorsNameSSOSettings(t *testing.T) {
	for _, tc := range privateDestinationErrorCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := notify.ParseSSOPrivateDestinations(tc.hosts, tc.cidrs, tc.ports)
			require.Error(t, err)
			assert.Equal(t, tc.ssoErr, err.Error())
		})
	}
}

func TestParseSSOPrivateDestinations_ListsHosts(t *testing.T) {
	dests, err := notify.ParseSSOPrivateDestinations("IdP.Corp.Example.test, 10.0.0.9", "10.0.0.0/8", "8443")
	require.NoError(t, err)
	assert.True(t, dests.Allows("idp.corp.example.test"))
	assert.True(t, dests.Allows("10.0.0.9"))
	assert.False(t, dests.Allows("10.0.0.8"))
}

// loopbackReceiver starts a receiver on 127.0.0.1 and returns its port.
func loopbackReceiver(t *testing.T) string {
	t.Helper()
	u, err := url.Parse(newWebhookReceiver(t, nil).URL)
	require.NoError(t, err)
	return u.Port()
}

func clientFor(t *testing.T, hosts, cidrs, ports string) *http.Client {
	t.Helper()
	dests, err := notify.ParsePrivateDestinations(hosts, cidrs, ports)
	require.NoError(t, err)
	client, err := notify.BuildSafeClient(dests)
	require.NoError(t, err)
	return client
}

// receiverClient returns the client production delivers webhooks with, allowed to reach
// the loopback receivers at receiverURLs. A request to any other loopback port is
// refused, and with no receiverURLs the client is the one a server with no private
// destinations configured has.
func receiverClient(t *testing.T, receiverURLs ...string) *http.Client {
	t.Helper()
	if len(receiverURLs) == 0 {
		return clientFor(t, "", "", "")
	}
	ports := make([]string, len(receiverURLs))
	for i, raw := range receiverURLs {
		u, err := url.Parse(raw)
		require.NoError(t, err)
		require.Equal(t, "127.0.0.1", u.Hostname(), "receiver URL %s", raw)
		ports[i] = u.Port()
	}
	return clientFor(t, "127.0.0.1", "127.0.0.1/32", strings.Join(ports, ","))
}

func send(t *testing.T, client *http.Client, rawURL string) error {
	t.Helper()
	return notify.Send(context.Background(), client, notify.WebhookConfig{URL: rawURL, SigningSecret: "x"}, []byte(`[]`))
}

func TestBuildSafeClient_ListedHostNameReachesListedNetwork(t *testing.T) {
	port := loopbackReceiver(t)
	// localhost resolves to ::1 and 127.0.0.1; ::1 is refused (IPv6 is disabled)
	// and the dialer falls back to 127.0.0.1, inside the listed network.
	client := clientFor(t, "localhost", "127.0.0.0/8", port)
	require.NoError(t, send(t, client, "http://localhost:"+port+"/hook"))
}

func TestBuildSafeClient_OnlyListedHostReachesPrivateNetwork(t *testing.T) {
	port := loopbackReceiver(t)
	target := "http://127.0.0.1:" + port + "/hook"

	listed := clientFor(t, "127.0.0.1", "127.0.0.0/8", port)
	require.NoError(t, send(t, listed, target), "listed host in a listed network must be delivered")

	unlisted := clientFor(t, "ntfy.example.test", "127.0.0.0/8", port)
	assert.ErrorContains(t, send(t, unlisted, target), "not found in allowlist",
		"a host not on the list keeps the default policy")
}

func TestBuildSafeClient_ListedHostOutsideListedNetworkBlocked(t *testing.T) {
	// The listed host's address is outside the listed network: the same outcome
	// as a DNS answer for a listed name that changed after registration.
	port := loopbackReceiver(t)
	client := clientFor(t, "127.0.0.1", "10.0.0.0/8", port)
	assert.ErrorContains(t, send(t, client, "http://127.0.0.1:"+port+"/hook"), "ip: 127.0.0.1 not found in allowlist")
}

func TestBuildSafeClient_ListedHostOnUnlistedPortBlocked(t *testing.T) {
	port := loopbackReceiver(t)
	client := clientFor(t, "127.0.0.1", "127.0.0.0/8", "")
	assert.ErrorContains(t, send(t, client, "http://127.0.0.1:"+port+"/hook"), "port: "+port+" not found in allowlist")
}

// TestCheckDestination_AgreesWithClient compares the check with the client on URLs the
// client judges without a name lookup: what the check refuses the client refuses to
// dial, and what the check passes the client sends.
func TestCheckDestination_AgreesWithClient(t *testing.T) {
	port := loopbackReceiver(t)
	cases := []struct{ name, hosts, cidrs, ports, url, refusal string }{
		{"listed address and port", "127.0.0.1", "127.0.0.0/8", port, "http://127.0.0.1:" + port + "/hook", ""},
		{"listed address as IPv4-mapped IPv6", "127.0.0.1", "127.0.0.0/8", port, "http://[::ffff:127.0.0.1]:" + port + "/hook", ""},
		{"listed address, port not listed", "127.0.0.1", "127.0.0.0/8", "", "http://127.0.0.1:" + port + "/hook", "port"},
		{"listed address outside the listed networks", "127.0.0.1", "10.0.0.0/8", port, "http://127.0.0.1:" + port + "/hook", "ip"},
		{"unlisted port", "", "", "", "http://1.1.1.1:8080/hook", "port"},
		{"port listed for another host", "10.0.0.5", "10.0.0.0/8", "8080", "http://1.1.1.1:8080/hook", "port"},
		{"port zero", "", "", "", "http://1.1.1.1:0/hook", "port"},
		{"port out of range", "", "", "", "http://1.1.1.1:70000/hook", "port"},
		{"private address", "", "", "", "http://10.0.0.1/hook", "ip"},
		{"private address while others are listed", "10.0.0.5", "10.0.0.0/8", "", "http://10.0.0.6/hook", "ip"},
		{"loopback address", "", "", "", "https://127.0.0.1/hook", "ip"},
		{"IPv4-mapped loopback address", "", "", "", "http://[::ffff:127.0.0.1]/hook", "ip"},
		{"unspecified address", "", "", "", "http://0.0.0.0/hook", "ip"},
		{"metadata address", "", "", "", "http://169.254.169.254/latest", "ip"},
		{"shared address space", "", "", "", "http://100.64.0.1/hook", "ip"},
		{"documentation address", "", "", "", "http://192.0.2.1/hook", "ip"},
		{"multicast address", "", "", "", "http://224.0.0.1/hook", "ip"},
		{"cloud platform address", "", "", "", "http://168.63.129.16/hook", "ip"},
		{"IPv6 loopback address", "", "", "", "http://[::1]/hook", "ipv6"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dests, err := notify.ParsePrivateDestinations(tc.hosts, tc.cidrs, tc.ports)
			require.NoError(t, err)
			u, err := url.Parse(tc.url)
			require.NoError(t, err)
			checkErr := dests.CheckDestination(u)
			sendErr := send(t, clientFor(t, tc.hosts, tc.cidrs, tc.ports), tc.url)
			switch tc.refusal {
			case "":
				assert.NoError(t, checkErr)
				assert.NoError(t, sendErr)
			case "port":
				assert.ErrorContains(t, checkErr, "port "+u.Port()+" is not allowed")
				assert.Error(t, sendErr)
			case "ip":
				assert.EqualError(t, checkErr, "the address "+u.Hostname()+" is not one this server sends to")
				assert.ErrorContains(t, sendErr, "not found in allowlist")
			case "ipv6":
				assert.EqualError(t, checkErr, "IPv6 addresses are not supported")
				assert.Error(t, sendErr)
			}
		})
	}
}

// TestCheckDestination_HostNames covers hosts that are names. The check judges their port
// and looks no name up, so a name in the reserved .invalid domain passes.
func TestCheckDestination_HostNames(t *testing.T) {
	dests, err := notify.ParsePrivateDestinations("ntfy.example.test", "10.0.0.0/8", "8443")
	require.NoError(t, err)
	for rawURL, allowed := range map[string]bool{
		"https://hooks.invalid/x":                          true,
		"http://hooks.invalid/x":                           true,
		"https://hooks.invalid:443/x":                      true,
		"https://hooks.invalid:80/x":                       true,
		"https://hooks.invalid:/x":                         true,
		"https://hooks.invalid:8443/x":                     false,
		"https://ntfy.example.test/x":                      true,
		"https://NTFY.example.test:8443/x":                 true,
		"https://ntfy.example.test:9000/x":                 false,
		"https://ntfy.example.test:08443/x":                true,
		"https://ntfy.example.test:99999999999999999999/x": false,
	} {
		u, err := url.Parse(rawURL)
		require.NoError(t, err)
		if err := dests.CheckDestination(u); (err == nil) != allowed {
			t.Errorf("CheckDestination(%s) = %v, want allowed %v", rawURL, err, allowed)
		}
	}
}

// TestCheckDestination_IPv6 covers public IPv6 addresses, which the client never dials,
// with and without a zone.
func TestCheckDestination_IPv6(t *testing.T) {
	for _, rawURL := range []string{"https://[2606:4700:4700::1111]/x", "https://[fe80::1%25eth0]/x"} {
		u, err := url.Parse(rawURL)
		require.NoError(t, err)
		assert.EqualError(t, notify.PrivateDestinations{}.CheckDestination(u), "IPv6 addresses are not supported", rawURL)
	}
}

// bodyServer starts a server on 127.0.0.1 that answers every request with size bytes.
func bodyServer(t *testing.T, size int) string {
	t.Helper()
	body := strings.Repeat("x", size)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// readThroughLimit fetches rawURL with responses capped at limit bytes and
// reads the whole body.
func readThroughLimit(t *testing.T, rawURL string, limit int64) ([]byte, error) {
	t.Helper()
	client := &http.Client{Transport: notify.LimitResponseBody(http.DefaultTransport, limit)}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, rawURL, nil)
	require.NoError(t, err)
	resp, err := client.Do(req) //nolint:gosec // G704 false positive: rawURL is an httptest.Server
	require.NoError(t, err)
	defer resp.Body.Close() //nolint:errcheck // test
	return io.ReadAll(resp.Body)
}

func TestLimitResponseBody_BodyWithinLimitIsRead(t *testing.T) {
	for _, size := range []int{0, 100, 1024} {
		body, err := readThroughLimit(t, bodyServer(t, size), 1024)
		require.NoError(t, err, "body of %d bytes with a 1024-byte limit", size)
		assert.Len(t, body, size)
	}
}

func TestLimitResponseBody_OversizedBodyFails(t *testing.T) {
	_, err := readThroughLimit(t, bodyServer(t, 1025), 1024)
	require.Error(t, err, "a body one byte over the limit must fail, not be truncated")
	assert.ErrorIs(t, err, notify.ErrResponseTooLarge)
	assert.EqualError(t, err, "response body exceeds the size limit of 1024 bytes")
}
