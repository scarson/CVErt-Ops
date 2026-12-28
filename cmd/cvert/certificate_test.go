// ABOUTME: Tests of what cvert says when the server's TLS certificate cannot be verified: the cause in plain words, from
// ABOUTME: cvert mcp at its start and from a command that sends one request, against servers with real certificates.
package main

import (
	"cmp"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/scarson/cvert-ops/internal/mcpserver"
)

// issueCertificate returns a certificate for a server on loopback, which edit adjusts, and its key.
// As issued it is valid now and may sign others. issuer signs it, or it signs itself when issuer is nil.
func issueCertificate(t *testing.T, issuer *tls.Certificate, edit func(*x509.Certificate)) *tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "cvert test"},
		NotBefore:             time.Now().Add(-48 * time.Hour),
		NotAfter:              time.Now().Add(48 * time.Hour),
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1)},
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	edit(template)
	parent, signer := template, crypto.PrivateKey(key)
	if issuer != nil {
		parent, signer = issuer.Leaf, issuer.PrivateKey
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, &key.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

// certificateServer starts a TLS server on loopback that answers every request with whoamiBody, each on
// a connection of its own that shows the certificate shown holds then. It returns the server's URL and a
// PEM file of authority.
func certificateServer(t *testing.T, shown *atomic.Pointer[tls.Certificate], authority *tls.Certificate) (url, caFile string) {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Connection", "close")
		writeJSON(w, 200, whoamiBody)
	}))
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS12, GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
		return &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{*shown.Load()}}, nil
	}}
	// The server logs each handshake the client breaks off.
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	caFile = filepath.Join(t.TempDir(), "ca.pem")
	writeFile(t, caFile, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: authority.Leaf.Raw})))
	return srv.URL, caFile
}

func TestCertificateFaultsAreNamed(t *testing.T) {
	t.Parallel()
	asIssued := func(*x509.Certificate) {}
	expired := func(c *x509.Certificate) { c.NotAfter = time.Now().Add(-24 * time.Hour) }
	for name, tc := range map[string]struct {
		edit    func(*x509.Certificate)
		trusted bool
		// issuer, when set, adjusts the authority that signs the certificate, which then does not sign itself.
		issuer func(*x509.Certificate)
		// want is in the message; empty means the certificate is accepted.
		want string
	}{
		"a certificate that verifies":    {edit: asIssued, trusted: true},
		"an authority that is not known": {edit: asIssued, want: "is not trusted"},
		"another host name": {edit: func(c *x509.Certificate) {
			c.IPAddresses, c.DNSNames = nil, []string{"elsewhere.example.test"}
		}, trusted: true, want: "is for another host name"},
		"an expired certificate": {edit: expired, trusted: true, want: "has expired"},
		"an expired authority": {edit: asIssued, trusted: true, issuer: expired,
			want: "is signed by a certificate authority whose own certificate has expired"},
		"a certificate from the future": {edit: func(c *x509.Certificate) { c.NotBefore = time.Now().Add(24 * time.Hour) }, trusted: true, want: "is not valid yet"},
		"a certificate not for servers": {edit: func(c *x509.Certificate) {
			c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		}, trusted: true, want: "could not be verified"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var issuer *tls.Certificate
			if tc.issuer != nil {
				issuer = issueCertificate(t, nil, tc.issuer)
			}
			certificate := issueCertificate(t, issuer, tc.edit)
			var shown atomic.Pointer[tls.Certificate]
			shown.Store(certificate)
			url, caFile := certificateServer(t, &shown, cmp.Or(issuer, certificate))
			env := []string{"CVERT_URL=" + url, "CVERT_API_KEY=" + testKey, "NO_PROXY=*"}
			if tc.trusted {
				env = append(env, "CVERT_CA_FILE="+caFile)
			}
			mcp := runWith(t, testKey, env, "", "mcp")
			whoami := runWith(t, testKey, env, "", "whoami")
			if tc.want == "" {
				if mcp.code != exitOK || mcp.stderr != "" || whoami.code != exitOK || whoami.stderr != "" {
					t.Errorf("mcp %+v, whoami %+v; want both to succeed without a diagnostic", mcp, whoami)
				}
				return
			}
			want := "the server's TLS certificate " + tc.want
			if mcp.code != exitOK || !strings.Contains(mcp.stderr, want) || !strings.Contains(mcp.stderr, "cvert whoami") ||
				!strings.Contains(mcp.stderr, "no tools") || strings.Count(mcp.stderr, "\n") != 1 {
				t.Errorf("mcp: exit %d, stderr %q; want 0 at the end of input and one line with %q and cvert whoami", mcp.code, mcp.stderr, want)
			}
			// The server's address and the names in its certificate are details for whoami to show.
			for _, detail := range []string{strings.TrimPrefix(url, "https://"), "elsewhere"} {
				if strings.Contains(mcp.stderr, detail) {
					t.Errorf("mcp: stderr %q holds %q", mcp.stderr, detail)
				}
			}
			if whoami.code != exitFailure || whoami.stdout != "" || !strings.Contains(whoami.stderr, "\n  cause: "+want) ||
				!strings.Contains(whoami.stderr, "x509: ") {
				t.Errorf("whoami: exit %d, stdout %q, stderr %q; want 1, the client's own error and a cause with %q", whoami.code, whoami.stdout, whoami.stderr, want)
			}
		})
	}
}

// TestMCPNamesACertificateFaultDuringTheSession has the server's certificate expire while cvert mcp
// runs. The tool calls that follow name the cause, and work again once the certificate is renewed.
func TestMCPNamesACertificateFaultDuringTheSession(t *testing.T) {
	t.Parallel()
	authority := issueCertificate(t, nil, func(*x509.Certificate) {})
	valid := issueCertificate(t, authority, func(*x509.Certificate) {})
	expired := issueCertificate(t, authority, func(c *x509.Certificate) { c.NotAfter = time.Now().Add(-24 * time.Hour) })
	var shown atomic.Pointer[tls.Certificate]
	shown.Store(valid)
	url, caFile := certificateServer(t, &shown, authority)

	session := startMCP(t, url, mcpOptions{args: []string{"--enable-write-tool", mcpserver.ToolAddWatchlistItem}, env: []string{"CVERT_CA_FILE=" + caFile}}).client(t)
	whoami := func() (*mcp.CallToolResult, map[string]any) {
		return toolCall(t, session, mcpserver.ToolWhoami, map[string]any{})
	}
	if res, got := whoami(); res.IsError {
		t.Fatalf("whoami with a valid certificate: %v", got)
	}

	shown.Store(expired)
	add := func() (*mcp.CallToolResult, map[string]any) {
		return toolCall(t, session, mcpserver.ToolAddWatchlistItem, map[string]any{"watchlist_id": testOrgID, "cve_id": "CVE-2024-3094"})
	}
	for name, call := range map[string]func() (*mcp.CallToolResult, map[string]any){"a read": whoami, "a write": add} {
		res, got := call()
		message, _ := got["message"].(string)
		if !res.IsError || got["kind"] != "transport" || got["code"] != nil || !strings.Contains(message, "the server's TLS certificate has expired") {
			t.Errorf("%s with an expired certificate: %v, want a transport error that names the cause", name, got)
		}
		if strings.Contains(message, strings.TrimPrefix(url, "https://")) {
			t.Errorf("%s: message %q holds the server's address", name, message)
		}
	}

	shown.Store(valid)
	if res, got := whoami(); res.IsError {
		t.Errorf("whoami after the renewal: %v, want the identity", got)
	}
}

// TestMCPToolListNamesACertificateFault starts cvert mcp against a server whose certificate cannot be
// verified. A request for the tool list names the cause without the server's address, a name from the
// certificate or the key, and lists the tools once the server shows a valid certificate.
func TestMCPToolListNamesACertificateFault(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		edit func(*x509.Certificate)
		want string
	}{
		"expired": {func(c *x509.Certificate) { c.NotAfter = time.Now().Add(-24 * time.Hour) }, "the server's TLS certificate has expired"},
		"another host name": {func(c *x509.Certificate) {
			c.IPAddresses, c.DNSNames = nil, []string{"elsewhere.example.test"}
		}, "the server's TLS certificate is for another host name"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			authority := issueCertificate(t, nil, func(*x509.Certificate) {})
			var shown atomic.Pointer[tls.Certificate]
			shown.Store(issueCertificate(t, authority, tc.edit))
			url, caFile := certificateServer(t, &shown, authority)
			session := startMCP(t, url, mcpOptions{env: []string{"CVERT_CA_FILE=" + caFile}}).client(t)

			_, err := session.ListTools(t.Context(), nil)
			if err == nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), "the tool list is not available") {
				t.Fatalf("tool list: %v, want an error that says the list is not available and %q", err, tc.want)
			}
			address := strings.TrimPrefix(url, "https://")
			host, _, _ := strings.Cut(address, ":")
			for _, detail := range []string{host, "elsewhere", testKey, "x509"} {
				if strings.Contains(err.Error(), detail) {
					t.Errorf("tool list: error %q holds %q", err, detail)
				}
			}

			shown.Store(issueCertificate(t, authority, func(*x509.Certificate) {}))
			if list, err := session.ListTools(t.Context(), nil); err != nil || len(list.Tools) == 0 {
				t.Errorf("tool list after the renewal: %v, error %v; want the offered tools", list, err)
			}
		})
	}
}
