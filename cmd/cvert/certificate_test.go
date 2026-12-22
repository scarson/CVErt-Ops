// ABOUTME: Tests of what cvert says when the server's TLS certificate cannot be verified: the cause in plain words, from
// ABOUTME: cvert mcp at its start and from a command that sends one request, against servers with real certificates.
package main

import (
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
	"testing"
	"time"
)

// certificateServer starts a TLS server on loopback that answers every request with whoamiBody, and
// returns its URL and a PEM file of its self-signed certificate, which edit adjusts. As issued, the
// certificate names the server's address and is valid now.
func certificateServer(t *testing.T, edit func(*x509.Certificate)) (url, caFile string) {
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
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, 200, whoamiBody) }))
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	// The server logs each handshake the client breaks off.
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	caFile = filepath.Join(t.TempDir(), "ca.pem")
	writeFile(t, caFile, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})))
	return srv.URL, caFile
}

func TestCertificateFaultsAreNamed(t *testing.T) {
	t.Parallel()
	asIssued := func(*x509.Certificate) {}
	for name, tc := range map[string]struct {
		edit    func(*x509.Certificate)
		trusted bool
		// want is in the message; empty means the certificate is accepted.
		want string
	}{
		"a certificate that verifies":    {asIssued, true, ""},
		"an authority that is not known": {asIssued, false, "is not trusted"},
		"another host name": {func(c *x509.Certificate) {
			c.IPAddresses, c.DNSNames = nil, []string{"elsewhere.example.test"}
		}, true, "is for another host name"},
		"an expired certificate":        {func(c *x509.Certificate) { c.NotAfter = time.Now().Add(-24 * time.Hour) }, true, "has expired"},
		"a certificate from the future": {func(c *x509.Certificate) { c.NotBefore = time.Now().Add(24 * time.Hour) }, true, "is not valid yet"},
		"a certificate not for servers": {func(c *x509.Certificate) {
			c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		}, true, "could not be verified"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			url, caFile := certificateServer(t, tc.edit)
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
