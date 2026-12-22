// ABOUTME: Tests of CertificateFault: which certificate could not be verified and why, read from the error's types, and
// ABOUTME: a write that failed so was not carried out. A real TLS proxy gives the error of a proxy's certificate.
package apiclient_test

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/scarson/cvert-ops/internal/apiclient"
)

// refusedCertificate is the error of a TLS handshake whose certificate, leaf, was refused with cause.
func refusedCertificate(leaf *x509.Certificate, cause error) error {
	return &apiclient.TransportError{Operation: apiclient.OpWhoami, Err: fmt.Errorf("get: %w",
		&tls.CertificateVerificationError{UnverifiedCertificates: []*x509.Certificate{leaf}, Err: cause})}
}

func TestCertificateFault(t *testing.T) {
	t.Parallel()
	past, future := time.Now().Add(-time.Hour), time.Now().Add(time.Hour)
	leaf := &x509.Certificate{Raw: []byte("leaf"), NotBefore: past, NotAfter: future}
	early := &x509.Certificate{Raw: []byte("early leaf"), NotBefore: future, NotAfter: future}
	oldAuthority := &x509.Certificate{Raw: []byte("authority"), NotBefore: past, NotAfter: past}
	earlyAuthority := &x509.Certificate{Raw: []byte("early authority"), NotBefore: future, NotAfter: future}
	const server = "the server's TLS certificate "
	for name, tc := range map[string]struct {
		err  error
		want string
	}{
		"an authority that is not known": {refusedCertificate(leaf, x509.UnknownAuthorityError{Cert: leaf}), server + "is not trusted"},
		"another host name": {refusedCertificate(leaf, x509.HostnameError{Certificate: leaf, Host: "private.example.test"}),
			server + "is for another host name than the one in the server URL"},
		"an expired certificate": {refusedCertificate(leaf, x509.CertificateInvalidError{Cert: leaf, Reason: x509.Expired}),
			server + "has expired"},
		"a certificate from the future": {refusedCertificate(early, x509.CertificateInvalidError{Cert: early, Reason: x509.Expired}),
			server + "is not valid yet"},
		"an expired authority": {refusedCertificate(leaf, x509.CertificateInvalidError{Cert: oldAuthority, Reason: x509.Expired}),
			server + "is signed by a certificate authority whose own certificate has expired"},
		"an authority from the future": {refusedCertificate(leaf, x509.CertificateInvalidError{Cert: earlyAuthority, Reason: x509.Expired}),
			server + "is signed by a certificate authority whose own certificate is not valid yet"},
		"another reason": {refusedCertificate(leaf, x509.CertificateInvalidError{Cert: leaf, Reason: x509.IncompatibleUsage}),
			server + "could not be verified"},
		"the computer's own authorities unreadable": {refusedCertificate(leaf, x509.SystemRootsError{}), server + "could not be verified"},
		// A text that only sounds like a certificate failure is none.
		"another failure": {&apiclient.TransportError{Operation: apiclient.OpWhoami,
			Err: errors.New("tls: failed to verify certificate: x509: certificate signed by unknown authority")}, ""},
		"no error": {nil, ""},
	} {
		got := apiclient.CertificateFault(tc.err)
		if tc.want == "" && got != "" || !strings.HasPrefix(got, tc.want) {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
		if strings.Contains(got, "private.example.test") {
			t.Errorf("%s: %q holds the host name", name, got)
		}
	}
}

func TestCertificateFaultNamesTheProxy(t *testing.T) {
	t.Parallel()
	proxy := httptest.NewUnstartedServer(http.NotFoundHandler())
	// The server logs each handshake the client breaks off.
	proxy.Config.ErrorLog = log.New(io.Discard, "", 0)
	proxy.StartTLS()
	t.Cleanup(proxy.Close)
	proxyURL, err := url.Parse(proxy.URL)
	if err != nil {
		t.Fatal(err)
	}
	transport := &http.Transport{Proxy: http.ProxyURL(proxyURL)}
	t.Cleanup(transport.CloseIdleConnections)
	_, err = inProcessClient(t, transport).Whoami(exec(t))
	got := apiclient.CertificateFault(err)
	if !strings.HasPrefix(got, "the proxy's TLS certificate is not trusted") || strings.Contains(got, proxyURL.Host) {
		t.Errorf("%q for %v; want the proxy's certificate named, without the proxy's address", got, err)
	}

	host := refusedCertificate(&x509.Certificate{}, x509.HostnameError{})
	viaProxy := &net.OpError{Op: "proxyconnect", Net: "tcp", Err: host}
	if got := apiclient.CertificateFault(viaProxy); !strings.HasPrefix(got, "the proxy's TLS certificate is for another host name than the one in the proxy's URL") {
		t.Errorf("%q, want the proxy's certificate and URL named", got)
	}
}
