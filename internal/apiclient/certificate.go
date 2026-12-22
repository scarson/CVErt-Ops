// ABOUTME: Why a TLS certificate could not be verified, in plain fixed text: which certificate, the server's or a proxy's,
// ABOUTME: and the cause, read from the error's types. The text repeats nothing of the certificate, an address or the error.
package apiclient

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"time"
)

// CertificateFault says in plain words why a TLS certificate could not be
// verified, or returns "" when err is not such a failure. The certificate is the
// server's, or that of an https proxy the request goes through. A request that
// failed this way was never sent, so nothing can have changed, and a repeat fails
// alike until the certificate or this computer's trust in it is corrected.
func CertificateFault(err error) string {
	var refused *tls.CertificateVerificationError
	if !errors.As(err, &refused) {
		return ""
	}
	certificate, address := "the server's TLS certificate ", "the server URL"
	// net/http marks a failure to connect to the proxy, its TLS handshake included, with this operation.
	var op *net.OpError
	if errors.As(err, &op) && op.Op == "proxyconnect" {
		certificate, address = "the proxy's TLS certificate ", "the proxy's URL"
	}
	var unknown x509.UnknownAuthorityError
	var host x509.HostnameError
	var invalid x509.CertificateInvalidError
	switch {
	case errors.As(refused, &unknown):
		return certificate + "is not trusted: no certificate authority this computer trusts signed it " +
			"(CVERT_CA_FILE can name a file with a private authority's certificate)"
	case errors.As(refused, &host):
		return certificate + "is for another host name than the one in " + address
	case errors.As(refused, &invalid) && invalid.Reason == x509.Expired:
		if invalid.Cert != nil && len(refused.UnverifiedCertificates) > 0 && !invalid.Cert.Equal(refused.UnverifiedCertificates[0]) {
			certificate += "is signed by a certificate authority whose own certificate "
		}
		if invalid.Cert != nil && time.Now().Before(invalid.Cert.NotBefore) {
			return certificate + "is not valid yet, by this computer's clock"
		}
		return certificate + "has expired, by this computer's clock"
	default:
		return certificate + "could not be verified"
	}
}
