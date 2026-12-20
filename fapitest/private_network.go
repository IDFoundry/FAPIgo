package fapitest

import (
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

// privateNetwork is where the harness serves under
// Config.PrivateNetwork: a private interface address of this machine,
// and a throwaway certificate for it.
type privateNetwork struct {
	// host is the address, as a URL's host and an AllowedPrivateHosts
	// entry name it.
	host string
	cert tls.Certificate
	// roots trusts cert, for TransportConfig.RootCAs.
	roots *x509.CertPool
}

// newPrivateNetwork returns where to serve under Config.PrivateNetwork,
// nil without it. It skips the test when this machine has no private,
// non-loopback IPv4 interface address.
func newPrivateNetwork(t *testing.T, cfg Config) *privateNetwork {
	t.Helper()
	if !cfg.PrivateNetwork {
		return nil
	}
	ip := privateIPv4Address(t)
	if ip == nil {
		t.Skip("fapitest: Config.PrivateNetwork: this machine has no private, non-loopback IPv4 interface address (RFC 1918) to serve the harness on, and a client under AssuranceProduction never dials loopback")
	}
	cert, err := selfSignedCert(&x509.Certificate{
		Subject:     pkix.Name{CommonName: "fapitest"},
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses: []net.IP{ip},
	})
	if err != nil {
		t.Fatalf("fapitest: generate the private network's server certificate: %v", err)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatalf("fapitest: parse the private network's server certificate: %v", err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	return &privateNetwork{host: ip.String(), cert: cert, roots: roots}
}

// privateIPv4Address returns the first private (RFC 1918), non-loopback
// IPv4 address of an interface that is up, or nil when there is none.
func privateIPv4Address(t *testing.T) net.IP {
	t.Helper()
	ifaces, err := net.Interfaces()
	if err != nil {
		t.Fatalf("fapitest: list network interfaces: %v", err)
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		if ip := firstPrivateIPv4(addrs); ip != nil {
			return ip
		}
	}
	return nil
}

// firstPrivateIPv4 returns the first of addrs that is a private
// (RFC 1918), non-loopback IPv4 address, or nil.
func firstPrivateIPv4(addrs []net.Addr) net.IP {
	for _, addr := range addrs {
		ipNet, ok := addr.(*net.IPNet)
		if !ok {
			continue
		}
		if ip := ipNet.IP.To4(); ip != nil && ip.IsPrivate() && !ip.IsLoopback() {
			return ip
		}
	}
	return nil
}

// newServer starts handler over TLS on p's address, requesting a client
// certificate under tlsClientCert.
func (p *privateNetwork) newServer(t *testing.T, handler http.Handler, tlsClientCert bool) *httptest.Server {
	t.Helper()
	ln, err := net.Listen("tcp", net.JoinHostPort(p.host, "0"))
	if err != nil {
		t.Fatalf("fapitest: Config.PrivateNetwork: listen on %s: %v", p.host, err)
	}
	ts := httptest.NewUnstartedServer(handler)
	_ = ts.Listener.Close()
	ts.Listener = ln
	ts.TLS = &tls.Config{Certificates: []tls.Certificate{p.cert}, MinVersion: tls.VersionTLS12}
	if tlsClientCert {
		ts.TLS.ClientAuth = tls.RequestClientCert
	}
	ts.StartTLS()
	return ts
}

// checkPrivateNetwork refuses a role the Config hook named hook put
// under AssuranceProduction (production) without Config.PrivateNetwork:
// the harness would then serve on loopback, which a production client's
// transport never dials, and over plain HTTP, which a production server
// refuses for its endpoints.
func checkPrivateNetwork(cfg Config, hook string, production bool) error {
	if production && !cfg.PrivateNetwork {
		return fmt.Errorf("fapitest: Config.%s set AssuranceProduction: set Config.PrivateNetwork too, so the harness serves https on an address a production client can dial", hook)
	}
	return nil
}
