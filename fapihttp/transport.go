package fapihttp

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"slices"
	"time"

	"go.idfoundry.dev/fapigo/internal/fieldpath"
)

// TransportConfig bounds the hardened transport NewHTTPClient builds. Its
// timeouts have no implicit default — NewHTTPClient rejects a zero
// DialTimeout or TLSHandshakeTimeout; the host exceptions are all off at
// their zero value.
type TransportConfig struct {
	// DialTimeout bounds how long a single TCP connection attempt may
	// take.
	DialTimeout time.Duration

	// TLSHandshakeTimeout bounds how long the TLS handshake may take.
	TLSHandshakeTimeout time.Duration

	// AllowLoopbackHosts, AllowLoopbackHTTP and AllowedLoopbackHosts
	// decide which hosts may be dialed at a loopback address — the same
	// rules as the FetcherConfig fields of the same names, applied at dial
	// time (the transport never sees the scheme, so the two booleans act
	// alike here). None exempts any private, link-local, unspecified or
	// multicast address. A caller wanting both layers to agree sets
	// these to the values passed to FetcherConfig.
	AllowLoopbackHosts   bool
	AllowLoopbackHTTP    bool
	AllowedLoopbackHosts []string

	// AllowedPrivateHosts — see FetcherConfig.AllowedPrivateHosts' own doc
	// comment (client.go): the identical exemption, applied here at
	// dial time instead of Fetcher.Fetch's own pre-dial check. A caller
	// wanting both layers to honor the same allow-list sets this to the
	// same value passed to FetcherConfig.
	AllowedPrivateHosts []string

	// VerifyConnection, if set, becomes the TLS configuration's
	// VerifyConnection: it runs after each handshake, once the server's
	// certificate chain has verified, and a non-nil error fails the
	// handshake. It adds checks, such as certificate pinning over
	// ConnectionState.VerifiedChains; it can't loosen verification.
	VerifyConnection func(tls.ConnectionState) error

	// RootCAs, if set, becomes the TLS configuration's RootCAs: the
	// certificate authorities server certificates must chain to, in
	// place of the system's (a private CA's servers, say). Set it here:
	// HardeningOf refuses a transport whose RootCAs was changed after
	// NewHTTPClient built it.
	RootCAs *x509.CertPool

	// Certificates and GetClientCertificate present a client
	// certificate (mutual TLS: RFC 8705 client authentication or
	// certificate-bound tokens), exactly as the tls.Config fields of the
	// same names do: Certificates is the certificate chain to present,
	// or GetClientCertificate picks one per handshake (it takes
	// precedence when set). Set them here rather than on the returned
	// client's Transport afterwards; both work, and neither affects
	// HardeningOf.
	Certificates         []tls.Certificate
	GetClientCertificate func(*tls.CertificateRequestInfo) (*tls.Certificate, error)

	// RequireHybridKeyExchange makes every connection negotiate a hybrid
	// post-quantum key exchange: one of HybridKeyExchanges
	// (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024). The TLS
	// configuration offers only those groups, and with them only TLS
	// 1.3, the one version that has them, so a server supporting none
	// fails the handshake. As a second line of defence, a connection
	// that still negotiated another group is refused after the
	// handshake with ErrNoHybridKeyExchange, before VerifyConnection
	// runs. GODEBUG's tlsmlkem=0 and tlssecpmlkem=0 don't remove the
	// groups: they only change Go's default list, and this one is
	// explicit. HardeningOf reports the setting
	// (Hardening.RequiresHybridKeyExchange) and stops recognising the
	// transport once its groups or minimum version are changed.
	//
	// Without it, Go's defaults already put these groups first, so a
	// connection uses one whenever the server supports it, and falls
	// back to a classical one when it doesn't.
	RequireHybridKeyExchange bool
}

// hybridKeyExchanges are the hybrid post-quantum key exchanges
// RequireHybridKeyExchange limits a transport to.
var hybridKeyExchanges = []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024}

// HybridKeyExchanges returns the hybrid post-quantum key exchanges
// TransportConfig.RequireHybridKeyExchange limits a transport to:
// X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024. To require
// one on a listener of your own, set its tls.Config's CurvePreferences
// to them and its MinVersion to tls.VersionTLS13.
func HybridKeyExchanges() []tls.CurveID {
	return slices.Clone(hybridKeyExchanges)
}

// requireHybridKeyExchange returns a VerifyConnection that refuses a
// connection whose key exchange isn't one of hybridKeyExchanges with
// ErrNoHybridKeyExchange, and otherwise runs next, if set.
func requireHybridKeyExchange(next func(tls.ConnectionState) error) func(tls.ConnectionState) error {
	return func(cs tls.ConnectionState) error {
		if !slices.Contains(hybridKeyExchanges, cs.CurveID) {
			return fmt.Errorf("%w: negotiated %v", ErrNoHybridKeyExchange, cs.CurveID)
		}
		if next == nil {
			return nil
		}
		return next(cs)
	}
}

// AllowsLoopback reports whether c grants any of its loopback
// exceptions — AllowLoopbackHosts, AllowLoopbackHTTP or a non-empty
// AllowedLoopbackHosts — the same rule as FetcherConfig.AllowsLoopback.
func (c TransportConfig) AllowsLoopback() bool {
	return c.AllowLoopbackHosts || c.AllowLoopbackHTTP || len(c.AllowedLoopbackHosts) > 0
}

// maxResponseHeaderBytes bounds a response's headers on NewHTTPClient's
// transport (http.Transport.MaxResponseHeaderBytes).
const maxResponseHeaderBytes = 256 << 10

// NewHTTPClient builds an *http.Client whose Transport resolves each host
// itself and validates every candidate address before dialing it —
// rejecting loopback (unless the loopback fields permit the host), private, link-local,
// unspecified and multicast addresses — and never follows a redirect on
// its own (CheckRedirect always returns http.ErrUseLastResponse), so
// Fetcher.Fetch's own bounded, origin-checked redirect handling is the
// only place a redirect is ever followed.
//
// Passing the result as NewFetcher's HTTPClient argument is the recommended way
// to get SSRF protection that also holds under DNS rebinding: Fetch's own
// URL/origin validation happens before each round trip, but the name
// could resolve to a different, disallowed address by the time the
// underlying transport actually dials it. This transport closes that gap
// by resolving once, validating every candidate address, and dialing
// only an address it already validated — never re-resolving the
// hostname at connect time.
//
// HardeningOf recognises the result, and any copy of it, for as long as
// its transport stays as NewHTTPClient built it, so a production check can
// refuse any other *http.Client. Set what the transport needs through
// cfg (RootCAs, VerifyConnection, Certificates) rather than on the
// Transport afterwards. Its Transport already has "https" and "http"
// registered (see Transport.RegisterProtocol), so registering another
// RoundTripper for either panics: one would send requests around the
// dialer.
//
// A response whose headers exceed 256 KiB fails, where net/http's
// default allows 10 MiB: a server's headers are read into memory whole,
// and an authorization server, resource server or JWKS endpoint has no
// need for more.
//
// NewHTTPClient returns the transport: the *http.Client that
// client.Dependencies.HTTP takes directly, and that NewFetcher wraps into a
// *Fetcher, the fetcher client.Discover, keys.NewJWKSIssuerKeySource and
// the federation package take. RecommendedTransportConfig gives a cfg to
// start from.
func NewHTTPClient(cfg TransportConfig) (*http.Client, error) {
	if cfg.DialTimeout <= 0 {
		return nil, fieldpath.Errorf("fapihttp", "%v must be positive", fieldpath.Path("TransportConfig.DialTimeout"))
	}
	if cfg.TLSHandshakeTimeout <= 0 {
		return nil, fieldpath.Errorf("fapihttp", "%v must be positive", fieldpath.Path("TransportConfig.TLSHandshakeTimeout"))
	}

	// The dialer keeps its own copy of the host lists, so a caller that
	// later changes the slices it passed in can't change what the
	// transport allows, or make it allow more than HardeningOf reports.
	cfg.AllowedLoopbackHosts = slices.Clone(cfg.AllowedLoopbackHosts)
	cfg.AllowedPrivateHosts = slices.Clone(cfg.AllowedPrivateHosts)

	base := &net.Dialer{Timeout: cfg.DialTimeout}
	dialer := new(identityMarker)
	var verifier *identityMarker
	verifyConnection := cfg.VerifyConnection
	if cfg.RequireHybridKeyExchange {
		verifyConnection = requireHybridKeyExchange(verifyConnection)
	}
	if verifyConnection != nil {
		verifier = new(identityMarker)
		verifyConnection = verifyConnectionWith(verifier, verifyConnection)
	}
	transport := &http.Transport{
		DialContext: safeDialContext(base, loopbackPolicy{
			literalHosts: cfg.AllowLoopbackHosts || cfg.AllowLoopbackHTTP,
			named:        cfg.AllowedLoopbackHosts,
		}, cfg.AllowedPrivateHosts, dialer),
		TLSHandshakeTimeout: cfg.TLSHandshakeTimeout,
		TLSClientConfig: &tls.Config{
			MinVersion:           tls.VersionTLS12,
			CipherSuites:         slices.Clone(tls12CipherSuites),
			VerifyConnection:     verifyConnection,
			RootCAs:              cfg.RootCAs,
			Certificates:         cfg.Certificates,
			GetClientCertificate: cfg.GetClientCertificate,
		},
		ForceAttemptHTTP2:      true,
		MaxResponseHeaderBytes: maxResponseHeaderBytes,
	}
	if cfg.RequireHybridKeyExchange {
		transport.TLSClientConfig.MinVersion = tls.VersionTLS13
		transport.TLSClientConfig.CurvePreferences = slices.Clone(hybridKeyExchanges)
	}
	reserveSchemes(transport)
	registerHardened(transport, cfg, dialer, verifier)
	return &http.Client{
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}, nil
}

// reserveSchemes stops anything from registering its own RoundTripper
// for "https" or "http" on t (Transport.RegisterProtocol), which would
// send those requests around the address-validating dialer. It has
// net/http set up its HTTP/2 support for "https" now rather than on
// first use, so a later RegisterProtocol("https", …) panics as for any
// scheme already registered, and registers skipAltProtocol for any of
// the two schemes still free: with HTTP/2 off (GODEBUG=http2client=0)
// that's "https" too. skipAltProtocol hands every request back to the
// transport, so requests are made exactly as before.
func reserveSchemes(t *http.Transport) {
	// First: on Go 1.26 net/http's HTTP/2 support claims "https" through
	// RegisterProtocol on the transport's first use, which panics, and
	// leaves HTTP/2 off, if skipAltProtocol already holds it.
	t.CloseIdleConnections()
	for _, scheme := range []string{"https", "http"} {
		registerIfFree(t, scheme)
	}
}

// registerIfFree registers skipAltProtocol for scheme on t, unless
// something (net/http's HTTP/2 support) already has it.
func registerIfFree(t *http.Transport, scheme string) {
	defer func() { _ = recover() }() // RegisterProtocol panics when scheme is taken
	t.RegisterProtocol(scheme, skipAltProtocol{})
}

// skipAltProtocol is a registered protocol that never handles a request
// itself: http.ErrSkipAltProtocol has the transport make it as usual.
type skipAltProtocol struct{}

func (skipAltProtocol) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, http.ErrSkipAltProtocol
}

// safeDialContext returns the address-validating dialer for one
// transport: safeDialer.dial over base and the transport's exceptions.
// It answers HardeningOf's identity probe with marker, which tells this
// transport's dialer apart from another NewHTTPClient transport's.
func safeDialContext(base *net.Dialer, loopback loopbackPolicy, allowedPrivateHosts []string, marker *identityMarker) func(context.Context, string, string) (net.Conn, error) {
	d := safeDialer{base: base, loopback: loopback, allowedPrivateHosts: allowedPrivateHosts}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		if network == identityProbeNetwork {
			return nil, identityProbe{marker: marker}
		}
		return d.dial(ctx, network, addr)
	}
}

// safeDialer dials only addresses it has validated itself.
type safeDialer struct {
	base                *net.Dialer
	loopback            loopbackPolicy
	allowedPrivateHosts []string
}

// dial resolves addr's host itself (or accepts it directly if it's
// already an IP literal), validates every candidate address, and dials
// the first one that passes — so the address actually connected to is
// always one this function itself checked, never a name resolved a
// second time by the caller's dialer.
func (d safeDialer) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	candidates, err := candidateIPs(ctx, host)
	if err != nil {
		return nil, err
	}
	allowPrivate := hostListed(host, d.allowedPrivateHosts)
	allowLoopback := d.loopback.permits(host)
	var lastErr = ErrSSRFBlocked
	for _, ip := range candidates {
		if disallowedIP(ip, allowLoopback, allowPrivate) {
			continue
		}
		conn, dialErr := d.base.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if dialErr == nil {
			return conn, nil
		}
		lastErr = dialErr
	}
	return nil, lastErr
}

// lookupIPAddr resolves a host name for candidateIPs; tests replace it.
var lookupIPAddr = net.DefaultResolver.LookupIPAddr

// candidateIPs is host itself when it's an IP literal, and otherwise
// every address it resolves to.
func candidateIPs(ctx context.Context, host string) ([]net.IP, error) {
	if ip := net.ParseIP(host); ip != nil {
		return []net.IP{ip}, nil
	}
	resolved, err := lookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	candidates := make([]net.IP, 0, len(resolved))
	for _, a := range resolved {
		candidates = append(candidates, a.IP)
	}
	return candidates, nil
}

// extraBlockedCIDRs are address ranges net.IP's own IsPrivate/
// IsLinkLocal*/IsUnspecified/IsMulticast checks don't cover, but which
// are still not appropriate targets for a server-initiated fetch:
// carrier-grade NAT, IETF protocol assignments, benchmarking space, the
// reserved/broadcast range, "this network", documentation ranges, and
// the IPv4 and IPv6 Special-Purpose Address Registries' other blocks
// that aren't globally reachable.
// Parsed once at init from literals that cannot fail to parse.
var extraBlockedCIDRs = func() []*net.IPNet {
	cidrs := []string{
		"0.0.0.0/8",       // NOSONAR: go:S1313 — see 100.64.0.0/10 above. RFC 1122 "this network" (IsUnspecified only catches the exact 0.0.0.0)
		"100.64.0.0/10",   // NOSONAR: go:S1313 — this is the SSRF blocklist itself: hardcoding the range is what blocks it, not a fetch target. RFC 6598 CGNAT.
		"192.0.0.0/24",    // NOSONAR: go:S1313 — see 100.64.0.0/10 above. RFC 6890 IETF protocol assignments.
		"192.0.2.0/24",    // RFC 5737 TEST-NET-1 documentation
		"198.18.0.0/15",   // NOSONAR: go:S1313 — see 100.64.0.0/10 above. RFC 2544 benchmarking.
		"198.51.100.0/24", // RFC 5737 TEST-NET-2 documentation
		"203.0.113.0/24",  // RFC 5737 TEST-NET-3 documentation
		"240.0.0.0/4",     // NOSONAR: go:S1313 — see 100.64.0.0/10 above. RFC 1112 reserved (includes 255.255.255.255).
		"192.88.99.0/24",  // NOSONAR: go:S1313 — see 100.64.0.0/10 above. RFC 7526 deprecated 6to4 relay anycast.
		// RFC 8215 local-use NAT64 prefix. Unlike the well-known
		// 64:ff9b::/96, an operator picks where inside it the IPv4
		// address sits, so embeddedIPv4 can't decode it; and being
		// local-use it never leads anywhere public, so block it whole.
		"64:ff9b:1::/48", // NOSONAR: go:S1313 — see 100.64.0.0/10 above.
		// RFC 3879 deprecated site-local unicast: the IPv6 counterpart
		// of the private IPv4 ranges, still routed internally on some
		// networks, and neither IsPrivate (fc00::/7) nor IsLinkLocal*
		// covers it.
		"fec0::/10", // NOSONAR: go:S1313 — see 100.64.0.0/10 above.
		// The IPv6 Special-Purpose Address Registry's other blocks that
		// aren't globally reachable, the counterparts of the IPv4
		// benchmarking and documentation ranges above. 2001::/23 as a
		// whole isn't blocked: it holds globally reachable assignments
		// (AMT, AS112, ORCHIDv2, DETs and anycast addresses).
		"100::/64",       // NOSONAR: go:S1313 — see 100.64.0.0/10 above. RFC 6666 discard-only
		"100:0:0:1::/64", // NOSONAR: go:S1313 — see 100.64.0.0/10 above. RFC 9780 dummy prefix
		"2001:2::/48",    // NOSONAR: go:S1313 — see 100.64.0.0/10 above. RFC 5180 benchmarking
		"2001:10::/28",   // NOSONAR: go:S1313 — see 100.64.0.0/10 above. RFC 4843 ORCHID, deprecated
		"2001:db8::/32",  // RFC 3849 documentation
		"3fff::/20",      // RFC 9637 documentation
		"5f00::/16",      // NOSONAR: go:S1313 — see 100.64.0.0/10 above. RFC 9602 SRv6 segment identifiers
	}
	out := make([]*net.IPNet, 0, len(cidrs))
	for _, c := range cidrs {
		_, n, err := net.ParseCIDR(c)
		if err != nil {
			panic("fapihttp: invalid literal CIDR " + c + ": " + err.Error())
		}
		out = append(out, n)
	}
	return out
}()

// disallowedIP reports whether ip is not an acceptable target for a
// server-initiated fetch: loopback (unless allowLoopback), private
// (unless allowPrivate — see FetcherConfig.AllowedPrivateHosts' own doc
// comment for what that does and does not exempt), link-local,
// unspecified, multicast, one of extraBlockedCIDRs, or an IPv6
// transition address that tunnels one of the above.
func disallowedIP(ip net.IP, allowLoopback, allowPrivate bool) bool {
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	if ip.IsLoopback() {
		return !allowLoopback
	}
	if ip.IsPrivate() {
		if !allowPrivate {
			return true
		}
	} else if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsUnspecified() || ip.IsMulticast() {
		return true
	}
	for _, n := range extraBlockedCIDRs {
		if n.Contains(ip) {
			return true
		}
	}
	// A NAT64/6to4/Teredo/IPv4-compatible address looks like ordinary
	// global-unicast IPv6 to every check above, but on a host with the
	// matching transition mechanism configured it dials straight
	// through to the IPv4 address it tunnels — which may itself be
	// loopback/private/link-local. Recursing here can only add a
	// block: a recursed 4-byte address never matches
	// embeddedIPv4's own prefix checks, so this can recurse at most
	// once. allowPrivate still applies to the embedded address — an
	// allowed hostname's own tunneled address is exactly as trusted as
	// its own direct one.
	if embedded := embeddedIPv4(ip); embedded != nil {
		return disallowedIP(embedded, allowLoopback, allowPrivate)
	}
	return false
}

// embeddedIPv4 returns the IPv4 address carried inside an IPv6
// transition address (NAT64 64:ff9b::/96, 6to4 2002::/16, Teredo
// 2001:0000::/32, ISATAP's 0000:5efe/0200:5efe interface identifier,
// the deprecated IPv4-compatible ::a.b.c.d, or the SIIT IPv4-translated
// ::ffff:0:a.b.c.d), or nil if ip is not one of those forms. The
// IPv4-mapped ::ffff:a.b.c.d isn't among them: net.IP.To4 already
// returns its IPv4 address, which disallowedIP checks directly. These formats tunnel an IPv4 destination inside a
// global-unicast-looking IPv6 address, so on a host with the matching
// tunnel routing configured they can reach an internal IPv4 target that
// the plain IPv6 checks (IsPrivate/IsLinkLocal*/...) never flag. The
// result is only ever used to add a block, so an imperfect decode is
// fail-safe: the worst case is over-blocking an address that happens to
// decode to a private-looking v4.
func embeddedIPv4(ip net.IP) net.IP {
	b := ip.To16()
	if b == nil || ip.To4() != nil { // already IPv4 / IPv4-mapped, handled by the caller
		return nil
	}
	switch {
	case b[0] == 0x00 && b[1] == 0x64 && b[2] == 0xff && b[3] == 0x9b &&
		isZero(b[4:12]): // NAT64 well-known prefix 64:ff9b::/96
		return net.IPv4(b[12], b[13], b[14], b[15])
	case b[0] == 0x20 && b[1] == 0x02: // 6to4 2002::/16 — gateway v4 in bytes 2-5 (RFC 3056)
		return net.IPv4(b[2], b[3], b[4], b[5])
	case b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x00 && b[3] == 0x00: // Teredo 2001:0000::/32 — client v4 in bytes 12-15, bit-inverted (RFC 4380)
		return net.IPv4(b[12]^0xff, b[13]^0xff, b[14]^0xff, b[15]^0xff)
	case (b[8] == 0x00 || b[8] == 0x02) && b[9] == 0x00 && b[10] == 0x5e && b[11] == 0xfe:
		// ISATAP (RFC 5214) — identified by its 0000:5efe or 0200:5efe
		// interface-identifier marker in bytes 8-11, not by prefix: an
		// ISATAP address can carry any unicast prefix (bytes 0-7, the
		// existing checks above already ran against it), only the
		// interface ID is fixed. Embeds the tunneled v4 in bytes 12-15.
		return net.IPv4(b[12], b[13], b[14], b[15])
	case isZero(b[0:12]): // deprecated IPv4-compatible ::a.b.c.d (::/96); ::  and ::1 are already handled by the caller
		return net.IPv4(b[12], b[13], b[14], b[15])
	case isZero(b[0:8]) && b[8] == 0xff && b[9] == 0xff && isZero(b[10:12]):
		// SIIT IPv4-translated ::ffff:0:a.b.c.d (::ffff:0:0/96, RFC 2765
		// §2.1): a stateless translator delivers it to a.b.c.d.
		return net.IPv4(b[12], b[13], b[14], b[15])
	}
	return nil
}

// isZero reports whether every byte in b is zero.
func isZero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}

// tls12CipherSuites are the only TLS 1.2 cipher suites NewHTTPClient's
// transport offers: ECDHE with AES-GCM. The two RSA ones are the ECDHE
// suites FAPI-CIBA §7.9 (as FAPI 1.0 Part 2 §8.5) permits under TLS
// 1.2; Go has no DHE suites, the other two that list names. §7.9 doesn't
// list the two ECDSA ones: they're here for servers with ECDSA
// certificates, and are permitted by the BCP 195 recommendations FAPI
// 2.0 Security Profile §5.2.2 follows. A deployment that must offer
// exactly §7.9's list sets its own transport. TLS 1.3, whose suites Go
// doesn't let a configuration choose, is unaffected.
var tls12CipherSuites = []uint16{
	tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
	tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
	tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
	tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
}
