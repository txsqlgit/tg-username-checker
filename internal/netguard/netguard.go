package netguard

import (
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"syscall"
)

const (
	// DefaultUserAgent is the shared browser User-Agent sent on outbound probes.
	DefaultUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
	// DefaultAcceptLanguage is the shared Accept-Language header sent on outbound probes.
	DefaultAcceptLanguage = "en-US,en;q=0.9"
	defaultAcceptHeader   = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
)

// ErrSSRFBlocked is returned when a dial attempt targets a disallowed IP address.
var ErrSSRFBlocked = errors.New("proxy kill-switch: blocked disallowed target IP")

var (
	prefixZeroNet   = netip.MustParsePrefix("0.0.0.0/8")
	prefixBroadcast = netip.MustParsePrefix("255.255.255.255/32")
	prefixCGNAT     = netip.MustParsePrefix("100.64.0.0/10")
	prefixNAT64     = netip.MustParsePrefix("64:ff9b::/96")
	addrAWSIPv6IMDS = netip.MustParseAddr("fd00:ec2::254")
)

var cloudflareMarkers = []string{
	"cf-browser-verification",
	"challenge-platform",
	"just a moment...",
	"attention required! | cloudflare",
	"cf-turnstile",
}

// IsDisallowedIP reports whether ip must be blocked by SSRF policy.
// When blockPrivate is true, RFC1918 and IPv6 ULA (fc00::/7) ranges are also rejected.
func IsDisallowedIP(ip netip.Addr, blockPrivate bool) bool {
	if !ip.IsValid() {
		return true
	}
	ip = ip.Unmap()
	if ip.IsLoopback() ||
		ip.IsUnspecified() ||
		ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() ||
		ip.IsInterfaceLocalMulticast() ||
		prefixZeroNet.Contains(ip) ||
		prefixBroadcast.Contains(ip) ||
		prefixCGNAT.Contains(ip) ||
		prefixNAT64.Contains(ip) ||
		ip == addrAWSIPv6IMDS {
		return true
	}
	return blockPrivate && ip.IsPrivate()
}

// CheckDialIP validates ip against the SSRF policy, returning ErrSSRFBlocked if rejected.
func CheckDialIP(ip netip.Addr, blockPrivate bool) error {
	if IsDisallowedIP(ip, blockPrivate) {
		return ErrSSRFBlocked
	}
	return nil
}

// StrictDialControl returns a net.Dialer.Control callback enforcing SSRF IP
// validation immediately prior to connect(). When allowLoopback is true, loopback
// addresses are permitted for local mock servers in tests.
func StrictDialControl(blockPrivate, allowLoopback bool) func(network, address string, c syscall.RawConn) error {
	return func(_, address string, _ syscall.RawConn) error {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return ErrSSRFBlocked
		}
		ip, err := netip.ParseAddr(strings.Trim(host, "[]"))
		if err != nil {
			return ErrSSRFBlocked
		}
		if allowLoopback && ip.Unmap().IsLoopback() {
			return nil
		}
		return CheckDialIP(ip, blockPrivate)
	}
}

// ContainsCloudflareMarker reports whether body contains a known Cloudflare challenge marker.
func ContainsCloudflareMarker(body string) bool {
	lower := strings.ToLower(body)
	for _, marker := range cloudflareMarkers {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

// SetBrowserHeaders applies the standard browser request headers.
func SetBrowserHeaders(req *http.Request) {
	req.Header.Set("User-Agent", DefaultUserAgent)
	req.Header.Set("Accept", defaultAcceptHeader)
	req.Header.Set("Accept-Language", DefaultAcceptLanguage)
}

// NewStrictTLSConfig returns a TLS 1.2+ configuration with certificate verification enabled.
func NewStrictTLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: false,
	}
}

// NoRedirectClient returns a shallow copy of client that refuses to follow HTTP
// redirects while sharing the exact underlying Transport and kill-switch dialer.
func NoRedirectClient(client *http.Client) *http.Client {
	cp := *client
	cp.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return &cp
}
