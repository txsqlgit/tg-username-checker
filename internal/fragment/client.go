package fragment

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/proxy"

	"github.com/k3bit/tg-username-checker/internal/model"
	"github.com/k3bit/tg-username-checker/internal/netguard"
)

// DefaultBaseURL is the live Fragment.com origin.
const DefaultBaseURL = "https://fragment.com"

const (
	defaultTimeout = 15 * time.Second
	maxBodyBytes   = 2 << 20 // 2 MiB
)

var (
	reURLUserinfo       = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://)[^/\s@]+@`)
	errProxyKillSwitch  = errors.New("proxy kill-switch: blocked non-proxy dial")
	errProxySSRFBlocked = netguard.ErrSSRFBlocked
)

type killSwitchDialer struct {
	allowedHostPort string
	blockPrivate    bool
	allowLoopback   bool
	dialer          *net.Dialer
}

func newKillSwitchDialer(allowedHostPort string, timeout time.Duration) *killSwitchDialer {
	return newKillSwitchDialerWithPolicy(allowedHostPort, timeout, true, false)
}

func newKillSwitchDialerWithPolicy(allowedHostPort string, timeout time.Duration, blockPrivate, allowLoopback bool) *killSwitchDialer {
	return &killSwitchDialer{
		allowedHostPort: allowedHostPort,
		blockPrivate:    blockPrivate,
		allowLoopback:   allowLoopback,
		dialer: &net.Dialer{
			Timeout:   timeout,
			KeepAlive: 30 * time.Second,
			Control:   netguard.StrictDialControl(blockPrivate, allowLoopback),
		},
	}
}

func (k *killSwitchDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if !sameHostPort(addr, k.allowedHostPort) {
		return nil, errProxyKillSwitch
	}
	return k.dialer.DialContext(ctx, network, addr)
}

func (k *killSwitchDialer) Dial(network, addr string) (net.Conn, error) {
	return k.DialContext(context.Background(), network, addr)
}

func sameHostPort(a, b string) bool {
	ha, pa, errA := net.SplitHostPort(a)
	hb, pb, errB := net.SplitHostPort(b)
	if errA != nil || errB != nil || pa != pb {
		return false
	}
	return strings.EqualFold(strings.Trim(ha, "[]"), strings.Trim(hb, "[]"))
}

// NewHTTPClient creates an HTTP client enforcing TLS 1.2+ with strict
// certificate verification and no cookie jar. Pass proxyEntry == nil for direct
// connections (system proxy env vars are intentionally ignored). Proxied clients
// enforce both host:port kill-switch matching and pre-connect SSRF IP filtering
// via net.Dialer.Control (additionally blocking RFC1918/ULA when
// proxyEntry.PublicFeed is true).
func NewHTTPClient(proxyEntry *model.ProxyEntry, timeout time.Duration) (*http.Client, error) {
	return newHTTPClient(proxyEntry, timeout, false)
}

func newHTTPClient(proxyEntry *model.ProxyEntry, timeout time.Duration, allowLoopback bool) (*http.Client, error) {
	if timeout <= 0 {
		timeout = defaultTimeout
	}

	transport := &http.Transport{
		Proxy:                 nil,
		TLSClientConfig:       netguard.NewStrictTLSConfig(),
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   20,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
		ExpectContinueTimeout: 1 * time.Second,
	}

	if proxyEntry != nil {
		scheme := strings.ToLower(strings.TrimSpace(proxyEntry.Scheme))
		host := strings.Trim(strings.TrimSpace(proxyEntry.Host), "[]")
		if host == "" || proxyEntry.Port < 1 || proxyEntry.Port > 65535 {
			return nil, errors.New("invalid proxy host or port")
		}
		hostPort := net.JoinHostPort(host, strconv.Itoa(proxyEntry.Port))
		// Fail dead proxy TCP sockets promptly while preserving the full
		// caller timeout for TLS handshake and HTTP response reads.
		dialTimeout := timeout
		if dialTimeout > 3*time.Second {
			dialTimeout = 3 * time.Second
		}
		ks := newKillSwitchDialerWithPolicy(hostPort, dialTimeout, proxyEntry.PublicFeed, allowLoopback)

		switch scheme {
		case "http", "https":
			u := &url.URL{
				Scheme: scheme,
				Host:   hostPort,
			}
			if proxyEntry.Username != "" || proxyEntry.Password != "" {
				u.User = url.UserPassword(proxyEntry.Username, proxyEntry.Password)
			}
			transport.Proxy = http.ProxyURL(u)
			transport.DialContext = ks.DialContext
		case "socks4", "socks4a":
			d := newSOCKS4Dialer(hostPort, proxyEntry.Username, ks, timeout)
			transport.DialContext = d.DialContext
		case "socks5", "socks5h":
			var auth *proxy.Auth
			if proxyEntry.Username != "" || proxyEntry.Password != "" {
				auth = &proxy.Auth{
					User:     proxyEntry.Username,
					Password: proxyEntry.Password,
				}
			}
			dialer, err := proxy.SOCKS5("tcp", hostPort, auth, ks)
			if err != nil {
				return nil, fmt.Errorf("socks5 client setup failed: %s", sanitizeErrString(err.Error()))
			}
			if cd, ok := dialer.(proxy.ContextDialer); ok {
				transport.DialContext = cd.DialContext
			} else {
				transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
					return dialer.Dial(network, addr)
				}
			}
		default:
			return nil, fmt.Errorf("unsupported proxy scheme %q", scheme)
		}
	}

	return &http.Client{
		Transport: transport,
		Timeout:   timeout,
		Jar:       nil,
	}, nil
}

func normalizeUsername(raw string) string {
	return strings.ToLower(strings.TrimPrefix(strings.TrimSpace(raw), "@"))
}

// classifyHTTPStatus maps non-200 HTTP statuses and Cloudflare challenges into
// canonical stage classifications used across all Fragment/t.me/NFT stages.
func classifyHTTPStatus(httpStatus int, body string) (stageStatus, summary string, done bool) {
	hasCF := netguard.ContainsCloudflareMarker(body)

	switch httpStatus {
	case http.StatusTooManyRequests:
		return "RATE_LIMITED", "HTTP 429 Too Many Requests", true
	case http.StatusForbidden, http.StatusServiceUnavailable:
		if hasCF {
			return "BLOCKED", fmt.Sprintf("HTTP %d (Cloudflare challenge)", httpStatus), true
		}
		return "BLOCKED", fmt.Sprintf("HTTP %d", httpStatus), true
	case http.StatusOK:
		if hasCF {
			return "BLOCKED", "Cloudflare challenge", true
		}
		return "", "", false
	default:
		return "ERROR", fmt.Sprintf("HTTP %d", httpStatus), true
	}
}

func sanitizeError(err error) string {
	if err == nil {
		return ""
	}
	return sanitizeErrString(err.Error())
}

func sanitizeErrString(msg string) string {
	return reURLUserinfo.ReplaceAllString(msg, "${1}***@")
}
