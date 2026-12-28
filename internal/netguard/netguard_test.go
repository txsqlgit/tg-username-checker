package netguard

import (
	"crypto/tls"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
)

func TestIsDisallowedIP(t *testing.T) {
	alwaysBlocked := []string{
		"127.0.0.1",
		"::1",
		"::ffff:127.0.0.1",
		"0.0.0.0",
		"::",
		"0.1.2.3",
		"169.254.169.254",
		"fe80::1",
		"224.0.0.1",
		"ff01::1",
		"255.255.255.255",
		"100.64.0.1",
		"64:ff9b::1",
		"fd00:ec2::254",
	}
	for _, raw := range alwaysBlocked {
		ip := netip.MustParseAddr(raw)
		if !IsDisallowedIP(ip, false) {
			t.Errorf("IsDisallowedIP(%s, false) = false, want true", raw)
		}
		if !IsDisallowedIP(ip, true) {
			t.Errorf("IsDisallowedIP(%s, true) = false, want true", raw)
		}
	}

	if !IsDisallowedIP(netip.Addr{}, false) {
		t.Errorf("invalid Addr should be disallowed")
	}

	privateIPs := []string{"10.0.0.1", "172.16.0.1", "192.168.1.1", "fc00::1"}
	for _, raw := range privateIPs {
		ip := netip.MustParseAddr(raw)
		if IsDisallowedIP(ip, false) {
			t.Errorf("IsDisallowedIP(%s, false) = true, want false", raw)
		}
		if !IsDisallowedIP(ip, true) {
			t.Errorf("IsDisallowedIP(%s, true) = false, want true", raw)
		}
	}

	public := netip.MustParseAddr("198.51.100.10")
	if IsDisallowedIP(public, true) || IsDisallowedIP(public, false) {
		t.Errorf("public IP %s must be allowed", public)
	}
}

func TestStrictDialControl(t *testing.T) {
	strict := StrictDialControl(true, false)
	if err := strict("tcp", "127.0.0.1:443", nil); !errors.Is(err, ErrSSRFBlocked) {
		t.Fatalf("expected ErrSSRFBlocked for loopback, got %v", err)
	}
	if err := strict("tcp", "bad-addr", nil); !errors.Is(err, ErrSSRFBlocked) {
		t.Fatalf("expected ErrSSRFBlocked for bad addr, got %v", err)
	}
	if err := strict("tcp", "not-an-ip:443", nil); !errors.Is(err, ErrSSRFBlocked) {
		t.Fatalf("expected ErrSSRFBlocked for non-IP, got %v", err)
	}
	if err := strict("tcp", "198.51.100.10:443", nil); err != nil {
		t.Fatalf("expected public IP allowed, got %v", err)
	}

	allowLoop := StrictDialControl(true, true)
	if err := allowLoop("tcp", "[::1]:8080", nil); err != nil {
		t.Fatalf("expected IPv6 loopback allowed with allowLoopback=true, got %v", err)
	}
	if err := allowLoop("tcp", "10.0.0.1:8080", nil); !errors.Is(err, ErrSSRFBlocked) {
		t.Fatalf("expected RFC1918 still blocked with allowLoopback=true, got %v", err)
	}
}

func TestContainsCloudflareMarker(t *testing.T) {
	cases := []struct {
		body string
		want bool
	}{
		{"<html><title>Just a moment...</title></html>", true},
		{"<div class='CF-TURNSTILE'></div>", true},
		{"<script src='/cdn-cgi/challenge-platform/h/b/'></script>", true},
		{"Attention Required! | Cloudflare", true},
		{"cf-browser-verification", true},
		{"<html><body>Fragment Usernames</body></html>", false},
	}
	for _, tc := range cases {
		if got := ContainsCloudflareMarker(tc.body); got != tc.want {
			t.Errorf("ContainsCloudflareMarker(%q) = %v, want %v", tc.body, got, tc.want)
		}
	}
}

func TestNewStrictTLSConfigAndHeaders(t *testing.T) {
	cfg := NewStrictTLSConfig()
	if cfg.MinVersion != tls.VersionTLS12 || cfg.InsecureSkipVerify {
		t.Fatalf("unexpected TLS config: MinVersion=%x InsecureSkipVerify=%v", cfg.MinVersion, cfg.InsecureSkipVerify)
	}

	req := httptest.NewRequest(http.MethodGet, "https://example.com", nil)
	SetBrowserHeaders(req)
	if req.Header.Get("User-Agent") != DefaultUserAgent {
		t.Fatalf("unexpected User-Agent: %q", req.Header.Get("User-Agent"))
	}
	if req.Header.Get("Accept-Language") != DefaultAcceptLanguage {
		t.Fatalf("unexpected Accept-Language: %q", req.Header.Get("Accept-Language"))
	}
	if req.Header.Get("Accept") == "" {
		t.Fatalf("expected Accept header to be set")
	}
}

func TestNoRedirectClient(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/start" {
			http.Redirect(w, r, "/target", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	base := srv.Client()
	noRedir := NoRedirectClient(base)
	if noRedir.Transport != base.Transport {
		t.Fatalf("expected NoRedirectClient to share Transport")
	}
	resp, err := noRedir.Get(srv.URL + "/start")
	if err != nil {
		t.Fatalf("GET /start: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("expected 302 without following redirect, got %d", resp.StatusCode)
	}
	if base.CheckRedirect != nil {
		t.Fatalf("expected base client CheckRedirect to remain unmodified")
	}
}
