package fragment

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/net/proxy"

	"github.com/k3bit/tg-username-checker/internal/model"
)

// DefaultBaseURL is the live Fragment.com origin.
const DefaultBaseURL = "https://fragment.com"

const (
	defaultTimeout    = 15 * time.Second
	maxBodyBytes      = 2 << 20 // 2 MiB
	maxHealthBytes    = 512 << 10
	defaultUserAgent  = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
	defaultAcceptLang = "en-US,en;q=0.9"
)

var (
	reURLUserinfo       = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://)[^/\s@]+@`)
	errProxyKillSwitch  = errors.New("proxy kill-switch: blocked non-proxy dial")
	errProxySSRFBlocked = errors.New("proxy kill-switch: blocked disallowed target IP")

	prefixZeroNet   = netip.MustParsePrefix("0.0.0.0/8")
	prefixBroadcast = netip.MustParsePrefix("255.255.255.255/32")
	prefixCGNAT     = netip.MustParsePrefix("100.64.0.0/10")
	prefixNAT64     = netip.MustParsePrefix("64:ff9b::/96")
	addrAWSIPv6IMDS = netip.MustParseAddr("fd00:ec2::254")
)

func checkDialIPAllowed(ip netip.Addr, blockPrivate bool) error {
	if !ip.IsValid() {
		return errProxySSRFBlocked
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
		return errProxySSRFBlocked
	}
	if blockPrivate && ip.IsPrivate() {
		return errProxySSRFBlocked
	}
	return nil
}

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
			Control: func(_, address string, _ syscall.RawConn) error {
				host, _, err := net.SplitHostPort(address)
				if err != nil {
					return errProxySSRFBlocked
				}
				ip, err := netip.ParseAddr(strings.Trim(host, "[]"))
				if err != nil {
					return errProxySSRFBlocked
				}
				if allowLoopback && ip.Unmap().IsLoopback() {
					return nil
				}
				return checkDialIPAllowed(ip, blockPrivate)
			},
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
		Proxy: nil,
		TLSClientConfig: &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: false,
		},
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

// CheckUsername fetches {baseURL}/username/{username} with no cookies or auth
// headers and parses the Fragment.com response.
func CheckUsername(ctx context.Context, client *http.Client, baseURL, username string, isFourChar bool) model.CheckResult {
	return checkUsernameWithSession(ctx, client, nil, baseURL, username, isFourChar)
}

func checkUsernameWithSession(ctx context.Context, client *http.Client, peerSess *PeerSession, baseURL, username string, isFourChar bool) model.CheckResult {
	normalizedUser := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(username), "@"))
	res := model.CheckResult{
		Username:   normalizedUser,
		IsFourChar: isFourChar,
		CheckedAt:  time.Now().UTC().Format(time.RFC3339),
	}

	if baseURL == "" {
		baseURL = DefaultBaseURL
	}
	baseURL = strings.TrimRight(baseURL, "/")

	if client == nil {
		var err error
		client, err = NewHTTPClient(nil, defaultTimeout)
		if err != nil {
			res.Status = model.StatusError
			res.Details = sanitizeError(err)
			return res
		}
		defer client.CloseIdleConnections()
	}

	targetURL := baseURL + "/username/" + url.PathEscape(normalizedUser)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		res.Status = model.StatusError
		res.Details = sanitizeError(err)
		return res
	}
	setBrowserHeaders(req)

	start := time.Now()
	resp, err := client.Do(req)
	res.Stage1LatencyMS = time.Since(start).Milliseconds()
	res.LatencyMS = res.Stage1LatencyMS
	if err != nil {
		res.Status = model.StatusError
		res.Details = sanitizeError(err)
		return res
	}
	defer resp.Body.Close()

	res.HTTPStatus = resp.StatusCode
	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes))
	if err != nil {
		res.Status = model.StatusError
		res.Details = fmt.Sprintf("read body failed: %s", sanitizeError(err))
		return res
	}

	body := string(bodyBytes)
	finalURL := ""
	if resp.Request != nil && resp.Request.URL != nil {
		finalURL = resp.Request.URL.String()
	}

	status, details := ParseResponse(resp.StatusCode, finalURL, body, normalizedUser, isFourChar)
	res.Status = status
	res.Details = details

	// Opportunistically warm up the per-proxy anonymous CSRF session from
	// Stage 1's valid 200 response so Stage 5 can skip GET /stars/buy.
	if peerSess != nil && resp.StatusCode == http.StatusOK &&
		status != model.StatusBlocked && status != model.StatusRateLimited &&
		status != model.StatusError && status != model.StatusUnknown {
		if hash, ssid := extractPeerSessionFromResponse(resp, body); hash != "" && ssid != "" {
			peerSess.setIfEmpty(hash, ssid)
		}
	}

	return res
}

// CheckUsernameWithTme runs the fail-closed check against Fragment, t.me, and
// t.me/s/ (3-stage mode, NFT stage disabled) reusing the exact caller client.
func CheckUsernameWithTme(ctx context.Context, client *http.Client, fragmentBaseURL, tmeBaseURL, username string, isFourChar bool) model.CheckResult {
	return CheckUsernameDeep(ctx, client, fragmentBaseURL, tmeBaseURL, "", username, isFourChar)
}

// CheckUsernameDeep performs a strict fail-closed 4-stage availability check
// using the exact caller *http.Client (proxy + TCP kill-switch + remote DNS +
// zero cookies):
//  1. fragment.com/username/{u}
//  2. t.me/{u}
//  3. t.me/s/{u} (no-redirect)
//  4. nft.fragment.com/username/{u}.json
//
// Any network/rate-limit/block/unknown error in Stages 2-4 fails closed and
// never leaves the result as StatusAvailable.
func CheckUsernameDeep(ctx context.Context, client *http.Client, fragmentBaseURL, tmeBaseURL, nftBaseURL, username string, isFourChar bool) model.CheckResult {
	return CheckUsernameDeepWithPeer(ctx, client, nil, fragmentBaseURL, tmeBaseURL, nftBaseURL, "", username, isFourChar)
}

type branchKind uint8

const (
	branchPass branchKind = iota
	branchFail
	branchOccupied
)

type stageBranchResult struct {
	kind     branchKind
	status   model.Status
	details  string
	httpCode int
}

func runTmeBranch(ctx context.Context, client *http.Client, tmeBaseURL, username string) stageBranchResult {
	// Stage 2: t.me/{username}
	tmeStatus, summary, httpCode, err := CheckTmeUsername(ctx, client, tmeBaseURL, username)
	if err != nil {
		return stageBranchResult{
			kind:     branchFail,
			status:   model.StatusError,
			details:  fmt.Sprintf("Stage 2 (t.me): %s", sanitizeError(err)),
			httpCode: httpCode,
		}
	}
	switch tmeStatus {
	case "TAKEN":
		return stageBranchResult{
			kind:     branchOccupied,
			status:   model.StatusTaken,
			details:  fmt.Sprintf("Занят в Telegram (t.me: %s), на Fragment помечен Unavailable", summary),
			httpCode: httpCode,
		}
	case "EMPTY":
		// continue to Stage 3
	default:
		st, det := failClosedStage(2, "t.me", tmeStatus, summary)
		return stageBranchResult{
			kind:     branchFail,
			status:   st,
			details:  det,
			httpCode: httpCode,
		}
	}

	// Stage 3: t.me/s/{username} (no-redirect)
	chanStatus, chanSummary, httpCode, err := CheckTmeChannelPreview(ctx, client, tmeBaseURL, username)
	if err != nil {
		return stageBranchResult{
			kind:     branchFail,
			status:   model.StatusError,
			details:  fmt.Sprintf("Stage 3 (t.me/s/): %s", sanitizeError(err)),
			httpCode: httpCode,
		}
	}
	switch chanStatus {
	case "TAKEN":
		return stageBranchResult{
			kind:     branchOccupied,
			status:   model.StatusTaken,
			details:  "Занят в Telegram (публичный канал t.me/s/)",
			httpCode: httpCode,
		}
	case "EMPTY":
		return stageBranchResult{kind: branchPass}
	default:
		st, det := failClosedStage(3, "t.me/s/", chanStatus, chanSummary)
		return stageBranchResult{
			kind:     branchFail,
			status:   st,
			details:  det,
			httpCode: httpCode,
		}
	}
}

func runNFTBranch(ctx context.Context, client *http.Client, nftBaseURL, username string) stageBranchResult {
	// Stage 4: nft.fragment.com/username/{username}.json
	nftStatus, nftSummary, httpCode, err := CheckFragmentNFT(ctx, client, nftBaseURL, username)
	if err != nil {
		return stageBranchResult{
			kind:     branchFail,
			status:   model.StatusError,
			details:  fmt.Sprintf("Stage 4 (nft.fragment.com): %s", sanitizeError(err)),
			httpCode: httpCode,
		}
	}
	switch nftStatus {
	case "MINTED":
		return stageBranchResult{
			kind:     branchOccupied,
			status:   model.StatusSold,
			details:  "Коллекционный TON NFT на Fragment (подтверждено nft.fragment.com)",
			httpCode: httpCode,
		}
	case "ABSENT":
		return stageBranchResult{kind: branchPass}
	default:
		st, det := failClosedStage(4, "nft.fragment.com", nftStatus, nftSummary)
		return stageBranchResult{
			kind:     branchFail,
			status:   st,
			details:  det,
			httpCode: httpCode,
		}
	}
}

func failStatusPriority(st model.Status) int {
	switch st {
	case model.StatusRateLimited:
		return 4
	case model.StatusBlocked:
		return 3
	case model.StatusUnknown:
		return 2
	case model.StatusError:
		return 1
	default:
		return 0
	}
}

func applyBranchResult(res model.CheckResult, br stageBranchResult) model.CheckResult {
	if br.httpCode != 0 {
		res.HTTPStatus = br.httpCode
	}
	res.Status = br.status
	res.Details = br.details
	return res
}

// CheckUsernameDeepWithPeer performs a strict fail-closed up to 7-stage
// availability check using the exact caller *http.Client in fast fail-closed order:
//  1. fragment.com/username/{u} (populates Stage1LatencyMS + warms PeerSession)
//  2. Stage 5 searchStarsRecipient + Stage 6 getOwnersHistory(type=1) over the
//     already-open fragment.com keep-alive socket (skips t.me/nft handshakes on hit)
//  3. For survivors: (Stage 2 t.me -> Stage 3 t.me/s/) and (Stage 4 nft.fragment.com)
//     concurrently across distinct hosts with fail-closed merge
//  4. Stage 7 initOfferRequest(type=1) strictly last (5+-char survivors only)
//
// When peerSess is nil and peerBaseURL is set, an ephemeral PeerSession is used.
func CheckUsernameDeepWithPeer(
	ctx context.Context,
	client *http.Client,
	peerSess *PeerSession,
	fragmentBaseURL string,
	tmeBaseURL string,
	nftBaseURL string,
	peerBaseURL string,
	username string,
	isFourChar bool,
) model.CheckResult {
	if client == nil {
		return model.CheckResult{
			Username:   strings.ToLower(strings.TrimPrefix(strings.TrimSpace(username), "@")),
			Status:     model.StatusError,
			Details:    "nil http client",
			IsFourChar: isFourChar,
			CheckedAt:  time.Now().UTC().Format(time.RFC3339),
		}
	}

	if peerSess == nil && peerBaseURL != "" {
		peerSess = &PeerSession{}
	}

	res := checkUsernameWithSession(ctx, client, peerSess, fragmentBaseURL, username, isFourChar)
	if res.Status != model.StatusAvailable {
		return res
	}

	if tmeBaseURL == "" && nftBaseURL == "" && peerBaseURL == "" {
		return finalizeAvailable(res, "", isFourChar)
	}

	// Fast fail-closed: run read-only Stages 5 & 6 over the already-open
	// fragment.com keep-alive socket BEFORE paying t.me / nft.fragment.com TLS handshakes.
	if peerBaseURL != "" {
		// Stage 5: searchStarsRecipient
		stageStart := time.Now()
		peerStatus, peerSummary, httpCode, err := CheckFragmentPeer(ctx, client, peerSess, peerBaseURL, res.Username)
		res.LatencyMS += time.Since(stageStart).Milliseconds()
		if err != nil {
			if httpCode != 0 {
				res.HTTPStatus = httpCode
			}
			res.Status = model.StatusError
			res.Details = fmt.Sprintf("Stage 5 (Fragment Peer API): %s", sanitizeError(err))
			return res
		}
		switch peerStatus {
		case "TAKEN":
			if httpCode != 0 {
				res.HTTPStatus = httpCode
			}
			res.Status = model.StatusTaken
			res.Details = fmt.Sprintf("Занят в Telegram (Fragment Peer API: %s), на Fragment помечен Unavailable", peerSummary)
			return res
		case "EMPTY":
			// proceed to Stage 6
		default:
			if httpCode != 0 {
				res.HTTPStatus = httpCode
			}
			res.Status, res.Details = failClosedStage(5, "Fragment Peer API", peerStatus, peerSummary)
			return res
		}

		// Stage 6: getOwnersHistory(type=1) (pure read-only, all lengths)
		stageStart = time.Now()
		ownersStatus, ownersSummary, httpCode, err := CheckFragmentOwnersHistory(ctx, client, peerSess, peerBaseURL, res.Username)
		res.LatencyMS += time.Since(stageStart).Milliseconds()
		if err != nil {
			if httpCode != 0 {
				res.HTTPStatus = httpCode
			}
			res.Status = model.StatusError
			res.Details = fmt.Sprintf("Stage 6 (Fragment Owners History): %s", sanitizeError(err))
			return res
		}
		switch ownersStatus {
		case "SOLD":
			if httpCode != 0 {
				res.HTTPStatus = httpCode
			}
			res.Status = model.StatusSold
			res.Details = "История аукциона/NFT на Fragment (Stage 6: getOwnersHistory)"
			return res
		case "ORACLE_BLOCKED":
			if httpCode != 0 {
				res.HTTPStatus = httpCode
			}
			res.Status = model.StatusBlocked
			res.Details = oracleStage6BlockedDetails
			return res
		case "EMPTY":
			// proceed to Stage 2+3 / Stage 4
		default:
			if httpCode != 0 {
				res.HTTPStatus = httpCode
			}
			res.Status, res.Details = failClosedStage(6, "Fragment Owners History", ownersStatus, ownersSummary)
			return res
		}
	}

	// Run (Stage 2 t.me -> Stage 3 t.me/s/) and (Stage 4 nft.fragment.com)
	// concurrently when both distinct origins are configured.
	if tmeBaseURL != "" && nftBaseURL != "" {
		branchCtx, cancel := context.WithCancel(ctx)
		defer cancel()

		var nftRes stageBranchResult
		var wg sync.WaitGroup
		wg.Add(1)
		parStart := time.Now()
		go func() {
			defer wg.Done()
			nftRes = runNFTBranch(branchCtx, client, nftBaseURL, res.Username)
			if nftRes.kind == branchOccupied {
				cancel()
			}
		}()

		tmeRes := runTmeBranch(branchCtx, client, tmeBaseURL, res.Username)
		if tmeRes.kind == branchOccupied {
			cancel()
		}
		wg.Wait()
		res.LatencyMS += time.Since(parStart).Milliseconds()

		// Fail-closed merge precedence: TAKEN/SOLD > RATE_LIMITED > BLOCKED > UNKNOWN > ERROR > EMPTY/ABSENT.
		if tmeRes.kind == branchOccupied {
			return applyBranchResult(res, tmeRes)
		}
		if nftRes.kind == branchOccupied {
			return applyBranchResult(res, nftRes)
		}
		if tmeRes.kind == branchFail || nftRes.kind == branchFail {
			winner := tmeRes
			if tmeRes.kind != branchFail ||
				(nftRes.kind == branchFail && failStatusPriority(nftRes.status) > failStatusPriority(tmeRes.status)) {
				winner = nftRes
			}
			return applyBranchResult(res, winner)
		}
	} else if tmeBaseURL != "" {
		stageStart := time.Now()
		tmeRes := runTmeBranch(ctx, client, tmeBaseURL, res.Username)
		res.LatencyMS += time.Since(stageStart).Milliseconds()
		if tmeRes.kind != branchPass {
			return applyBranchResult(res, tmeRes)
		}
	} else if nftBaseURL != "" {
		stageStart := time.Now()
		nftRes := runNFTBranch(ctx, client, nftBaseURL, res.Username)
		res.LatencyMS += time.Since(stageStart).Milliseconds()
		if nftRes.kind != branchPass {
			return applyBranchResult(res, nftRes)
		}
	}

	// Stage 7: initOfferRequest(type=1) — strictly last and 5+-char survivors only
	// (all 4-char handles return "Username invalid" on Fragment offers).
	ranStage7 := false
	if peerBaseURL != "" && !isFourChar && len(res.Username) >= 5 {
		ranStage7 = true
		stageStart := time.Now()
		offerStatus, offerSummary, httpCode, err := CheckFragmentOfferOracle(ctx, client, peerSess, peerBaseURL, res.Username)
		res.LatencyMS += time.Since(stageStart).Milliseconds()
		if err != nil {
			if httpCode != 0 {
				res.HTTPStatus = httpCode
			}
			res.Status = model.StatusError
			res.Details = fmt.Sprintf("Stage 7 (Fragment Offer Check): %s", sanitizeError(err))
			return res
		}
		switch offerStatus {
		case "TAKEN":
			if httpCode != 0 {
				res.HTTPStatus = httpCode
			}
			res.Status = model.StatusTaken
			res.Details = fmt.Sprintf("Занят в Telegram (Fragment Offer Check: %s), на Fragment помечен Unavailable", offerSummary)
			return res
		case "ORACLE_BLOCKED":
			if httpCode != 0 {
				res.HTTPStatus = httpCode
			}
			res.Status = model.StatusBlocked
			res.Details = oracleStage7BlockedDetails
			return res
		case "EMPTY":
			// proceed to finalizeAvailable
		default:
			if httpCode != 0 {
				res.HTTPStatus = httpCode
			}
			res.Status, res.Details = failClosedStage(7, "Fragment Offer Check", offerStatus, offerSummary)
			return res
		}
	}

	return finalizeAvailable(res, buildAvailableDetails(tmeBaseURL != "", nftBaseURL != "", peerBaseURL != "", ranStage7), isFourChar)
}

func buildAvailableDetails(hasTme, hasNFT, hasPeer, hasOffer bool) string {
	switch {
	case hasTme && hasNFT && hasPeer && hasOffer:
		return "Проверено 7 этапов (Fragment • t.me • t.me/s/ • TON NFT • Peer API • Owners History • Offer Oracle) — кандидат свободен (скрытый кулдаун/приватный резерв проверяется в Telegram)"
	case hasTme && hasNFT && hasPeer:
		return "Проверено 6 этапов (Fragment • t.me • t.me/s/ • TON NFT • Peer API • Owners History) — кандидат свободен (скрытый резерв/кулдаун проверяется в Telegram)"
	case hasTme && hasNFT:
		return "Проверено 4 этапа (Fragment: не выставлен • t.me: пусто • t.me/s/: нет канала • TON NFT: не выпущен) — кандидат свободен (скрытый резерв/кулдаун проверяется в Telegram)"
	case hasTme && hasPeer:
		return "Проверено 5 этапов (Fragment • t.me • t.me/s/ • Peer API • Oracle) — кандидат свободен (скрытый резерв/кулдаун проверяется в Telegram)"
	case hasTme:
		return "Проверено 3 этапа (Fragment: не выставлен • t.me: пусто • t.me/s/: нет канала) — кандидат свободен (скрытый резерв/кулдаун проверяется в Telegram)"
	case hasNFT && hasPeer:
		return "Fragment: не выставлен • TON NFT: не выпущен • Peer/Oracle: свободно — кандидат свободен (скрытый резерв/кулдаун проверяется в Telegram)"
	case hasNFT:
		return "Fragment: не выставлен • TON NFT: не выпущен — кандидат свободен (скрытый резерв/кулдаун проверяется в Telegram)"
	case hasPeer:
		return "Fragment: не выставлен • Peer/Oracle: свободно — кандидат свободен (скрытый резерв/кулдаун проверяется в Telegram)"
	default:
		return ""
	}
}

func finalizeAvailable(res model.CheckResult, details string, isFourChar bool) model.CheckResult {
	if IsReservedTelegramUsername(res.Username) {
		res.Status = model.StatusBlocked
		res.Details = reservedTelegramDetails
		return res
	}
	if details != "" {
		res.Details = details
	}
	if isFourChar && !strings.Contains(res.Details, fourCharAuctionSuffix) {
		res.Details += fourCharAuctionSuffix
	}
	if !isFourChar && len(res.Username) >= 5 && strings.HasSuffix(res.Username, "bot") && !strings.Contains(res.Details, botOnlySuffix) {
		res.Details += botOnlySuffix
	}
	return res
}

func failClosedStage(stageNum int, stageName, stageStatus, summary string) (model.Status, string) {
	reason := summary
	if reason == "" {
		reason = stageStatus
	}
	details := fmt.Sprintf("Stage %d (%s): %s", stageNum, stageName, reason)
	switch stageStatus {
	case "RATE_LIMITED":
		return model.StatusRateLimited, details
	case "BLOCKED":
		return model.StatusBlocked, details
	case "ERROR":
		return model.StatusError, details
	default:
		return model.StatusUnknown, details
	}
}

// CheckProxyReachable verifies that client can fetch targetURL with HTTP 200
// and without triggering a Cloudflare challenge.
func CheckProxyReachable(ctx context.Context, client *http.Client, targetURL string) (latencyMS int64, ok bool, reason string) {
	if targetURL == "" {
		targetURL = DefaultBaseURL
	}
	if client == nil {
		return 0, false, "nil http client"
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return 0, false, sanitizeError(err)
	}
	setBrowserHeaders(req)

	start := time.Now()
	resp, err := client.Do(req)
	latencyMS = time.Since(start).Milliseconds()
	if err != nil {
		return latencyMS, false, sanitizeError(err)
	}
	defer resp.Body.Close()

	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, maxHealthBytes))
	if err != nil {
		return latencyMS, false, fmt.Sprintf("read body failed: %s", sanitizeError(err))
	}

	if resp.StatusCode != http.StatusOK {
		return latencyMS, false, fmt.Sprintf("HTTP %d", resp.StatusCode)
	}
	if containsCloudflareMarker(strings.ToLower(string(bodyBytes))) {
		return latencyMS, false, "Cloudflare challenge"
	}
	return latencyMS, true, "OK"
}

func setBrowserHeaders(req *http.Request) {
	req.Header.Set("User-Agent", defaultUserAgent)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	req.Header.Set("Accept-Language", defaultAcceptLang)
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
