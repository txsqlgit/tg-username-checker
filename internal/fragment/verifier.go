package fragment

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/k3bit/tg-username-checker/internal/model"
	"github.com/k3bit/tg-username-checker/internal/netguard"
)

// VerifierConfig configures origin URLs for a Verifier.
// Empty TmeBaseURL, NFTBaseURL, or PeerBaseURL disables those respective stages.
// Empty FragmentBaseURL defaults to DefaultBaseURL.
type VerifierConfig struct {
	FragmentBaseURL string
	TmeBaseURL      string
	NFTBaseURL      string
	PeerBaseURL     string
}

// Verifier encapsulates the fail-closed 7-stage accountless Telegram username
// verification pipeline behind a single narrow Check interface.
type Verifier struct {
	mu          sync.RWMutex
	fragmentURL string
	tmeURL      string
	nftURL      string
	peerURL     string
}

// NewVerifier creates a Verifier using cfg.
func NewVerifier(cfg VerifierConfig) *Verifier {
	fragURL := strings.TrimRight(strings.TrimSpace(cfg.FragmentBaseURL), "/")
	if fragURL == "" {
		fragURL = DefaultBaseURL
	}
	return &Verifier{
		fragmentURL: fragURL,
		tmeURL:      strings.TrimRight(strings.TrimSpace(cfg.TmeBaseURL), "/"),
		nftURL:      strings.TrimRight(strings.TrimSpace(cfg.NFTBaseURL), "/"),
		peerURL:     strings.TrimRight(strings.TrimSpace(cfg.PeerBaseURL), "/"),
	}
}

// NewDefaultVerifier returns a Verifier configured for all 7 live production stages.
func NewDefaultVerifier() *Verifier {
	return NewVerifier(VerifierConfig{
		FragmentBaseURL: DefaultBaseURL,
		TmeBaseURL:      DefaultTmeBaseURL,
		NFTBaseURL:      DefaultNFTBaseURL,
		PeerBaseURL:     DefaultBaseURL,
	})
}

// SetTmeBaseURL overrides the t.me base URL used for Stages 2-3 cross-verification.
// Passing an empty string disables Stages 2-3 checks.
func (v *Verifier) SetTmeBaseURL(raw string) {
	v.mu.Lock()
	v.tmeURL = strings.TrimRight(strings.TrimSpace(raw), "/")
	v.mu.Unlock()
}

func (v *Verifier) snapshotURLs() (fragURL, tmeURL, nftURL, peerURL string) {
	v.mu.RLock()
	fragURL = v.fragmentURL
	tmeURL = v.tmeURL
	nftURL = v.nftURL
	peerURL = v.peerURL
	v.mu.RUnlock()
	return fragURL, tmeURL, nftURL, peerURL
}

// Check runs the strict fail-closed up to 7-stage availability pipeline reusing
// the exact caller *http.Client (proxy + TCP kill-switch + remote DNS):
//  1. fragment.com/username/{u} (populates Stage1LatencyMS + warms PeerSession)
//  2. Stage 5 searchStarsRecipient + Stage 6 getOwnersHistory(type=1) over the
//     open fragment.com keep-alive socket (skips t.me/nft handshakes on hit)
//  3. For survivors: (Stage 2 t.me -> Stage 3 t.me/s/) and (Stage 4 nft.fragment.com)
//     concurrently across distinct hosts with fail-closed merge
//  4. Stage 7 initOfferRequest(type=1) strictly last (5+-char survivors only)
//
// When peerSess is nil and PeerBaseURL is configured, an ephemeral PeerSession is used.
func (v *Verifier) Check(
	ctx context.Context,
	client *http.Client,
	peerSess *PeerSession,
	username string,
	isFourChar bool,
) model.CheckResult {
	normalizedUser := normalizeUsername(username)
	if client == nil {
		return model.CheckResult{
			Username:   normalizedUser,
			Status:     model.StatusError,
			Details:    "nil http client",
			IsFourChar: isFourChar,
			CheckedAt:  time.Now().UTC().Format(time.RFC3339),
		}
	}

	fragURL, tmeURL, nftURL, peerURL := v.snapshotURLs()
	if peerSess == nil && peerURL != "" {
		peerSess = &PeerSession{}
	}

	res := checkUsernameWithSession(ctx, client, peerSess, fragURL, normalizedUser, isFourChar)
	if res.Status != model.StatusAvailable {
		return res
	}

	if tmeURL == "" && nftURL == "" && peerURL == "" {
		return finalizeAvailable(res, "", isFourChar)
	}

	// Fast fail-closed: run read-only Stages 5 & 6 over the already-open
	// fragment.com keep-alive socket BEFORE paying t.me / nft.fragment.com TLS handshakes.
	if peerURL != "" {
		var br stageBranchResult
		var elapsed int64

		br, elapsed = runPeerStage(ctx, client, peerSess, peerURL, res.Username)
		res.LatencyMS += elapsed
		if br.kind != branchPass {
			return applyBranchResult(res, br)
		}

		br, elapsed = runOwnersStage(ctx, client, peerSess, peerURL, res.Username)
		res.LatencyMS += elapsed
		if br.kind != branchPass {
			return applyBranchResult(res, br)
		}
	}

	// Run (Stage 2 t.me -> Stage 3 t.me/s/) and (Stage 4 nft.fragment.com)
	// concurrently when both distinct origins are configured.
	if tmeURL != "" && nftURL != "" {
		branchCtx, cancel := context.WithCancel(ctx)
		defer cancel()

		var nftRes stageBranchResult
		var wg sync.WaitGroup
		wg.Add(1)
		parStart := time.Now()
		go func() {
			defer wg.Done()
			nftRes = runNFTBranch(branchCtx, client, nftURL, res.Username)
			if nftRes.kind == branchOccupied {
				cancel()
			}
		}()

		tmeRes := runTmeBranch(branchCtx, client, tmeURL, res.Username)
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
	} else if tmeURL != "" {
		stageStart := time.Now()
		tmeRes := runTmeBranch(ctx, client, tmeURL, res.Username)
		res.LatencyMS += time.Since(stageStart).Milliseconds()
		if tmeRes.kind != branchPass {
			return applyBranchResult(res, tmeRes)
		}
	} else if nftURL != "" {
		stageStart := time.Now()
		nftRes := runNFTBranch(ctx, client, nftURL, res.Username)
		res.LatencyMS += time.Since(stageStart).Milliseconds()
		if nftRes.kind != branchPass {
			return applyBranchResult(res, nftRes)
		}
	}

	// Stage 7: initOfferRequest(type=1) — strictly last and 5+-char survivors only
	// (all 4-char handles return "Username invalid" on Fragment offers).
	ranStage7 := false
	if peerURL != "" && !isFourChar && len(res.Username) >= 5 {
		ranStage7 = true
		br, elapsed := runOfferStage(ctx, client, peerSess, peerURL, res.Username)
		res.LatencyMS += elapsed
		if br.kind != branchPass {
			return applyBranchResult(res, br)
		}
	}

	return finalizeAvailable(res, buildAvailableDetails(tmeURL != "", nftURL != "", peerURL != "", ranStage7), isFourChar)
}

// CheckUsername fetches {baseURL}/username/{username} with no cookies or auth
// headers and parses the Fragment.com response.
func CheckUsername(ctx context.Context, client *http.Client, baseURL, username string, isFourChar bool) model.CheckResult {
	return checkUsernameWithSession(ctx, client, nil, baseURL, username, isFourChar)
}

// CheckUsernameWithTme runs the fail-closed check against Fragment, t.me, and
// t.me/s/ (3-stage mode, NFT stage disabled) reusing the exact caller client.
func CheckUsernameWithTme(ctx context.Context, client *http.Client, fragmentBaseURL, tmeBaseURL, username string, isFourChar bool) model.CheckResult {
	return CheckUsernameDeep(ctx, client, fragmentBaseURL, tmeBaseURL, "", username, isFourChar)
}

// CheckUsernameDeep performs a strict fail-closed 4-stage availability check
// using the exact caller *http.Client.
func CheckUsernameDeep(ctx context.Context, client *http.Client, fragmentBaseURL, tmeBaseURL, nftBaseURL, username string, isFourChar bool) model.CheckResult {
	return CheckUsernameDeepWithPeer(ctx, client, nil, fragmentBaseURL, tmeBaseURL, nftBaseURL, "", username, isFourChar)
}

// CheckUsernameDeepWithPeer delegates to Verifier.Check.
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
	v := NewVerifier(VerifierConfig{
		FragmentBaseURL: fragmentBaseURL,
		TmeBaseURL:      tmeBaseURL,
		NFTBaseURL:      nftBaseURL,
		PeerBaseURL:     peerBaseURL,
	})
	return v.Check(ctx, client, peerSess, username, isFourChar)
}

type branchKind uint8

const (
	branchPass branchKind = iota
	branchFail
	branchOccupied
)

type stageBranchResult struct {
	kind         branchKind
	status       model.Status
	details      string
	httpCode     int
	nonRetryable bool
}

func checkUsernameWithSession(ctx context.Context, client *http.Client, peerSess *PeerSession, baseURL, username string, isFourChar bool) model.CheckResult {
	normalizedUser := normalizeUsername(username)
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
	netguard.SetBrowserHeaders(req)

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
	if status == model.StatusBlocked && IsFragmentBannedDetails(details) {
		res.NonRetryable = true
	}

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

func runPeerStage(ctx context.Context, client *http.Client, peerSess *PeerSession, peerURL, username string) (stageBranchResult, int64) {
	start := time.Now()
	peerStatus, peerSummary, httpCode, err := CheckFragmentPeer(ctx, client, peerSess, peerURL, username)
	elapsed := time.Since(start).Milliseconds()
	if err != nil {
		return stageBranchResult{
			kind:     branchFail,
			status:   model.StatusError,
			details:  fmt.Sprintf("Stage 5 (Fragment Peer API): %s", sanitizeError(err)),
			httpCode: httpCode,
		}, elapsed
	}
	switch peerStatus {
	case "TAKEN":
		return stageBranchResult{
			kind:     branchOccupied,
			status:   model.StatusTaken,
			details:  fmt.Sprintf("Занят в Telegram (Fragment Peer API: %s), на Fragment помечен Unavailable", peerSummary),
			httpCode: httpCode,
		}, elapsed
	case "EMPTY":
		return stageBranchResult{kind: branchPass}, elapsed
	default:
		st, det := failClosedStage(5, "Fragment Peer API", peerStatus, peerSummary)
		return stageBranchResult{kind: branchFail, status: st, details: det, httpCode: httpCode}, elapsed
	}
}

func runOwnersStage(ctx context.Context, client *http.Client, peerSess *PeerSession, peerURL, username string) (stageBranchResult, int64) {
	start := time.Now()
	ownersStatus, ownersSummary, httpCode, err := CheckFragmentOwnersHistory(ctx, client, peerSess, peerURL, username)
	elapsed := time.Since(start).Milliseconds()
	if err != nil {
		return stageBranchResult{
			kind:     branchFail,
			status:   model.StatusError,
			details:  fmt.Sprintf("Stage 6 (Fragment Owners History): %s", sanitizeError(err)),
			httpCode: httpCode,
		}, elapsed
	}
	switch ownersStatus {
	case "SOLD":
		return stageBranchResult{
			kind:     branchOccupied,
			status:   model.StatusSold,
			details:  "История аукциона/NFT на Fragment (Stage 6: getOwnersHistory)",
			httpCode: httpCode,
		}, elapsed
	case "ORACLE_BLOCKED":
		return stageBranchResult{
			kind:         branchOccupied,
			status:       model.StatusBlocked,
			details:      oracleStage6BlockedDetails,
			httpCode:     httpCode,
			nonRetryable: true,
		}, elapsed
	case "EMPTY":
		return stageBranchResult{kind: branchPass}, elapsed
	default:
		st, det := failClosedStage(6, "Fragment Owners History", ownersStatus, ownersSummary)
		return stageBranchResult{kind: branchFail, status: st, details: det, httpCode: httpCode}, elapsed
	}
}

func runOfferStage(ctx context.Context, client *http.Client, peerSess *PeerSession, peerURL, username string) (stageBranchResult, int64) {
	start := time.Now()
	offerStatus, offerSummary, httpCode, err := CheckFragmentOfferOracle(ctx, client, peerSess, peerURL, username)
	elapsed := time.Since(start).Milliseconds()
	if err != nil {
		return stageBranchResult{
			kind:     branchFail,
			status:   model.StatusError,
			details:  fmt.Sprintf("Stage 7 (Fragment Offer Check): %s", sanitizeError(err)),
			httpCode: httpCode,
		}, elapsed
	}
	switch offerStatus {
	case "TAKEN":
		return stageBranchResult{
			kind:     branchOccupied,
			status:   model.StatusTaken,
			details:  fmt.Sprintf("Занят в Telegram (Fragment Offer Check: %s), на Fragment помечен Unavailable", offerSummary),
			httpCode: httpCode,
		}, elapsed
	case "ORACLE_BLOCKED":
		return stageBranchResult{
			kind:         branchOccupied,
			status:       model.StatusBlocked,
			details:      oracleStage7BlockedDetails,
			httpCode:     httpCode,
			nonRetryable: true,
		}, elapsed
	case "EMPTY":
		return stageBranchResult{kind: branchPass}, elapsed
	default:
		st, det := failClosedStage(7, "Fragment Offer Check", offerStatus, offerSummary)
		return stageBranchResult{kind: branchFail, status: st, details: det, httpCode: httpCode}, elapsed
	}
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
	if br.nonRetryable {
		res.NonRetryable = true
	}
	return res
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
		res.NonRetryable = true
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
