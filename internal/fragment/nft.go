package fragment

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/k3bit/tg-username-checker/internal/netguard"
)

// DefaultNFTBaseURL is the public Fragment TON NFT metadata origin.
const DefaultNFTBaseURL = "https://nft.fragment.com"

const maxNFTBodyBytes = 64 << 10 // 64 KiB

type fragmentNFTMetadata struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Image       string `json:"image"`
}

// ParseFragmentNFTResponse classifies an HTTP response from
// https://nft.fragment.com/username/{username}.json into "MINTED", "ABSENT",
// "RATE_LIMITED", "BLOCKED", "ERROR", or "UNKNOWN".
func ParseFragmentNFTResponse(httpStatus int, body string, username string) (nftStatus, summary string) {
	if httpStatus == http.StatusNotFound {
		return "ABSENT", "не выпущен"
	}
	if st, sum, done := classifyHTTPStatus(httpStatus, body); done {
		return st, sum
	}
	normalizedUser := normalizeUsername(username)

	var meta fragmentNFTMetadata
	if err := json.Unmarshal([]byte(body), &meta); err != nil {
		snippet := compactSnippet(body, 120)
		if snippet == "" {
			return "UNKNOWN", "unrecognized nft.fragment.com response"
		}
		return "UNKNOWN", snippet
	}

	trimmedName := strings.TrimSpace(meta.Name)
	nameMatch := normalizedUser != "" && strings.EqualFold(trimmedName, "@"+normalizedUser)
	refMatch := strings.Contains(strings.ToLower(meta.Image+meta.Description), "nft.fragment.com")
	if trimmedName != "" {
		if nameMatch {
			return "MINTED", "коллекционный TON NFT"
		}
		return "UNKNOWN", "unrecognized nft.fragment.com JSON payload"
	}
	if refMatch {
		return "MINTED", "коллекционный TON NFT"
	}

	return "UNKNOWN", "unrecognized nft.fragment.com JSON payload"
}

// CheckFragmentNFT fetches {nftBaseURL}/username/{username}.json reusing the
// exact caller *http.Client (preserving its proxy, TCP kill-switch, remote DNS,
// and zero cookie jar).
func CheckFragmentNFT(ctx context.Context, client *http.Client, nftBaseURL, username string) (nftStatus, summary string, httpStatus int, err error) {
	if client == nil {
		return "", "", 0, errors.New("nil http client")
	}
	if nftBaseURL == "" {
		nftBaseURL = DefaultNFTBaseURL
	}
	nftBaseURL = strings.TrimRight(nftBaseURL, "/")

	normalizedUser := normalizeUsername(username)
	targetURL := nftBaseURL + "/username/" + url.PathEscape(normalizedUser) + ".json"

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return "", "", 0, errors.New(sanitizeError(err))
	}
	netguard.SetBrowserHeaders(req)
	req.Header.Set("Accept", "application/json, */*;q=0.8")

	resp, err := client.Do(req)
	if err != nil {
		return "", "", 0, errors.New(sanitizeError(err))
	}
	defer resp.Body.Close()

	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, maxNFTBodyBytes))
	if err != nil {
		return "", "", resp.StatusCode, fmt.Errorf("read body failed: %s", sanitizeError(err))
	}

	nftStatus, summary = ParseFragmentNFTResponse(resp.StatusCode, string(bodyBytes), normalizedUser)
	return nftStatus, summary, resp.StatusCode, nil
}
