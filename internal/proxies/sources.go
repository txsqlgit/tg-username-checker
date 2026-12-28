package proxies

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/k3bit/tg-username-checker/internal/model"
	"github.com/k3bit/tg-username-checker/internal/netguard"
)

// ProxySource defines a curated public proxy list with its default protocol
// hint (for schemeless ip:port feeds) and selection priority tier (lower = first).
// StripTrailingTag strips trailing metadata suffixes such as ":Country" on
// feeds formatted as ip:port:Country without relaxing credential parsing globally.
type ProxySource struct {
	Name             string
	URL              string
	DefaultScheme    string
	Priority         int
	StripTrailingTag bool
}

// DefaultProxySources is the single source of truth for curated high-yield,
// anonymous/elite public proxy lists ordered by live dual-target survival rate
// against fragment.com/stars/buy and t.me.
var DefaultProxySources = []ProxySource{
	{
		Name:          "proxyscrape-v4-http-elite",
		URL:           "https://api.proxyscrape.com/v4/free-proxy-list/get?request=display_proxies&protocol=http&proxy_format=protocolipport&format=text&anonymity=elite&timeout=5000",
		DefaultScheme: "http",
		Priority:      1,
	},
	{
		Name:          "vpslab-http-elite",
		URL:           "https://raw.githubusercontent.com/VPSLabCloud/VPSLab-Free-Proxy-List/main/http_elite.txt",
		DefaultScheme: "http",
		Priority:      1,
	},
	{
		Name:          "proxmint-socks5",
		URL:           "https://raw.githubusercontent.com/proxmint/free-proxy-list/main/proxies/socks5.txt",
		DefaultScheme: "socks5",
		Priority:      1,
	},
	{
		Name:             "zloi-hideip-http",
		URL:              "https://raw.githubusercontent.com/zloi-user/hideip.me/main/http.txt",
		DefaultScheme:    "http",
		Priority:         1,
		StripTrailingTag: true,
	},
	{
		Name:          "proxmint-elite",
		URL:           "https://raw.githubusercontent.com/proxmint/free-proxy-list/main/proxies/elite.txt",
		DefaultScheme: "http",
		Priority:      1,
	},
	{
		Name:             "zloi-hideip-socks5",
		URL:              "https://raw.githubusercontent.com/zloi-user/hideip.me/main/socks5.txt",
		DefaultScheme:    "socks5",
		Priority:         1,
		StripTrailingTag: true,
	},
	{
		Name:          "monosans-socks5",
		URL:           "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/socks5.txt",
		DefaultScheme: "socks5",
		Priority:      1,
	},
	{
		Name:          "iplocate-http",
		URL:           "https://raw.githubusercontent.com/iplocate/free-proxy-list/main/protocols/http.txt",
		DefaultScheme: "http",
		Priority:      2,
	},
	{
		Name:          "vpslab-http-ssl",
		URL:           "https://raw.githubusercontent.com/VPSLabCloud/VPSLab-Free-Proxy-List/main/http_ssl.txt",
		DefaultScheme: "http",
		Priority:      2,
	},
	{
		Name:          "monosans-socks4",
		URL:           "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/socks4.txt",
		DefaultScheme: "socks4",
		Priority:      2,
	},
	{
		Name:          "monosans-http",
		URL:           "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/http.txt",
		DefaultScheme: "http",
		Priority:      2,
	},
	{
		Name:          "proxyscrape-v4-socks5",
		URL:           "https://api.proxyscrape.com/v4/free-proxy-list/get?request=display_proxies&protocol=socks5&proxy_format=protocolipport&format=text&timeout=5000",
		DefaultScheme: "socks5",
		Priority:      2,
	},
	{
		Name:          "proxifly-http",
		URL:           "https://cdn.jsdelivr.net/gh/proxifly/free-proxy-list@main/proxies/protocols/http/data.txt",
		DefaultScheme: "http",
		Priority:      3,
	},
}

// FetchGitHub downloads free proxy lists from urls (or DefaultProxySources when
// urls is empty), parses and deduplicates them concurrently, interleaves entries
// by source priority tier with cryptographic intra-source shuffling, and replaces
// the GitHub pool if at least one source succeeds.
func (m *Manager) FetchGitHub(ctx context.Context, urls []string) (fetched, rejected, duplicates int, err error) {
	if len(urls) == 0 {
		return m.FetchSources(ctx, DefaultProxySources)
	}
	sources := make([]ProxySource, 0, len(urls))
	for i, rawURL := range urls {
		trimmed := strings.TrimSpace(rawURL)
		if trimmed == "" {
			continue
		}
		sources = append(sources, ProxySource{
			Name:          fmt.Sprintf("custom-source-%d", i+1),
			URL:           trimmed,
			DefaultScheme: "http",
			Priority:      1,
		})
	}
	return m.FetchSources(ctx, sources)
}

// FetchSources concurrently downloads, validates, deduplicates, and interleaves
// proxies from the supplied sources, replacing the GitHub pool on partial or
// full success.
func (m *Manager) FetchSources(ctx context.Context, sources []ProxySource) (fetched, rejected, duplicates int, err error) {
	return m.fetchSourcesInternal(ctx, sources, false)
}

// FetchAndCheck downloads free proxy lists from urls (or DefaultProxySources
// when empty), atomically replaces and activates the GitHub pool, and
// optionally runs a health check using opts.
func (m *Manager) FetchAndCheck(
	ctx context.Context,
	urls []string,
	healthCheck bool,
	opts HealthCheckOptions,
) (fetched, rejected, duplicates int, stats model.ProxyStats, err error) {
	sources := DefaultProxySources
	if len(urls) > 0 {
		sources = urlsToSources(urls)
	}
	fetched, rejected, duplicates, err = m.fetchSourcesInternal(ctx, sources, true)
	if err != nil {
		return 0, 0, 0, model.ProxyStats{}, err
	}
	if healthCheck {
		if opts.TargetAlive <= 0 {
			opts.TargetAlive = DefaultTargetAlive
		}
		stats = m.Check(ctx, opts)
		return fetched, rejected, duplicates, stats, nil
	}
	stats = m.Stats()
	if opts.OnProgress != nil {
		opts.OnProgress(stats)
	}
	return fetched, rejected, duplicates, stats, nil
}

func urlsToSources(urls []string) []ProxySource {
	sources := make([]ProxySource, 0, len(urls))
	for i, rawURL := range urls {
		trimmed := strings.TrimSpace(rawURL)
		if trimmed == "" {
			continue
		}
		sources = append(sources, ProxySource{
			Name:          fmt.Sprintf("custom-source-%d", i+1),
			URL:           trimmed,
			DefaultScheme: "http",
			Priority:      1,
		})
	}
	return sources
}

func (m *Manager) fetchSourcesInternal(ctx context.Context, sources []ProxySource, activateMode bool) (fetched, rejected, duplicates int, err error) {
	if len(sources) == 0 {
		return 0, 0, 0, errors.New("no proxy sources configured")
	}

	m.mu.RLock()
	checking := m.checking
	fetchFactory := m.fetchClient
	m.mu.RUnlock()
	if checking {
		return 0, 0, 0, ErrHealthCheckInProgress
	}

	if fetchFactory == nil {
		fetchFactory = newStrictDirectClient
	}
	client := fetchFactory(defaultFetchTimeout)
	defer client.CloseIdleConnections()

	type fetchResult struct {
		src        ProxySource
		entries    []model.ProxyEntry
		rejected   int
		duplicates int
		err        error
	}

	results := make([]fetchResult, len(sources))
	var wg sync.WaitGroup
	for i, src := range sources {
		wg.Add(1)
		go func(idx int, s ProxySource) {
			defer wg.Done()
			if ctxErr := ctx.Err(); ctxErr != nil {
				results[idx] = fetchResult{src: s, err: ctxErr}
				return
			}
			body, fetchErr := fetchListBody(ctx, client, s.URL)
			if fetchErr != nil {
				results[idx] = fetchResult{src: s, err: fmt.Errorf("%s: %w", s.URL, fetchErr)}
				return
			}
			if s.StripTrailingTag {
				body = stripTrailingTags(body)
			}
			parsed, rej, dup := ParseListStrict(body, s.DefaultScheme)
			results[idx] = fetchResult{
				src:        s,
				entries:    parsed,
				rejected:   rej,
				duplicates: dup,
			}
		}(i, src)
	}
	wg.Wait()

	// Sort by priority tier before deduplication so duplicates always keep
	// the highest-priority source tier regardless of input ordering.
	sort.SliceStable(results, func(i, j int) bool {
		pi := results[i].src.Priority
		if pi <= 0 {
			pi = 1
		}
		pj := results[j].src.Priority
		if pj <= 0 {
			pj = 1
		}
		return pi < pj
	})

	var (
		succeeded int
		errs      []error
		tiers     = make(map[int][][]model.ProxyEntry)
		tierOrder []int
		seenTier  = make(map[int]struct{})
		seenKeys  = make(map[string]struct{})
	)

	for _, r := range results {
		if r.err != nil {
			errs = append(errs, r.err)
			continue
		}
		succeeded++
		rejected += r.rejected
		duplicates += r.duplicates

		unique := make([]model.ProxyEntry, 0, len(r.entries))
		for _, e := range r.entries {
			e.PublicFeed = true
			k := EntryKey(&e)
			if _, exists := seenKeys[k]; exists {
				duplicates++
				continue
			}
			seenKeys[k] = struct{}{}
			unique = append(unique, e)
		}
		if len(unique) == 0 {
			continue
		}
		shuffleEntries(unique)

		p := r.src.Priority
		if p <= 0 {
			p = 1
		}
		if _, ok := seenTier[p]; !ok {
			seenTier[p] = struct{}{}
			tierOrder = append(tierOrder, p)
		}
		tiers[p] = append(tiers[p], unique)
	}

	if succeeded == 0 {
		if len(errs) == 0 {
			return 0, 0, 0, errors.New("no proxy sources configured")
		}
		return 0, 0, 0, errors.Join(errs...)
	}

	entries := interleaveByPriority(tierOrder, tiers)

	m.mu.Lock()
	if m.checking {
		m.mu.Unlock()
		return 0, 0, 0, ErrHealthCheckInProgress
	}
	m.github = newProxyPool(entries)
	if activateMode {
		m.mode = model.ProxyModeGitHub
	}
	m.mu.Unlock()

	return len(entries), rejected, duplicates, nil
}

func interleaveByPriority(tierOrder []int, tiers map[int][][]model.ProxyEntry) []model.ProxyEntry {
	slices.Sort(tierOrder)

	total := 0
	for _, p := range tierOrder {
		for _, list := range tiers[p] {
			total += len(list)
		}
	}
	out := make([]model.ProxyEntry, 0, total)

	for _, p := range tierOrder {
		lists := tiers[p]
		maxLen := 0
		for _, l := range lists {
			if len(l) > maxLen {
				maxLen = len(l)
			}
		}
		for idx := 0; idx < maxLen; idx++ {
			for _, l := range lists {
				if idx < len(l) {
					out = append(out, l[idx])
				}
			}
		}
	}
	return out
}

func shuffleEntries(entries []model.ProxyEntry) {
	for i := len(entries) - 1; i > 0; i-- {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(i+1)))
		if err != nil {
			return
		}
		j := int(n.Int64())
		entries[i], entries[j] = entries[j], entries[i]
	}
}

func stripTrailingTags(raw string) string {
	lines := strings.Split(raw, "\n")
	for i, line := range lines {
		s := strings.TrimSpace(line)
		if s == "" || strings.HasPrefix(s, "#") || strings.Contains(s, "://") || strings.Contains(s, "@") {
			continue
		}
		if strings.Count(s, ":") == 2 && !strings.HasPrefix(s, "[") {
			parts := strings.SplitN(s, ":", 3)
			lines[i] = parts[0] + ":" + parts[1]
		}
	}
	return strings.Join(lines, "\n")
}

func fetchListBody(ctx context.Context, client *http.Client, listURL string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, listURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", netguard.DefaultUserAgent)

	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("unexpected HTTP status %d", resp.StatusCode)
	}

	data, err := io.ReadAll(io.LimitReader(resp.Body, maxFetchBodyBytes))
	if err != nil {
		return "", err
	}
	return string(data), nil
}
