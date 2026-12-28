package scanner

import (
	"net/http"
	"sync"
	"time"

	"github.com/k3bit/tg-username-checker/internal/fragment"
	"github.com/k3bit/tg-username-checker/internal/model"
	"github.com/k3bit/tg-username-checker/internal/proxies"
)

const maxCachedProxyClients = 128

type cachedClient struct {
	client   *http.Client
	peerSess *fragment.PeerSession
	lastUsed time.Time
}

type clientCache struct {
	mu      sync.Mutex
	factory proxies.ClientFactory
	timeout time.Duration
	maxSize int
	direct  *cachedClient
	byProxy map[string]*cachedClient
}

func newClientCache(factory proxies.ClientFactory, timeout time.Duration, maxSize int) *clientCache {
	return &clientCache{
		factory: factory,
		timeout: timeout,
		maxSize: maxSize,
		byProxy: make(map[string]*cachedClient),
	}
}

func (c *clientCache) get(proxyEntry *model.ProxyEntry) (*http.Client, *fragment.PeerSession, error) {
	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()

	if proxyEntry == nil {
		if c.direct != nil {
			c.direct.lastUsed = now
			return c.direct.client, c.direct.peerSess, nil
		}
		client, err := c.factory(nil, c.timeout)
		if err != nil {
			return nil, nil, err
		}
		c.direct = &cachedClient{client: client, peerSess: &fragment.PeerSession{}, lastUsed: now}
		return c.direct.client, c.direct.peerSess, nil
	}

	key := proxies.EntryKey(proxyEntry)
	if existing, ok := c.byProxy[key]; ok {
		existing.lastUsed = now
		return existing.client, existing.peerSess, nil
	}
	client, err := c.factory(proxyEntry, c.timeout)
	if err != nil {
		return nil, nil, err
	}
	if c.maxSize > 0 && len(c.byProxy) >= c.maxSize {
		c.evictOldestLocked()
	}
	cc := &cachedClient{client: client, peerSess: &fragment.PeerSession{}, lastUsed: now}
	c.byProxy[key] = cc
	return cc.client, cc.peerSess, nil
}

func (c *clientCache) evictOldestLocked() {
	var oldestKey string
	var oldestTime time.Time
	for k, cc := range c.byProxy {
		if oldestKey == "" || cc.lastUsed.Before(oldestTime) {
			oldestKey = k
			oldestTime = cc.lastUsed
		}
	}
	if oldestKey != "" {
		if cc := c.byProxy[oldestKey]; cc != nil && cc.client != nil {
			cc.client.CloseIdleConnections()
		}
		delete(c.byProxy, oldestKey)
	}
}

// evict removes a quarantined or failed proxy client and closes its idle sockets.
func (c *clientCache) evict(proxyKey string) {
	if c == nil || proxyKey == "" {
		return
	}
	c.mu.Lock()
	cc, ok := c.byProxy[proxyKey]
	if ok {
		delete(c.byProxy, proxyKey)
	}
	c.mu.Unlock()

	if ok && cc != nil && cc.client != nil {
		cc.client.CloseIdleConnections()
	}
}

func (c *clientCache) closeIdle() {
	if c == nil {
		return
	}
	c.mu.Lock()
	direct := c.direct
	entries := make([]*cachedClient, 0, len(c.byProxy))
	for _, cc := range c.byProxy {
		entries = append(entries, cc)
	}
	c.direct = nil
	c.byProxy = make(map[string]*cachedClient)
	c.mu.Unlock()

	if direct != nil && direct.client != nil {
		direct.client.CloseIdleConnections()
	}
	for _, cc := range entries {
		if cc != nil && cc.client != nil {
			cc.client.CloseIdleConnections()
		}
	}
}
