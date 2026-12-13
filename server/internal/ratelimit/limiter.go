package ratelimit

import (
	"container/list"
	"net/netip"
	"sync"
	"time"
)

// NormalizeKey maps IPv4 addresses to /32 and IPv6 addresses to their /64 prefix
// so an attacker with a single IPv6 /64 allocation cannot trivially bypass per-IP rate limits.
func NormalizeKey(ip netip.Addr) netip.Addr {
	if !ip.IsValid() {
		return netip.Addr{}
	}
	ip = ip.Unmap()
	if ip.Is6() {
		return netip.PrefixFrom(ip, 64).Masked().Addr()
	}
	return ip
}

type bucket struct {
	key      netip.Addr
	tokens   float64
	lastRef  time.Time
	lastSeen time.Time
}

// IPLimiter is a bounded, LRU-backed per-IP (IPv6 /64) token bucket rate limiter.
// When at capacity, it evicts expired entries first and then the least-recently-seen entry in O(1),
// preventing an IP-spray attacker from evicting actively throttled buckets or stalling Accept().
type IPLimiter struct {
	mu          sync.Mutex
	ratePerSec  float64
	burst       float64
	maxEntries  int
	staleAfter  time.Duration
	buckets     map[netip.Addr]*list.Element
	lru         *list.List // front = least recently seen, back = most recently seen
	lastCleanup time.Time
}

// NewIPLimiter creates a per-IP limiter. ratePerMin is sustained events per minute per IP (/64 for IPv6).
func NewIPLimiter(ratePerMin float64, burst int, maxEntries int) *IPLimiter {
	if ratePerMin <= 0 {
		ratePerMin = 30
	}
	if burst <= 0 {
		burst = 10
	}
	if maxEntries <= 0 {
		maxEntries = 16384
	}
	return &IPLimiter{
		ratePerSec:  ratePerMin / 60.0,
		burst:       float64(burst),
		maxEntries:  maxEntries,
		staleAfter:  5 * time.Minute,
		buckets:     make(map[netip.Addr]*list.Element, 256),
		lru:         list.New(),
		lastCleanup: time.Now(),
	}
}

// Allow consumes one token for ip if available.
func (l *IPLimiter) Allow(ip netip.Addr, now time.Time) bool {
	key := NormalizeKey(ip)
	if !key.IsValid() {
		return false
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	if now.Sub(l.lastCleanup) >= time.Minute {
		l.evictStaleLocked(now)
	}

	elem, exists := l.buckets[key]
	if !exists {
		if len(l.buckets) >= l.maxEntries {
			l.evictStaleLocked(now)
			if len(l.buckets) >= l.maxEntries {
				// Evict the single least-recently-seen entry in O(1).
				if front := l.lru.Front(); front != nil {
					old := front.Value.(*bucket)
					delete(l.buckets, old.key)
					l.lru.Remove(front)
				}
			}
		}
		b := &bucket{
			key:      key,
			tokens:   l.burst - 1,
			lastRef:  now,
			lastSeen: now,
		}
		l.buckets[key] = l.lru.PushBack(b)
		return true
	}

	b := elem.Value.(*bucket)
	elapsed := now.Sub(b.lastRef).Seconds()
	if elapsed > 0 {
		b.tokens += elapsed * l.ratePerSec
		if b.tokens > l.burst {
			b.tokens = l.burst
		}
		b.lastRef = now
	}
	b.lastSeen = now
	l.lru.MoveToBack(elem)
	if b.tokens < 1.0 {
		return false
	}
	b.tokens -= 1.0
	return true
}

// Peek returns true if ip currently has at least one token available without consuming it.
// When denied (actively throttled), refreshes LRU recency so throttled IPs are not evicted first.
func (l *IPLimiter) Peek(ip netip.Addr, now time.Time) bool {
	key := NormalizeKey(ip)
	if !key.IsValid() {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	elem, exists := l.buckets[key]
	if !exists {
		return true
	}
	b := elem.Value.(*bucket)
	tokens := b.tokens
	if elapsed := now.Sub(b.lastRef).Seconds(); elapsed > 0 {
		tokens += elapsed * l.ratePerSec
		if tokens > l.burst {
			tokens = l.burst
		}
	}
	if tokens < 1.0 {
		b.lastSeen = now
		l.lru.MoveToBack(elem)
		return false
	}
	return true
}

func (l *IPLimiter) evictStaleLocked(now time.Time) {
	l.lastCleanup = now
	for {
		front := l.lru.Front()
		if front == nil {
			return
		}
		b := front.Value.(*bucket)
		if now.Sub(b.lastSeen) <= l.staleAfter {
			return
		}
		delete(l.buckets, b.key)
		l.lru.Remove(front)
	}
}

// ConnTracker enforces global and per-IP (IPv6 /64) active unauthenticated connection limits.
type ConnTracker struct {
	mu        sync.Mutex
	maxGlobal int
	maxPerIP  int
	total     int
	perIP     map[netip.Addr]int
}

func NewConnTracker(maxGlobal, maxPerIP int) *ConnTracker {
	if maxGlobal <= 0 {
		maxGlobal = 512
	}
	if maxPerIP <= 0 {
		maxPerIP = 16
	}
	return &ConnTracker{
		maxGlobal: maxGlobal,
		maxPerIP:  maxPerIP,
		perIP:     make(map[netip.Addr]int, 128),
	}
}

// Acquire attempts to reserve a connection slot for ip. Returns false if limits are exceeded.
func (c *ConnTracker) Acquire(ip netip.Addr) bool {
	key := NormalizeKey(ip)
	if !key.IsValid() {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.total >= c.maxGlobal || c.perIP[key] >= c.maxPerIP {
		return false
	}
	c.total++
	c.perIP[key]++
	return true
}

// Release frees a previously acquired slot for ip.
func (c *ConnTracker) Release(ip netip.Addr) {
	key := NormalizeKey(ip)
	if !key.IsValid() {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.total > 0 {
		c.total--
	}
	if n := c.perIP[key]; n <= 1 {
		delete(c.perIP, key)
	} else {
		c.perIP[key] = n - 1
	}
}

func (c *ConnTracker) ActiveCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.total
}
