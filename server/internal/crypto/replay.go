package crypto

import (
	"container/list"
	"sync"
	"time"
)

const defaultMaxPerPeer = 256

type replayKey struct {
	peer  Key
	nonce [NonceSize]byte
}

type replayEntry struct {
	key       replayKey
	expiresAt time.Time
}

type peerReplayBucket struct {
	items map[[NonceSize]byte]*list.Element
	order *list.List
}

// ReplayCache is a per-peer partitioned, TTL-expiring, FAIL-CLOSED replay cache.
// Unexpired entries are NEVER evicted to make room for new entries, preventing
// cross-peer replay cache exhaustion / session-kick attacks.
type ReplayCache struct {
	mu         sync.Mutex
	ttl        time.Duration
	maxGlobal  int
	maxPerPeer int
	total      int
	peers      map[Key]*peerReplayBucket
}

// NewReplayCache creates a per-peer partitioned replay cache with hard global and per-peer caps.
func NewReplayCache(ttl time.Duration, maxGlobal int) *ReplayCache {
	if ttl <= 0 {
		ttl = 130 * time.Second
	}
	if maxGlobal <= 0 {
		maxGlobal = 65536
	}
	maxPerPeer := defaultMaxPerPeer
	if maxGlobal < maxPerPeer {
		maxPerPeer = maxGlobal
	}
	return &ReplayCache{
		ttl:        ttl,
		maxGlobal:  maxGlobal,
		maxPerPeer: maxPerPeer,
		peers:      make(map[Key]*peerReplayBucket, 32),
	}
}

// CheckAndAdd returns true if (peer, nonce) has NOT been seen within TTL and records it.
// Returns false on replay OR if the peer's bucket or global cache is saturated with unexpired entries (fail-closed).
func (r *ReplayCache) CheckAndAdd(peer Key, nonce [NonceSize]byte, now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()

	b, exists := r.peers[peer]
	if exists {
		r.evictExpiredBucketLocked(b, now)
		if elem, seen := b.items[nonce]; seen {
			entry := elem.Value.(*replayEntry)
			if now.Before(entry.expiresAt) {
				return false
			}
			b.order.Remove(elem)
			delete(b.items, nonce)
			r.total--
		}
		if len(b.items) >= r.maxPerPeer {
			// Fail closed: do NOT evict unexpired entries for this peer.
			return false
		}
	}

	if r.total >= r.maxGlobal {
		// Reclaim expired entries across all peer buckets before failing closed.
		r.evictAllExpiredLocked(now)
		if r.total >= r.maxGlobal {
			return false
		}
		// evictAllExpiredLocked may have deleted peer's bucket if it became empty; refresh lookup.
		b, exists = r.peers[peer]
	}

	if !exists {
		b = &peerReplayBucket{
			items: make(map[[NonceSize]byte]*list.Element, 16),
			order: list.New(),
		}
		r.peers[peer] = b
	}

	entry := &replayEntry{
		key:       replayKey{peer: peer, nonce: nonce},
		expiresAt: now.Add(r.ttl),
	}
	elem := b.order.PushBack(entry)
	b.items[nonce] = elem
	r.total++
	return true
}

// Size returns the current number of cached entries across all peers.
func (r *ReplayCache) Size() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.total
}

func (r *ReplayCache) evictExpiredBucketLocked(b *peerReplayBucket, now time.Time) {
	for {
		front := b.order.Front()
		if front == nil {
			return
		}
		entry := front.Value.(*replayEntry)
		if now.Before(entry.expiresAt) {
			return
		}
		delete(b.items, entry.key.nonce)
		b.order.Remove(front)
		r.total--
	}
}

func (r *ReplayCache) evictAllExpiredLocked(now time.Time) {
	for peer, b := range r.peers {
		r.evictExpiredBucketLocked(b, now)
		if len(b.items) == 0 {
			delete(r.peers, peer)
		}
	}
}
