package web

import (
	"crypto/rand"
	"encoding/base64"
	"sync"
	"time"
)

const (
	pendingTTL      = 10 * time.Minute
	pendingMaxOwner = 5
)

type pendingItem[T any] struct {
	owner   string
	v       T
	created time.Time
}

// pendingStore keeps short-lived server-side state (a parsed import, a TOTP
// enrolment) in memory only, keyed by an unguessable id and bound to an owner
// (the session IDHash). Entries expire after ttl; each owner holds at most
// pendingMaxOwner, the oldest being evicted first.
type pendingStore[T any] struct {
	mu    sync.Mutex
	items map[string]pendingItem[T]
	ttl   time.Duration
	now   func() time.Time
}

func newPendingStore[T any](ttl time.Duration) *pendingStore[T] {
	return &pendingStore[T]{items: map[string]pendingItem[T]{}, ttl: ttl, now: time.Now}
}

// sweep drops expired entries. The caller holds p.mu.
func (p *pendingStore[T]) sweep() {
	now := p.now()
	for id, it := range p.items {
		if now.Sub(it.created) >= p.ttl {
			delete(p.items, id)
		}
	}
}

// Put stores v for owner and returns its id.
func (p *pendingStore[T]) Put(owner string, v T) string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic("web: crypto/rand failed: " + err.Error())
	}
	id := base64.RawURLEncoding.EncodeToString(b)

	p.mu.Lock()
	defer p.mu.Unlock()
	p.sweep()
	for {
		n, oldest := 0, ""
		for k, it := range p.items {
			if it.owner != owner {
				continue
			}
			n++
			if oldest == "" || it.created.Before(p.items[oldest].created) {
				oldest = k
			}
		}
		if n < pendingMaxOwner {
			break
		}
		delete(p.items, oldest)
	}
	p.items[id] = pendingItem[T]{owner: owner, v: v, created: p.now()}
	return id
}

// Get returns the value for id when it belongs to owner and has not expired.
func (p *pendingStore[T]) Get(owner, id string) (T, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	it, ok := p.items[id]
	if !ok || it.owner != owner || p.now().Sub(it.created) >= p.ttl {
		var zero T
		return zero, false
	}
	return it.v, true
}

// Delete removes id when it belongs to owner.
func (p *pendingStore[T]) Delete(owner, id string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if it, ok := p.items[id]; ok && it.owner == owner {
		delete(p.items, id)
	}
}
