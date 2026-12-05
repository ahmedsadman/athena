// Package ratelimit provides in-memory failure limiters used by the login
// handler and the consumer API. All types are safe for concurrent use.
package ratelimit

import (
	"sort"
	"sync"
	"time"
)

// maxKeys caps the number of tracked keys in a FailureLimiter.
const maxKeys = 100000

type entry struct {
	fails       []time.Time // failures within the window, oldest first
	last        time.Time   // time of the newest recorded failure
	lockedUntil time.Time   // zero when not locked
}

// FailureLimiter locks a key for a fixed duration once it accumulates
// maxFailures failures within a sliding window.
type FailureLimiter struct {
	mu      sync.Mutex
	entries map[string]*entry
	max     int
	window  time.Duration
	lockout time.Duration
	now     func() time.Time

	nextSweep time.Time
}

// pruneInterval bounds how often the O(n) prune scan runs.
const pruneInterval = time.Second

// NewFailureLimiter creates a limiter. now may be nil to use time.Now.
func NewFailureLimiter(maxFailures int, window, lockout time.Duration, now func() time.Time) *FailureLimiter {
	if now == nil {
		now = time.Now
	}
	return &FailureLimiter{
		entries: make(map[string]*entry),
		max:     maxFailures,
		window:  window,
		lockout: lockout,
		now:     now,
	}
}

// Locked reports whether key is currently locked out.
func (l *FailureLimiter) Locked(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	e, ok := l.entries[key]
	return ok && l.now().Before(e.lockedUntil)
}

// Fail records a failure for key and returns true exactly when this failure
// triggers the lock. A failure on an already-locked key is ignored and does
// not extend the lock.
func (l *FailureLimiter) Fail(key string) (lockedNow bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	l.prune(now)

	e, ok := l.entries[key]
	if ok && now.Before(e.lockedUntil) {
		return false
	}
	if !ok {
		l.evictForInsert()
		e = &entry{}
		l.entries[key] = e
	}
	if !e.lockedUntil.IsZero() {
		// Previous lock has expired: start fresh.
		e.fails = e.fails[:0]
		e.lockedUntil = time.Time{}
	}
	cutoff := now.Add(-l.window)
	i := 0
	for i < len(e.fails) && !e.fails[i].After(cutoff) {
		i++
	}
	e.fails = append(e.fails[i:], now)
	e.last = now
	if len(e.fails) >= l.max {
		e.lockedUntil = now.Add(l.lockout)
		return true
	}
	return false
}

// Reset clears all state for key.
func (l *FailureLimiter) Reset(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.entries, key)
}

// prune (rate-limited to once per pruneInterval) drops entries whose newest failure is older than window+lockout.
// Caller must hold l.mu.
func (l *FailureLimiter) prune(now time.Time) {
	if now.Before(l.nextSweep) {
		return
	}
	l.nextSweep = now.Add(pruneInterval)
	cutoff := now.Add(-(l.window + l.lockout))
	for k, e := range l.entries {
		if e.last.Before(cutoff) {
			delete(l.entries, k)
		}
	}
}

// evictForInsert makes room for one new key by dropping the oldest entries
// (a tenth of the cap at a time, to amortise the sort). Caller must hold l.mu.
func (l *FailureLimiter) evictForInsert() {
	if len(l.entries) < maxKeys {
		return
	}
	type kv struct {
		k string
		t time.Time
	}
	all := make([]kv, 0, len(l.entries))
	for k, e := range l.entries {
		all = append(all, kv{k, e.last})
	}
	sort.Slice(all, func(i, j int) bool { return all[i].t.Before(all[j].t) })
	drop := len(all) - maxKeys + 1 + maxKeys/10
	for _, x := range all[:drop] {
		delete(l.entries, x.k)
	}
}

func (l *FailureLimiter) size() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.entries)
}

// GlobalThrottle computes a response delay from the total number of failures
// across all clients within a sliding window.
type GlobalThrottle struct {
	mu        sync.Mutex
	times     []time.Time
	threshold int
	window    time.Duration
	base      time.Duration
	max       time.Duration
	capacity  int
	now       func() time.Time
}

// NewGlobalThrottle creates a throttle. now may be nil to use time.Now.
func NewGlobalThrottle(threshold int, window, base, max time.Duration, now func() time.Time) *GlobalThrottle {
	if now == nil {
		now = time.Now
	}
	if threshold < 1 {
		threshold = 1
	}
	// Enough history to reach the maximum delay; beyond that more records
	// change nothing, so older ones can be dropped to bound memory.
	capacity := threshold * 2
	if base > 0 {
		capacity = threshold * (int(max/base) + 2)
	}
	return &GlobalThrottle{
		threshold: threshold,
		window:    window,
		base:      base,
		max:       max,
		capacity:  capacity,
		now:       now,
	}
}

// trim drops timestamps outside the window. Caller must hold g.mu.
func (g *GlobalThrottle) trim(now time.Time) {
	cutoff := now.Add(-g.window)
	i := 0
	for i < len(g.times) && !g.times[i].After(cutoff) {
		i++
	}
	g.times = g.times[i:]
}

// Fail records one failure.
func (g *GlobalThrottle) Fail() {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	g.trim(now)
	if len(g.times) >= g.capacity {
		g.times = g.times[len(g.times)-g.capacity+1:]
	}
	g.times = append(g.times, now)
}

// Delay returns how long a request should be delayed: zero while failures in
// the window are at or below the threshold, else min(base*(n/threshold), max).
func (g *GlobalThrottle) Delay() time.Duration {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.trim(g.now())
	n := len(g.times)
	if n <= g.threshold {
		return 0
	}
	d := g.base * time.Duration(n/g.threshold)
	if d > g.max {
		d = g.max
	}
	return d
}
