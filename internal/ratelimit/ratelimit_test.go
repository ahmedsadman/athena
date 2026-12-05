package ratelimit

import (
	"fmt"
	"sync"
	"testing"
	"time"
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time          { return c.t }
func (c *clock) advance(d time.Duration) { c.t = c.t.Add(d) }

func newClock() *clock { return &clock{t: time.Unix(1_700_000_000, 0)} }

func TestFailureLimiterLocksAfterMax(t *testing.T) {
	c := newClock()
	l := NewFailureLimiter(5, 15*time.Minute, 15*time.Minute, c.now)
	for i := 0; i < 4; i++ {
		if l.Fail("k") {
			t.Fatalf("fail %d locked early", i+1)
		}
		if l.Locked("k") {
			t.Fatalf("locked after %d", i+1)
		}
	}
	if !l.Fail("k") {
		t.Fatal("5th fail should report lockedNow")
	}
	if !l.Locked("k") {
		t.Fatal("expected locked")
	}
	if l.Fail("k") {
		t.Fatal("fail on locked key must not report lockedNow")
	}
	c.advance(14 * time.Minute)
	if !l.Locked("k") {
		t.Fatal("lock must not be extended but still active at 14m")
	}
	c.advance(time.Minute + time.Second)
	if l.Locked("k") {
		t.Fatal("expected unlocked after lockout")
	}
}

func TestFailureLimiterWindowSlides(t *testing.T) {
	c := newClock()
	l := NewFailureLimiter(5, 15*time.Minute, 15*time.Minute, c.now)
	for i := 0; i < 4; i++ {
		l.Fail("k")
	}
	c.advance(16 * time.Minute)
	for i := 0; i < 4; i++ {
		l.Fail("k")
	}
	if l.Locked("k") {
		t.Fatal("old failures should have slid out of window")
	}
}

func TestFailureLimiterReset(t *testing.T) {
	c := newClock()
	l := NewFailureLimiter(2, time.Minute, time.Minute, c.now)
	l.Fail("k")
	l.Fail("k")
	if !l.Locked("k") {
		t.Fatal("expected locked")
	}
	l.Reset("k")
	if l.Locked("k") {
		t.Fatal("expected unlocked after reset")
	}
	if l.Fail("k") {
		t.Fatal("count should restart after reset")
	}
}

func TestFailureLimiterKeysIndependent(t *testing.T) {
	c := newClock()
	l := NewFailureLimiter(1, time.Minute, time.Minute, c.now)
	l.Fail("a")
	if l.Locked("b") {
		t.Fatal("b must not be locked")
	}
}

func TestFailureLimiterPrunesAndCaps(t *testing.T) {
	c := newClock()
	l := NewFailureLimiter(5, time.Minute, time.Minute, c.now)
	l.Fail("old")
	c.advance(3 * time.Minute)
	l.Fail("new")
	if n := l.size(); n != 1 {
		t.Fatalf("expected old pruned, size=%d", n)
	}
	for i := 0; i < maxKeys+10; i++ {
		l.Fail(fmt.Sprintf("k%d", i))
		c.advance(time.Millisecond)
	}
	if n := l.size(); n > maxKeys {
		t.Fatalf("size %d exceeds cap", n)
	}
}

func TestFailureLimiterConcurrent(t *testing.T) {
	l := NewFailureLimiter(5, time.Minute, time.Minute, time.Now)
	g := NewGlobalThrottle(2, time.Minute, time.Second, time.Minute, time.Now)
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			k := fmt.Sprintf("k%d", i%4)
			for j := 0; j < 100; j++ {
				l.Fail(k)
				l.Locked(k)
				g.Fail()
				g.Delay()
				if j%50 == 0 {
					l.Reset(k)
				}
			}
		}(i)
	}
	wg.Wait()
}

func TestGlobalThrottleDelay(t *testing.T) {
	c := newClock()
	g := NewGlobalThrottle(20, time.Minute, 2*time.Second, 10*time.Second, c.now)
	fail := func(n int) {
		for i := 0; i < n; i++ {
			g.Fail()
		}
	}
	fail(20)
	if d := g.Delay(); d != 0 {
		t.Fatalf("20 fails: %v", d)
	}
	fail(1)
	if d := g.Delay(); d != 2*time.Second {
		t.Fatalf("21 fails: %v", d)
	}
	fail(19)
	if d := g.Delay(); d != 4*time.Second {
		t.Fatalf("40 fails: %v", d)
	}
	fail(160)
	if d := g.Delay(); d != 10*time.Second {
		t.Fatalf("200 fails: %v", d)
	}
	c.advance(61 * time.Second)
	if d := g.Delay(); d != 0 {
		t.Fatalf("after window: %v", d)
	}
}
