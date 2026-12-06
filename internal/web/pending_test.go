package web

import (
	"testing"
	"time"
)

func TestPendingStoreOwnerAndTTL(t *testing.T) {
	p := newPendingStore[string](10 * time.Minute)
	now := time.Now()
	p.now = func() time.Time { return now }

	id := p.Put("a", "v")
	if v, ok := p.Get("a", id); !ok || v != "v" {
		t.Fatalf("owner get: %q %v", v, ok)
	}
	if _, ok := p.Get("b", id); ok {
		t.Fatal("other owner can read")
	}
	p.Delete("b", id)
	if _, ok := p.Get("a", id); !ok {
		t.Fatal("foreign delete removed entry")
	}
	now = now.Add(11 * time.Minute)
	if _, ok := p.Get("a", id); ok {
		t.Fatal("expired entry readable")
	}

	var ids []string
	for i := 0; i < 6; i++ {
		now = now.Add(time.Second)
		ids = append(ids, p.Put("a", "x"))
	}
	if _, ok := p.Get("a", ids[0]); ok {
		t.Fatal("oldest not evicted")
	}
	for _, id := range ids[1:] {
		if _, ok := p.Get("a", id); !ok {
			t.Fatal("recent entry evicted")
		}
	}
	p.Delete("a", ids[1])
	if _, ok := p.Get("a", ids[1]); ok {
		t.Fatal("delete failed")
	}
}
