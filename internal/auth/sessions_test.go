package auth

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestSessionIdleAndAbsoluteExpiry(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()

	cookie, _, err := e.sess.Create(ctx, "1.2.3.4", "ua")
	if err != nil {
		t.Fatal(err)
	}
	*e.clock = e.clock.Add(31 * time.Minute)
	if _, err := e.sess.Get(ctx, cookie); !errors.Is(err, ErrNoSession) {
		t.Fatalf("idle: %v", err)
	}
	if l, _ := e.sess.List(ctx); len(l) != 0 {
		t.Fatal("expired session not deleted")
	}

	cookie, _, err = e.sess.Create(ctx, "1.2.3.4", "ua")
	if err != nil {
		t.Fatal(err)
	}
	start := *e.clock
	for d := 10 * time.Minute; d <= 12*time.Hour; d += 10 * time.Minute {
		*e.clock = start.Add(d)
		if _, err := e.sess.Get(ctx, cookie); err != nil {
			t.Fatalf("at +%v: %v", d, err)
		}
	}
	*e.clock = start.Add(12*time.Hour + time.Minute)
	if _, err := e.sess.Get(ctx, cookie); !errors.Is(err, ErrNoSession) {
		t.Fatalf("absolute: %v", err)
	}
}

func TestSessionLastSeenThrottled(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	cookie, s0, err := e.sess.Create(ctx, "ip", "ua")
	if err != nil {
		t.Fatal(err)
	}
	*e.clock = e.clock.Add(30 * time.Second)
	s, err := e.sess.Get(ctx, cookie)
	if err != nil || !s.LastSeenAt.Equal(s0.LastSeenAt) {
		t.Fatalf("touched too early: %v %v", s.LastSeenAt, err)
	}
	*e.clock = e.clock.Add(31 * time.Second)
	s, _ = e.sess.Get(ctx, cookie)
	if !s.LastSeenAt.Equal(*e.clock) {
		t.Fatalf("not touched: %v", s.LastSeenAt)
	}
}

func TestSessionStoredHashed(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	cookie, sess, err := e.sess.Create(ctx, "1.2.3.4", "agent")
	if err != nil {
		t.Fatal(err)
	}
	var idh string
	if err := e.st.DB.QueryRow(`SELECT id_hash FROM sessions`).Scan(&idh); err != nil {
		t.Fatal(err)
	}
	if idh == cookie || idh != sess.IDHash || len(cookie) != 43 || sess.CSRFToken == "" || sess.CSRFToken == cookie {
		t.Fatalf("bad storage: %q %q", idh, cookie)
	}
	got, err := e.sess.Get(ctx, cookie)
	if err != nil || got.IDHash != idh || got.IP != "1.2.3.4" || got.UserAgent != "agent" {
		t.Fatalf("get: %+v %v", got, err)
	}
	if !got.ExpiresAt.Equal(got.CreatedAt.Add(12 * time.Hour)) {
		t.Fatal("bad expiry")
	}
	if _, err := e.sess.Get(ctx, idh); !errors.Is(err, ErrNoSession) {
		t.Fatalf("id hash accepted as cookie: %v", err)
	}
}

func TestSessionListDeletePurge(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	_, a, err := e.sess.Create(ctx, "a", "")
	if err != nil {
		t.Fatal(err)
	}
	*e.clock = e.clock.Add(time.Minute)
	_, b, err := e.sess.Create(ctx, "b", "")
	if err != nil {
		t.Fatal(err)
	}
	l, _ := e.sess.List(ctx)
	if len(l) != 2 || l[0].IDHash != b.IDHash {
		t.Fatalf("order: %+v", l)
	}
	if err := e.sess.Delete(ctx, a.IDHash); err != nil {
		t.Fatal(err)
	}
	if err := e.sess.DeleteAllExcept(ctx, "nothing"); err != nil {
		t.Fatal(err)
	}
	if l, _ := e.sess.List(ctx); len(l) != 0 {
		t.Fatal("DeleteAllExcept left rows")
	}
	if _, _, err := e.sess.Create(ctx, "c", ""); err != nil {
		t.Fatal(err)
	}
	*e.clock = e.clock.Add(13 * time.Hour)
	if n, err := e.sess.PurgeExpired(ctx); err != nil || n != 1 {
		t.Fatalf("purged %d %v", n, err)
	}
}
