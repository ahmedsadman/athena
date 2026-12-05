package audit

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"athena/internal/store"
)

func newTestLogger(t *testing.T) (*Logger, *store.Store) {
	t.Helper()
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return NewLogger(st), st
}

func TestLogAndListNewestFirst(t *testing.T) {
	l, _ := newTestLogger(t)
	ctx := context.Background()
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for i, ev := range []string{LoginSucceeded, SecretRevealed, TokenRejected} {
		l.now = func() time.Time { return base.Add(time.Duration(i) * time.Minute) }
		e := Entry{ActorType: ActorAdmin, Event: ev, Project: "p", Detail: "d", IP: "1.2.3.4", UserAgent: "ua",
			Meta: map[string]any{"reason": "x"}}
		if err := l.Log(ctx, nil, e); err != nil {
			t.Fatal(err)
		}
	}
	recs, total, err := l.List(ctx, Filter{})
	if err != nil {
		t.Fatal(err)
	}
	if total != 3 || len(recs) != 3 {
		t.Fatalf("total=%d len=%d", total, len(recs))
	}
	if recs[0].Event != TokenRejected || recs[2].Event != LoginSucceeded {
		t.Fatalf("order: %v", recs)
	}
	r := recs[0]
	if !r.TS.Equal(base.Add(2*time.Minute)) || r.IP != "1.2.3.4" || r.UserAgent != "ua" || r.Meta["reason"] != "x" || r.ID == 0 {
		t.Fatalf("bad record %+v", r)
	}
}

func TestListFilterByProjectAndArea(t *testing.T) {
	l, _ := newTestLogger(t)
	ctx := context.Background()
	for _, e := range []Entry{
		{ActorType: ActorAdmin, Event: SecretCreated, Project: "a"},
		{ActorType: ActorAdmin, Event: EnvImported, Project: "a"},
		{ActorType: ActorAdmin, Event: SecretRevealed, Project: "b"},
		{ActorType: ActorAdmin, Event: LoginSucceeded},
		{ActorType: ActorAdmin, Event: ProjectCreated, Project: "a"},
	} {
		if err := l.Log(ctx, nil, e); err != nil {
			t.Fatal(err)
		}
	}
	recs, total, err := l.List(ctx, Filter{Area: "secrets"})
	if err != nil || total != 3 || len(recs) != 3 {
		t.Fatalf("area: %v %d %d", err, total, len(recs))
	}
	recs, total, _ = l.List(ctx, Filter{Area: "secrets", Project: "a"})
	if total != 2 || len(recs) != 2 {
		t.Fatalf("both: %d", total)
	}
	_, total, _ = l.List(ctx, Filter{Project: "a"})
	if total != 3 {
		t.Fatalf("project: %d", total)
	}
	if _, _, err := l.List(ctx, Filter{Area: "bogus"}); err == nil {
		t.Fatal("expected error for unknown area")
	}
	ps, err := l.Projects(ctx)
	if err != nil || len(ps) != 2 || ps[0] != "a" || ps[1] != "b" {
		t.Fatalf("projects %v %v", ps, err)
	}
}

func TestListPagination(t *testing.T) {
	l, _ := newTestLogger(t)
	ctx := context.Background()
	for i := 0; i < 120; i++ {
		if err := l.Log(ctx, nil, Entry{ActorType: ActorCLI, Event: ServerStarted}); err != nil {
			t.Fatal(err)
		}
	}
	recs, total, err := l.List(ctx, Filter{Limit: 50, Offset: 100})
	if err != nil || total != 120 || len(recs) != 20 {
		t.Fatalf("%v total=%d len=%d", err, total, len(recs))
	}
}

func TestPurgeOlderThan(t *testing.T) {
	l, _ := newTestLogger(t)
	ctx := context.Background()
	now := time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC)
	l.now = func() time.Time { return now.Add(-400 * 24 * time.Hour) }
	l.Log(ctx, nil, Entry{ActorType: ActorCLI, Event: ServerStarted})
	l.now = func() time.Time { return now.Add(-10 * 24 * time.Hour) }
	l.Log(ctx, nil, Entry{ActorType: ActorCLI, Event: ServerStarted})
	l.now = func() time.Time { return now }
	n, err := l.Purge(ctx, 365*24*time.Hour)
	if err != nil || n != 1 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	_, total, _ := l.List(ctx, Filter{})
	if total != 1 {
		t.Fatalf("total=%d", total)
	}
}

func TestLogRejectsUnknownEvent(t *testing.T) {
	l, _ := newTestLogger(t)
	if err := l.Log(context.Background(), nil, Entry{ActorType: ActorAdmin, Event: "nope.nope"}); err == nil {
		t.Fatal("expected error")
	}
	_, total, _ := l.List(context.Background(), Filter{})
	if total != 0 {
		t.Fatal("entry stored")
	}
}

func TestLogInsideTxRollsBack(t *testing.T) {
	l, st := newTestLogger(t)
	ctx := context.Background()
	boom := errors.New("boom")
	err := st.WithTx(ctx, func(tx *sql.Tx) error {
		if err := l.Log(ctx, tx, Entry{ActorType: ActorAdmin, Event: LoginSucceeded}); err != nil {
			return err
		}
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatalf("err=%v", err)
	}
	_, total, _ := l.List(ctx, Filter{})
	if total != 0 {
		t.Fatalf("total=%d", total)
	}
}

func TestEventsInExactlyOneArea(t *testing.T) {
	seen := map[string]string{}
	for area, evs := range Areas {
		for _, e := range evs {
			if prev, ok := seen[e]; ok {
				t.Fatalf("%s in %s and %s", e, prev, area)
			}
			seen[e] = area
		}
	}
	if len(Areas) != 6 || len(seen) != 36 {
		t.Fatalf("areas=%d events=%d", len(Areas), len(seen))
	}
}

func TestIsFailure(t *testing.T) {
	for _, e := range []string{LoginFailed, LoginLocked, TokenRejected, APIRateLimited, MasterKeyRotationFailed} {
		if !IsFailure(e) {
			t.Errorf("%s should be failure", e)
		}
	}
	for _, e := range []string{LoginSucceeded, SecretsRead, "", "zzz"} {
		if IsFailure(e) {
			t.Errorf("%s should not be failure", e)
		}
	}
}
