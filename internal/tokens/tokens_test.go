package tokens

import (
	"context"
	"errors"
	"net/netip"
	"path/filepath"
	"regexp"
	"testing"
	"time"

	"athena/internal/store"
	"athena/internal/validate"
)

var fmtRe = regexp.MustCompile(`^ath_[0-9A-Za-z]{43}$`)

var t0 = time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)

func newSvc(t *testing.T) (*Service, *store.Store, int64) {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "athena.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	res, err := st.DB.ExecContext(ctx, `INSERT INTO projects(name,created_at,updated_at) VALUES('p',1,1)`)
	if err != nil {
		t.Fatal(err)
	}
	pid, _ := res.LastInsertId()
	res, err = st.DB.ExecContext(ctx, `INSERT INTO environments(project_id,name,dek_ct,dek_nonce,created_at,updated_at) VALUES(?,?,x'00',x'00',1,1)`, pid, "prod")
	if err != nil {
		t.Fatal(err)
	}
	eid, _ := res.LastInsertId()
	s := NewService(st)
	s.now = func() time.Time { return t0 }
	return s, st, eid
}

func mk(t *testing.T, s *Service, env int64, name string, exp *time.Time, cidrs []netip.Prefix) (string, Token) {
	t.Helper()
	pt, tok, err := s.Create(context.Background(), CreateParams{Name: name, EnvironmentID: env, EnvLabel: "billing/prod", ExpiresAt: exp, AllowedCIDRs: cidrs})
	if err != nil {
		t.Fatal(err)
	}
	return pt, tok
}

func TestCreateAndAuthenticate(t *testing.T) {
	s, _, env := newSvc(t)
	pt, tok := mk(t, s, env, "ci", nil, nil)
	if !fmtRe.MatchString(pt) {
		t.Fatalf("bad format %q", pt)
	}
	ip := netip.MustParseAddr("1.2.3.4")
	got, reason, err := s.Authenticate(context.Background(), pt, ip)
	if err != nil || reason != "" {
		t.Fatalf("reason=%q err=%v", reason, err)
	}
	if got.ID != tok.ID || got.EnvironmentID == nil || *got.EnvironmentID != env {
		t.Fatalf("bad token %+v", got)
	}
	g, err := s.Get(context.Background(), tok.ID)
	if err != nil {
		t.Fatal(err)
	}
	if g.LastUsedIP != "1.2.3.4" || g.LastUsedAt == nil || !g.LastUsedAt.Equal(t0) {
		t.Fatalf("last used not set: %+v", g)
	}
}

func TestTokenStoredHashed(t *testing.T) {
	s, st, env := newSvc(t)
	pt, _ := mk(t, s, env, "ci", nil, nil)
	var hash, prefix string
	if err := st.DB.QueryRow(`SELECT token_hash, display_prefix FROM tokens`).Scan(&hash, &prefix); err != nil {
		t.Fatal(err)
	}
	if hash == pt || len(hash) != 64 || prefix != pt[:12] || DisplayPrefix(pt) != prefix {
		t.Fatalf("hash=%q prefix=%q", hash, prefix)
	}
}

func TestRejectReasons(t *testing.T) {
	s, _, env := newSvc(t)
	ctx := context.Background()
	ip := netip.MustParseAddr("1.2.3.4")
	rev, rt := mk(t, s, env, "rev", nil, nil)
	if err := s.Revoke(ctx, rt.ID, "leaked"); err != nil {
		t.Fatal(err)
	}
	past := t0.Add(-time.Hour)
	exp, _ := mk(t, s, env, "exp", &past, nil)
	cidr, _ := mk(t, s, env, "cidr", nil, []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")})
	live, _ := mk(t, s, env, "live", nil, nil)
	last := live[len(live)-1]
	repl := byte('0')
	if last == '0' {
		repl = '1'
	}
	unknown := live[:len(live)-1] + string(repl)
	bothPast := t0.Add(-time.Hour)
	revExp, ret := mk(t, s, env, "revexp", &bothPast, nil)
	if err := s.Revoke(ctx, ret.ID, "x"); err != nil {
		t.Fatal(err)
	}
	expIP, _ := mk(t, s, env, "expip", &bothPast, []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")})
	orphan, ot := mk(t, s, env, "orphan", nil, nil)
	if _, err := s.st.DB.ExecContext(ctx, `UPDATE tokens SET environment_id = NULL WHERE id = ?`, ot.ID); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name, tok string
		ip        netip.Addr
		want      RejectReason
	}{
		{"garbage", "garbage", ip, ReasonUnknown},
		{"wellformed random", "ath_0123456789012345678901234567890123456789012", ip, ReasonUnknown},
		{"one char changed", unknown, ip, ReasonUnknown},
		{"revoked", rev, ip, ReasonRevoked},
		{"revoked and expired", revExp, ip, ReasonRevoked},
		{"expired and ip not allowed", expIP, ip, ReasonExpired},
		{"no environment", orphan, ip, ReasonRevoked},
		{"expired", exp, ip, ReasonExpired},
		{"ip", cidr, ip, ReasonIPNotAllowed},
		{"ip ok", cidr, netip.MustParseAddr("10.1.1.1"), ""},
		{"ip mapped ok", cidr, netip.MustParseAddr("::ffff:10.1.1.1"), ""},
	}
	for _, c := range cases {
		_, r, err := s.Authenticate(ctx, c.tok, c.ip)
		if err != nil || r != c.want {
			t.Errorf("%s: reason=%q err=%v want %q", c.name, r, err, c.want)
		}
	}
}

func TestExpiryBoundary(t *testing.T) {
	s, _, env := newSvc(t)
	ip := netip.MustParseAddr("1.2.3.4")
	e := t0
	pt, _ := mk(t, s, env, "a", &e, nil)
	if _, r, _ := s.Authenticate(context.Background(), pt, ip); r != ReasonExpired {
		t.Fatalf("got %q", r)
	}
	e2 := t0.Add(time.Second)
	pt2, _ := mk(t, s, env, "b", &e2, nil)
	if _, r, _ := s.Authenticate(context.Background(), pt2, ip); r != "" {
		t.Fatalf("got %q", r)
	}
}

func TestExpiryFromPreset(t *testing.T) {
	got, err := ExpiryFromPreset("90d", "", t0)
	if err != nil || !got.Equal(t0.Add(90*24*time.Hour)) {
		t.Fatalf("90d: %v %v", got, err)
	}
	got, _ = ExpiryFromPreset("30d", "", t0)
	if !got.Equal(t0.Add(30 * 24 * time.Hour)) {
		t.Fatal("30d")
	}
	got, _ = ExpiryFromPreset("1y", "", t0)
	if !got.Equal(t0.Add(365 * 24 * time.Hour)) {
		t.Fatal("1y")
	}
	got, err = ExpiryFromPreset("never", "", t0)
	if got != nil || err != nil {
		t.Fatal("never")
	}
	got, err = ExpiryFromPreset("custom", "2027-03-05", t0)
	if err != nil || !got.Equal(time.Date(2027, 3, 5, 23, 59, 59, 0, time.UTC)) {
		t.Fatalf("custom: %v %v", got, err)
	}
	for _, c := range [][2]string{{"custom", "2026-12-04"}, {"custom", "nope"}, {"custom", ""}, {"weekly", ""}, {"", ""}} {
		_, err := ExpiryFromPreset(c[0], c[1], t0)
		var ve *validate.Error
		if !errors.As(err, &ve) || ve.Field != "expires" {
			t.Errorf("%v: err=%v", c, err)
		}
	}
	// today's date at 23:59:59 is after now: allowed
	if _, err := ExpiryFromPreset("custom", "2026-12-05", t0); err != nil {
		t.Fatal(err)
	}
}

func TestDuplicateName(t *testing.T) {
	s, _, env := newSvc(t)
	mk(t, s, env, "ci", nil, nil)
	_, _, err := s.Create(context.Background(), CreateParams{Name: "ci", EnvironmentID: env})
	if !errors.Is(err, ErrConflict) {
		t.Fatalf("got %v", err)
	}
	_, _, err = s.Create(context.Background(), CreateParams{Name: "Bad Name", EnvironmentID: env})
	var ve *validate.Error
	if !errors.As(err, &ve) || ve.Field != "token" {
		t.Fatalf("got %v", err)
	}
}

func TestDeleteOnlyInactive(t *testing.T) {
	s, _, env := newSvc(t)
	ctx := context.Background()
	_, tok := mk(t, s, env, "ci", nil, nil)
	if err := s.Delete(ctx, tok.ID); !errors.Is(err, ErrStillActive) {
		t.Fatalf("got %v", err)
	}
	if n, _ := s.CountActiveForEnvironment(ctx, env); n != 1 {
		t.Fatalf("count %d", n)
	}
	if err := s.Revoke(ctx, tok.ID, "done"); err != nil {
		t.Fatal(err)
	}
	if n, _ := s.CountActiveForEnvironment(ctx, env); n != 0 {
		t.Fatalf("count %d", n)
	}
	if err := s.Delete(ctx, tok.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get(ctx, tok.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("got %v", err)
	}
	if err := s.Delete(ctx, tok.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("got %v", err)
	}
}

func TestStatus(t *testing.T) {
	d := func(n int) *time.Time { x := t0.Add(time.Duration(n) * 24 * time.Hour); return &x }
	rv := t0
	cases := []struct {
		tok  Token
		want Status
		days int
	}{
		{Token{}, StatusActive, 0},
		{Token{ExpiresAt: d(30)}, StatusActive, 30},
		{Token{ExpiresAt: d(6)}, StatusExpiring, 6},
		{Token{ExpiresAt: d(-1)}, StatusExpired, 0},
		{Token{ExpiresAt: d(6), RevokedAt: &rv}, StatusRevoked, 6},
	}
	for i, c := range cases {
		if got := c.tok.Status(t0); got != c.want {
			t.Errorf("%d: %q want %q", i, got, c.want)
		}
		if c.tok.ExpiresAt != nil {
			if got := c.tok.DaysLeft(t0); got != c.days {
				t.Errorf("%d: days %d want %d", i, got, c.days)
			}
		}
	}
}

func TestParseCIDRList(t *testing.T) {
	got, err := ParseCIDRList("203.0.113.5/24, 10.0.0.4 ::1\n::ffff:1.2.3.4")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"203.0.113.0/24", "10.0.0.4/32", "::1/128", "1.2.3.4/32"}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for i := range want {
		if got[i].String() != want[i] {
			t.Errorf("%d: %v want %s", i, got[i], want[i])
		}
	}
	var ve *validate.Error
	_, err = ParseCIDRList("1.2.3.4, nonsense")
	if !errors.As(err, &ve) || ve.Field != "allowed_ips" || !regexp.MustCompile("nonsense").MatchString(ve.Msg) {
		t.Fatalf("got %v", err)
	}
	if got, err := ParseCIDRList(""); got != nil || err != nil {
		t.Fatal("empty")
	}
}

func TestListNewestFirstAndCIDRRoundTrip(t *testing.T) {
	s, _, env := newSvc(t)
	mk(t, s, env, "a", nil, []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("2001:db8::/32")})
	s.now = func() time.Time { return t0.Add(time.Minute) }
	mk(t, s, env, "b", nil, nil)
	l, err := s.List(context.Background())
	if err != nil || len(l) != 2 || l[0].Name != "b" || len(l[1].AllowedCIDRs) != 2 {
		t.Fatalf("%+v %v", l, err)
	}
}
