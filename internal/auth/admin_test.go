package auth

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"athena/internal/crypto"
	"athena/internal/store"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
)

const testPW = "correct horse battery"

type env struct {
	st    *store.Store
	admin *Admin
	sess  *Sessions
	clock *time.Time
}

func newEnv(t *testing.T) *env {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "athena.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	ring, err := crypto.NewEnvKeyring(crypto.GenerateMasterKey())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.EnsureActiveKey(ctx, st, ring); err != nil {
		t.Fatal(err)
	}
	clock := time.Unix(1_800_000_000, 0)
	a := NewAdmin(st, ring)
	a.now = func() time.Time { return clock }
	s := NewSessions(st, 30*time.Minute, 12*time.Hour)
	s.now = func() time.Time { return clock }
	return &env{st: st, admin: a, sess: s, clock: &clock}
}

func codeAt(t *testing.T, secret string, at time.Time) string {
	t.Helper()
	c, err := totp.GenerateCodeCustom(secret, at, totp.ValidateOpts{Period: 30, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// enableTOTP sets up a password and enrols TOTP, returning secret and codes.
func (e *env) enableTOTP(t *testing.T) (string, []string) {
	t.Helper()
	ctx := context.Background()
	if err := e.admin.SetPassword(ctx, testPW); err != nil {
		t.Fatal(err)
	}
	secret, _, err := GenerateTOTP()
	if err != nil {
		t.Fatal(err)
	}
	codes, err := e.admin.EnableTOTP(ctx, secret, codeAt(t, secret, *e.clock))
	if err != nil {
		t.Fatal(err)
	}
	return secret, codes
}

func mustSetPassword(t *testing.T, e *env, pw string) {
	t.Helper()
	if err := e.admin.SetPassword(context.Background(), pw); err != nil {
		t.Fatal(err)
	}
}

// wrongCode returns a 6-digit code matching none of the steps in the +-1 window.
func wrongCode(t *testing.T, secret string, now time.Time) string {
	t.Helper()
	valid := map[string]bool{}
	for d := -1; d <= 1; d++ {
		valid[codeAt(t, secret, now.Add(time.Duration(d)*30*time.Second))] = true
	}
	for i := 0; i < 1000000; i++ {
		c := fmt.Sprintf("%06d", i)
		if !valid[c] {
			return c
		}
	}
	t.Fatal("no wrong code")
	return ""
}

func TestAuthenticateOverlongPassword(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	mustSetPassword(t, e, testPW)
	long := strings.Repeat("a", 4097)
	if _, err := e.admin.Authenticate(ctx, long, ""); err != ErrInvalidCredentials {
		t.Fatalf("err = %v", err)
	}
}

func TestEnableTOTPSentinels(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	mustSetPassword(t, e, testPW)
	if _, err := e.admin.RegenerateRecoveryCodes(ctx); !errors.Is(err, ErrTOTPNotEnabled) {
		t.Fatalf("regen: %v", err)
	}
	secret, _ := e.enableTOTP(t)
	*e.clock = e.clock.Add(time.Minute)
	if _, err := e.admin.EnableTOTP(ctx, secret, codeAt(t, secret, *e.clock)); !errors.Is(err, ErrTOTPAlreadyEnabled) {
		t.Fatalf("enable: %v", err)
	}
}

func TestNotSetUp(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	if ok, err := e.admin.IsSetUp(ctx); err != nil || ok {
		t.Fatalf("IsSetUp = %v %v", ok, err)
	}
	if _, err := e.admin.Authenticate(ctx, testPW, ""); !errors.Is(err, ErrNotSetUp) {
		t.Fatalf("err = %v", err)
	}
}

func TestSetPasswordAndAuthenticate(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	if err := e.admin.SetPassword(ctx, "short"); err == nil {
		t.Fatal("short password accepted")
	}
	if err := e.admin.SetPassword(ctx, testPW); err != nil {
		t.Fatal(err)
	}
	if ok, _ := e.admin.IsSetUp(ctx); !ok {
		t.Fatal("not set up")
	}
	res, err := e.admin.Authenticate(ctx, testPW, "")
	if err != nil || res.UsedRecoveryCode {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	if _, err := e.admin.Authenticate(ctx, "wrong password!!", ""); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("err = %v", err)
	}
}

func TestAuthenticateRehashesWeakHash(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	weak, _ := hashWithParams(testPW, 8192, 1, 1)
	if _, err := e.st.DB.Exec(`INSERT INTO admin(id,password_hash,password_changed_at) VALUES(1,?,0)`, weak); err != nil {
		t.Fatal(err)
	}
	if _, err := e.admin.Authenticate(ctx, testPW, ""); err != nil {
		t.Fatal(err)
	}
	var h string
	e.st.DB.QueryRow(`SELECT password_hash FROM admin`).Scan(&h)
	if h == weak {
		t.Fatal("hash not upgraded")
	}
	if _, rehash, err := VerifyPassword(h, testPW); err != nil || rehash {
		t.Fatalf("rehash=%v err=%v", rehash, err)
	}
}

func TestSetPasswordKillsAllSessions(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	mustSetPassword(t, e, testPW)
	for i := 0; i < 2; i++ {
		if _, _, err := e.sess.Create(ctx, "1.2.3.4", "ua"); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.admin.SetPassword(ctx, "another long password"); err != nil {
		t.Fatal(err)
	}
	if l, _ := e.sess.List(ctx); len(l) != 0 {
		t.Fatalf("sessions left: %d", len(l))
	}
}

func TestSetPasswordKeepsTOTP(t *testing.T) {
	e := newEnv(t)
	e.enableTOTP(t)
	ctx := context.Background()
	if err := e.admin.SetPassword(ctx, "another long password"); err != nil {
		t.Fatal(err)
	}
	if on, _ := e.admin.TOTPEnabled(ctx); !on {
		t.Fatal("TOTP dropped")
	}
}

func TestAuthenticateSameErrorForAllFailures(t *testing.T) {
	e := newEnv(t)
	secret, _ := e.enableTOTP(t)
	ctx := context.Background()
	*e.clock = e.clock.Add(time.Minute)
	good := codeAt(t, secret, *e.clock)
	for name, c := range map[string][2]string{
		"wrong pw":         {"wrong password!!", good},
		"wrong code":       {testPW, wrongCode(t, secret, *e.clock)},
		"empty code":       {testPW, ""},
		"junk recovery":    {testPW, "aaaaa-bbbbb"},
		"wrong pw no code": {"wrong password!!", ""},
	} {
		if _, err := e.admin.Authenticate(ctx, c[0], c[1]); err != ErrInvalidCredentials {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	if _, err := e.admin.Authenticate(ctx, testPW, good); err != nil {
		t.Fatalf("good: %v", err)
	}
}

func TestTOTPEnableFlowAndReplay(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	mustSetPassword(t, e, testPW)
	secret, _, err := GenerateTOTP()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.admin.EnableTOTP(ctx, secret, wrongCode(t, secret, *e.clock)); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("bad code: %v", err)
	}
	if on, _ := e.admin.TOTPEnabled(ctx); on {
		t.Fatal("enabled by bad code")
	}
	used := codeAt(t, secret, *e.clock)
	codes, err := e.admin.EnableTOTP(ctx, secret, used)
	if err != nil || len(codes) != 8 {
		t.Fatalf("codes=%d err=%v", len(codes), err)
	}
	if _, err := e.admin.Authenticate(ctx, testPW, used); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("replay accepted: %v", err)
	}
	*e.clock = e.clock.Add(30 * time.Second)
	next := codeAt(t, secret, *e.clock)
	if _, err := e.admin.Authenticate(ctx, testPW, next); err != nil {
		t.Fatalf("next step: %v", err)
	}
	if _, err := e.admin.Authenticate(ctx, testPW, next); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("replay of next accepted: %v", err)
	}
}

func TestRecoveryCodeSingleUse(t *testing.T) {
	e := newEnv(t)
	_, codes := e.enableTOTP(t)
	ctx := context.Background()
	res, err := e.admin.Authenticate(ctx, testPW, codes[0])
	if err != nil || !res.UsedRecoveryCode {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	if _, err := e.admin.Authenticate(ctx, testPW, codes[0]); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("reuse: %v", err)
	}
	if n, err := e.admin.RecoveryCodesLeft(ctx); err != nil || n != 7 {
		t.Fatalf("left = %d %v", n, err)
	}
	fresh, err := e.admin.RegenerateRecoveryCodes(ctx)
	if err != nil || len(fresh) != 8 {
		t.Fatalf("regen %d %v", len(fresh), err)
	}
	if n, _ := e.admin.RecoveryCodesLeft(ctx); n != 8 {
		t.Fatalf("left after regen = %d", n)
	}
	if _, err := e.admin.Authenticate(ctx, testPW, codes[1]); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("old code still works: %v", err)
	}
}

func TestTOTPSecretStoredEncrypted(t *testing.T) {
	e := newEnv(t)
	secret, _ := e.enableTOTP(t)
	var ct []byte
	if err := e.st.DB.QueryRow(`SELECT totp_secret_ct FROM admin`).Scan(&ct); err != nil {
		t.Fatal(err)
	}
	if len(ct) == 0 || bytes.Contains(ct, []byte(secret)) {
		t.Fatal("secret not encrypted")
	}
}

func TestDisableTOTPRequiresPasswordAndCode(t *testing.T) {
	e := newEnv(t)
	secret, _ := e.enableTOTP(t)
	ctx := context.Background()
	*e.clock = e.clock.Add(time.Minute)
	good := codeAt(t, secret, *e.clock)
	if err := e.admin.DisableTOTP(ctx, "wrong password!!", good); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("wrong pw: %v", err)
	}
	if err := e.admin.DisableTOTP(ctx, testPW, wrongCode(t, secret, *e.clock)); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("wrong code: %v", err)
	}
	if on, _ := e.admin.TOTPEnabled(ctx); !on {
		t.Fatal("disabled by failed attempts")
	}
	if err := e.admin.DisableTOTP(ctx, testPW, good); err != nil {
		t.Fatal(err)
	}
	if on, _ := e.admin.TOTPEnabled(ctx); on {
		t.Fatal("still enabled")
	}
	if n, _ := e.admin.RecoveryCodesLeft(ctx); n != 0 {
		t.Fatalf("recovery codes left = %d", n)
	}
	if _, err := e.admin.Authenticate(ctx, testPW, ""); err != nil {
		t.Fatalf("login without TOTP: %v", err)
	}
}

func TestForceDisableTOTP(t *testing.T) {
	e := newEnv(t)
	e.enableTOTP(t)
	ctx := context.Background()
	if err := e.admin.ForceDisableTOTP(ctx); err != nil {
		t.Fatal(err)
	}
	if on, _ := e.admin.TOTPEnabled(ctx); on {
		t.Fatal("still enabled")
	}
}

func TestChangePasswordKeepsCurrentSession(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	mustSetPassword(t, e, testPW)
	var hashes []string
	for i := 0; i < 3; i++ {
		_, s, err := e.sess.Create(ctx, "1.2.3.4", "ua")
		if err != nil {
			t.Fatal(err)
		}
		hashes = append(hashes, s.IDHash)
	}
	if err := e.admin.ChangePassword(ctx, "wrong password!!", "brand new password", hashes[1]); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("wrong current: %v", err)
	}
	if err := e.admin.ChangePassword(ctx, testPW, "brand new password", hashes[1]); err != nil {
		t.Fatal(err)
	}
	l, _ := e.sess.List(ctx)
	if len(l) != 1 || l[0].IDHash != hashes[1] {
		t.Fatalf("sessions = %+v", l)
	}
	if _, err := e.admin.Authenticate(ctx, "brand new password", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := e.admin.Authenticate(ctx, testPW, ""); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatal("old password still works")
	}
}
