package auth

import (
	"errors"
	"regexp"
	"strings"
	"testing"
	"time"

	"athena/internal/validate"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
)

func TestPasswordHashVerify(t *testing.T) {
	h1, err := HashPassword("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	h2, _ := HashPassword("correct horse battery")
	if h1 == h2 {
		t.Fatal("hashes of same password must differ")
	}
	ok, rehash, err := VerifyPassword(h1, "correct horse battery")
	if err != nil || !ok || rehash {
		t.Fatalf("right: ok=%v rehash=%v err=%v", ok, rehash, err)
	}
	ok, _, err = VerifyPassword(h1, "wrong password!!")
	if err != nil || ok {
		t.Fatalf("wrong: ok=%v err=%v", ok, err)
	}
	if _, _, err := VerifyPassword("garbage", "x"); err == nil {
		t.Fatal("malformed hash must error")
	}
}

func TestPasswordHashFormat(t *testing.T) {
	h, err := HashPassword("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h, "$argon2id$v=19$m=65536,t=3,p=2$") {
		t.Fatalf("bad format: %s", h)
	}
}

func TestNeedsRehash(t *testing.T) {
	h, err := hashWithParams("correct horse battery", 19456, 2, 2)
	if err != nil {
		t.Fatal(err)
	}
	ok, rehash, err := VerifyPassword(h, "correct horse battery")
	if err != nil || !ok || !rehash {
		t.Fatalf("ok=%v rehash=%v err=%v", ok, rehash, err)
	}
}

func TestValidatePasswordLength(t *testing.T) {
	cases := []struct {
		pw  string
		bad bool
	}{
		{strings.Repeat("a", 11), true},
		{strings.Repeat("a", 12), false},
		{strings.Repeat("a", 1025), true},
		{"ääääääääääää", false},
	}
	for _, c := range cases {
		err := ValidatePassword(c.pw)
		if (err != nil) != c.bad {
			t.Errorf("len %d: err=%v", len(c.pw), err)
		}
		if err != nil {
			var ve *validate.Error
			if !errors.As(err, &ve) || ve.Field != "password" {
				t.Errorf("want *validate.Error password, got %v", err)
			}
		}
	}
}

func testCode(t *testing.T, secret string, at time.Time) string {
	t.Helper()
	c, err := totp.GenerateCodeCustom(secret, at, totp.ValidateOpts{Period: 30, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func newSecret(t *testing.T) string {
	t.Helper()
	s, uri, err := GenerateTOTP()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(uri, "otpauth://totp/") || !strings.Contains(uri, "Athena") {
		t.Fatalf("bad uri %s", uri)
	}
	return s
}

func TestTOTPWindow(t *testing.T) {
	s := newSecret(t)
	now := time.Unix(1_700_000_010, 0)
	if _, ok := VerifyTOTP(s, testCode(t, s, now.Add(-30*time.Second)), now, 0); !ok {
		t.Error("now-30s should pass")
	}
	if _, ok := VerifyTOTP(s, testCode(t, s, now.Add(30*time.Second)), now, 0); !ok {
		t.Error("now+30s should pass")
	}
	if step, ok := VerifyTOTP(s, testCode(t, s, now), now, 0); !ok || step != now.Unix()/30 {
		t.Errorf("now: step=%d ok=%v", step, ok)
	}
	if _, ok := VerifyTOTP(s, testCode(t, s, now.Add(-90*time.Second)), now, 0); ok {
		t.Error("now-90s should fail")
	}
}

func TestTOTPReplay(t *testing.T) {
	s := newSecret(t)
	now := time.Unix(1_700_000_010, 0)
	code := testCode(t, s, now)
	step, ok := VerifyTOTP(s, code, now, 0)
	if !ok {
		t.Fatal("first should pass")
	}
	if _, ok := VerifyTOTP(s, code, now, step); ok {
		t.Fatal("replay must fail")
	}
}

func TestTOTPRejectsGarbage(t *testing.T) {
	s := newSecret(t)
	now := time.Unix(1_700_000_010, 0)
	for _, c := range []string{"12345", "abcdef", "", "1234567"} {
		if _, ok := VerifyTOTP(s, c, now, 0); ok {
			t.Errorf("%q accepted", c)
		}
	}
	code := testCode(t, s, now)
	if _, ok := VerifyTOTP(s, code[:3]+" "+code[3:], now, 0); !ok {
		t.Error("spaced code should be accepted")
	}
}

func TestTOTPQRCode(t *testing.T) {
	_, uri, _ := GenerateTOTP()
	png, err := TOTPQRCode(uri)
	if err != nil || len(png) < 8 || string(png[1:4]) != "PNG" {
		t.Fatalf("bad png err=%v", err)
	}
}

func TestRecoveryCodes(t *testing.T) {
	codes, err := GenerateRecoveryCodes()
	if err != nil {
		t.Fatal(err)
	}
	if len(codes) != 8 {
		t.Fatalf("got %d", len(codes))
	}
	re := regexp.MustCompile(`^[a-hj-km-np-z2-9]{5}-[a-hj-km-np-z2-9]{5}$`)
	seen := map[string]bool{}
	for _, c := range codes {
		if !re.MatchString(c) {
			t.Errorf("bad code %q", c)
		}
		seen[c] = true
	}
	if len(seen) != 8 {
		t.Error("codes not unique")
	}
	if HashRecoveryCode("ABCDE-FGHJK") != HashRecoveryCode("abcde fghjk") {
		t.Error("normalization mismatch")
	}
}
