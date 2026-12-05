package crypto

import (
	"bytes"
	"errors"
	"testing"
)

func TestValueRoundTrip(t *testing.T) {
	dek := NewDEK()
	if len(dek) != 32 {
		t.Fatalf("dek len %d", len(dek))
	}
	ct1, n1, err := SealValue(dek, 1, "K", []byte("secret"))
	if err != nil {
		t.Fatal(err)
	}
	ct2, _, _ := SealValue(dek, 1, "K", []byte("secret"))
	if bytes.Equal(ct1, ct2) {
		t.Fatal("two seals produced identical ciphertext")
	}
	got, err := OpenValue(dek, 1, "K", ct1, n1)
	if err != nil || string(got) != "secret" {
		t.Fatalf("got %q err %v", got, err)
	}
}

func TestValueBoundToEnvAndKey(t *testing.T) {
	dek := NewDEK()
	ct, n, _ := SealValue(dek, 1, "API_KEY", []byte("v"))
	if _, err := OpenValue(dek, 2, "API_KEY", ct, n); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("env: %v", err)
	}
	if _, err := OpenValue(dek, 1, "OTHER", ct, n); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("key: %v", err)
	}
	if _, err := OpenValue(NewDEK(), 1, "API_KEY", ct, n); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("dek: %v", err)
	}
	if _, err := OpenValue(dek, 1, "API_KEY", ct, []byte{1}); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("short nonce: %v", err)
	}
}

func mk(t *testing.T) *MasterKey {
	t.Helper()
	k, err := NewMasterKey(RandomBytes(32))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestDEKWrapBoundToEnv(t *testing.T) {
	k := mk(t)
	dek := NewDEK()
	ct, n, err := k.WrapDEK(1, dek)
	if err != nil {
		t.Fatal(err)
	}
	got, err := k.UnwrapDEK(1, ct, n)
	if err != nil || !bytes.Equal(got, dek) {
		t.Fatalf("roundtrip: %v", err)
	}
	if _, err := k.UnwrapDEK(2, ct, n); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("got %v", err)
	}
}

func TestWrongMasterKeyCannotUnwrap(t *testing.T) {
	a, b := mk(t), mk(t)
	ct, n, _ := a.WrapDEK(1, NewDEK())
	if _, err := b.UnwrapDEK(1, ct, n); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("got %v", err)
	}
}

func TestTOTPRoundTrip(t *testing.T) {
	k := mk(t)
	ct, n, err := k.SealTOTP([]byte("totp"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := k.OpenTOTP(ct, n)
	if err != nil || string(got) != "totp" {
		t.Fatalf("got %q %v", got, err)
	}
	if _, err := mk(t).OpenTOTP(ct, n); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("got %v", err)
	}
	// TOTP ciphertext must not open as a DEK wrap (distinct AAD).
	if _, err := k.UnwrapDEK(1, ct, n); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("cross-domain: %v", err)
	}
}

func TestFingerprintStableAndDistinct(t *testing.T) {
	raw := RandomBytes(32)
	a, _ := NewMasterKey(raw)
	b, _ := NewMasterKey(raw)
	c := mk(t)
	if a.Fingerprint() != b.Fingerprint() {
		t.Fatal("unstable")
	}
	if len(a.Fingerprint()) != 64 || a.Fingerprint() != lower(a.Fingerprint()) {
		t.Fatalf("bad fp %q", a.Fingerprint())
	}
	if a.Fingerprint() == c.Fingerprint() {
		t.Fatal("collision")
	}
	if len(a.ShortID()) != 8 || a.ShortID() != a.Fingerprint()[:8] {
		t.Fatal("bad short id")
	}
}

func lower(s string) string {
	return string(bytes.ToLower([]byte(s)))
}

func TestNewMasterKeyRejectsShort(t *testing.T) {
	if _, err := NewMasterKey(make([]byte, 31)); err == nil {
		t.Fatal("expected error")
	}
}
