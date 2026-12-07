package crypto

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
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
	for _, n := range []int{31, 33} {
		if _, err := NewMasterKey(make([]byte, n)); err == nil {
			t.Fatalf("len %d: expected error", n)
		}
	}
}

func kat(t *testing.T) (raw []byte, mkey *MasterKey) {
	t.Helper()
	raw = make([]byte, 32)
	for i := range raw {
		raw[i] = byte(i)
	}
	k, err := NewMasterKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	return raw, k
}

func handGCMOpen(t *testing.T, key, nonce, ct []byte, aad string) []byte {
	t.Helper()
	b, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	g, err := cipher.NewGCM(b)
	if err != nil {
		t.Fatal(err)
	}
	pt, err := g.Open(nil, nonce, ct, []byte(aad))
	if err != nil {
		t.Fatalf("hand-built open failed: %v", err)
	}
	return pt
}

func TestKnownAnswerFingerprint(t *testing.T) {
	raw, k := kat(t)
	fpKey, err := hkdf.Key(sha256.New, raw, nil, "athena/fingerprint/v1", 32)
	if err != nil {
		t.Fatal(err)
	}
	m := hmac.New(sha256.New, fpKey)
	m.Write([]byte("athena"))
	if want := hex.EncodeToString(m.Sum(nil)); k.Fingerprint() != want {
		t.Fatalf("fingerprint %s want %s", k.Fingerprint(), want)
	}
}

func TestKnownAnswerFormats(t *testing.T) {
	raw, k := kat(t)
	kek, err := hkdf.Key(sha256.New, raw, nil, "athena/kek/v1", 32)
	if err != nil {
		t.Fatal(err)
	}
	dek := NewDEK()

	ct, n, err := SealValue(dek, 7, "K", []byte("v"))
	if err != nil {
		t.Fatal(err)
	}
	if got := handGCMOpen(t, dek, n, ct, "athena/secret/v1|env:7|key:K"); string(got) != "v" {
		t.Fatalf("value %q", got)
	}

	ct, n, err = k.WrapDEK(7, dek)
	if err != nil {
		t.Fatal(err)
	}
	if got := handGCMOpen(t, kek, n, ct, "athena/dek/v1|env:7"); !bytes.Equal(got, dek) {
		t.Fatal("dek mismatch")
	}

	ct, n, err = k.SealTOTP([]byte("totp"))
	if err != nil {
		t.Fatal(err)
	}
	if got := handGCMOpen(t, kek, n, ct, "athena/totp/v1"); string(got) != "totp" {
		t.Fatalf("totp %q", got)
	}
}

func TestBadKeyLengths(t *testing.T) {
	if _, _, err := SealValue(make([]byte, 16), 1, "K", []byte("v")); err == nil {
		t.Fatal("16-byte key accepted by SealValue")
	}
	if _, err := OpenValue(make([]byte, 16), 1, "K", []byte("x"), make([]byte, 12)); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("got %v", err)
	}
	k := mk(t)
	if _, _, err := k.WrapDEK(1, make([]byte, 16)); err == nil {
		t.Fatal("16-byte dek wrapped")
	}
	// A 16-byte payload sealed under the KEK must not unwrap as a DEK.
	ct, n, _ := seal(k.kek, make([]byte, 16), dekAAD(1))
	if _, err := k.UnwrapDEK(1, ct, n); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("got %v", err)
	}
}

func TestRandomTokenAndSHA256Hex(t *testing.T) {
	for _, n := range []int{16, 32} {
		tok := RandomToken(n)
		raw, err := base64.RawURLEncoding.DecodeString(tok)
		if err != nil || len(raw) != n {
			t.Fatalf("RandomToken(%d) = %q (%d bytes, %v)", n, tok, len(raw), err)
		}
	}
	if a, b := RandomToken(32), RandomToken(32); a == b {
		t.Fatal("RandomToken repeated")
	}
	const want = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
	if got := SHA256Hex("abc"); got != want {
		t.Fatalf("SHA256Hex = %s", got)
	}
}
