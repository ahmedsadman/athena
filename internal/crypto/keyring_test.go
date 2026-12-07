package crypto

import (
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseKeyringAcceptsCRLFCommentsSpaces(t *testing.T) {
	k1, k2 := GenerateMasterKey(), GenerateMasterKey()
	keys, err := ParseKeyring("# athena keys\r\n  " + k1 + "  \r\n\r\n" + k2 + "\r\n")
	if err != nil || len(keys) != 2 {
		t.Fatalf("keys %d err %v", len(keys), err)
	}
}

func TestParseKeyringConcatenatedLine(t *testing.T) {
	k1, k2 := GenerateMasterKey(), GenerateMasterKey()
	_, err := ParseKeyring(k1 + k2 + "\n")
	if err == nil {
		t.Fatal("expected error")
	}
	msg := err.Error()
	if !strings.Contains(msg, "keyring line 1: not valid base64") || strings.Contains(msg, k1) || strings.Contains(msg, k2) {
		t.Fatalf("bad message %q", msg)
	}
}

func TestParseKeyringBadBase64(t *testing.T) {
	_, err := ParseKeyring("# c\n!!!notbase64\n")
	if err == nil || !strings.Contains(err.Error(), "keyring line 2: not valid base64") {
		t.Fatalf("got %v", err)
	}
}

func TestParseKeyringDuplicate(t *testing.T) {
	k := GenerateMasterKey()
	_, err := ParseKeyring(k + "\n" + k + "\n")
	if err == nil || err.Error() != "keyring line 2: duplicates line 1" {
		t.Fatalf("got %v", err)
	}
}

func TestParseKeyringEmpty(t *testing.T) {
	_, err := ParseKeyring("# only comment\n")
	if err == nil || err.Error() != "keyring contains no keys" {
		t.Fatalf("got %v", err)
	}
}

func TestParseKeyringEnv(t *testing.T) {
	keys, err := ParseKeyringEnv(GenerateMasterKey() + ", " + GenerateMasterKey())
	if err != nil || len(keys) != 2 {
		t.Fatalf("keys %d err %v", len(keys), err)
	}
	if _, err := NewEnvKeyring(""); err == nil {
		t.Fatal("expected error for empty env")
	}
}

func TestKeyringReloadKeepsOldOnError(t *testing.T) {
	p := filepath.Join(t.TempDir(), "keys")
	k := GenerateMasterKey()
	if err := os.WriteFile(p, []byte(k+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r, err := NewFileKeyring(p)
	if err != nil {
		t.Fatal(err)
	}
	fp := r.Keys()[0].Fingerprint()
	if err := os.WriteFile(p, []byte("garbage\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := r.Reload(); err == nil {
		t.Fatal("expected error")
	}
	if len(r.Keys()) != 1 {
		t.Fatalf("keys %d", len(r.Keys()))
	}
	if _, ok := r.ByFingerprint(fp); !ok {
		t.Fatal("fingerprint lookup failed")
	}
	if _, ok := r.ByFingerprint("nope"); ok {
		t.Fatal("unexpected hit")
	}
}

func TestKeyringReloadPicksUpAppendedKey(t *testing.T) {
	p := filepath.Join(t.TempDir(), "keys")
	k1, k2 := GenerateMasterKey(), GenerateMasterKey()
	if err := os.WriteFile(p, []byte(k1+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r, err := NewFileKeyring(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(k1+"\n"+k2+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := r.Reload(); err != nil {
		t.Fatal(err)
	}
	if len(r.Keys()) != 2 {
		t.Fatalf("keys %d", len(r.Keys()))
	}
}

func TestNewFileKeyringMissingFile(t *testing.T) {
	if _, err := NewFileKeyring(filepath.Join(t.TempDir(), "absent")); err == nil {
		t.Fatal("expected error")
	}
}

func TestParseKeyringWrongLength(t *testing.T) {
	line := base64.StdEncoding.EncodeToString(make([]byte, 16))
	_, err := ParseKeyring(line + "\n")
	if err == nil || err.Error() != "keyring line 1: key must be 32 bytes, got 16" {
		t.Fatalf("got %v", err)
	}
}

func TestKeyringReloadIfKeepsOldOnCheckFailure(t *testing.T) {
	p := filepath.Join(t.TempDir(), "keys")
	k1, k2 := GenerateMasterKey(), GenerateMasterKey()
	if err := os.WriteFile(p, []byte(k1+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r, err := NewFileKeyring(p)
	if err != nil {
		t.Fatal(err)
	}
	fp := r.Keys()[0].Fingerprint()
	if err := os.WriteFile(p, []byte(k2+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var seen int
	err = r.ReloadIf(func(keys []*MasterKey) error {
		seen = len(keys)
		for _, k := range keys {
			if k.Fingerprint() == fp {
				return nil
			}
		}
		return errors.New("active key missing")
	})
	if err == nil || err.Error() != "active key missing" || seen != 1 {
		t.Fatalf("err %v seen %d", err, seen)
	}
	if keys := r.Keys(); len(keys) != 1 || keys[0].Fingerprint() != fp {
		t.Fatal("old keys not kept")
	}
	// A passing check swaps as Reload does.
	if err := os.WriteFile(p, []byte(k1+"\n"+k2+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := r.ReloadIf(func([]*MasterKey) error { return nil }); err != nil || len(r.Keys()) != 2 {
		t.Fatalf("err %v keys %d", err, len(r.Keys()))
	}
}
