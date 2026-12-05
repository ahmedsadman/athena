package crypto

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
)

// MasterKey is a 32-byte root key from which a KEK and a fingerprint key are derived.
type MasterKey struct {
	kek []byte
	fp  string
}

// NewMasterKey derives subkeys from raw, which must be exactly 32 bytes.
func NewMasterKey(raw []byte) (*MasterKey, error) {
	if len(raw) != 32 {
		return nil, fmt.Errorf("master key must be 32 bytes, got %d", len(raw))
	}
	kek, err := hkdf.Key(sha256.New, raw, nil, "athena/kek/v1", 32)
	if err != nil {
		return nil, fmt.Errorf("derive kek: %w", err)
	}
	fpKey, err := hkdf.Key(sha256.New, raw, nil, "athena/fingerprint/v1", 32)
	if err != nil {
		return nil, fmt.Errorf("derive fingerprint key: %w", err)
	}
	mac := hmac.New(sha256.New, fpKey)
	mac.Write([]byte("athena"))
	return &MasterKey{kek: kek, fp: hex.EncodeToString(mac.Sum(nil))}, nil
}

// GenerateMasterKey returns a new random master key, base64-encoded.
func GenerateMasterKey() string {
	return base64.StdEncoding.EncodeToString(RandomBytes(32))
}

// Fingerprint is 64 lowercase hex chars identifying the key without revealing it.
func (k *MasterKey) Fingerprint() string { return k.fp }

// ShortID is the first 8 chars of the fingerprint.
func (k *MasterKey) ShortID() string { return ShortIDOf(k.fp) }

// ShortIDOf returns the short ID (first 8 chars) of a fingerprint.
func ShortIDOf(fingerprint string) string {
	if len(fingerprint) > 8 {
		return fingerprint[:8]
	}
	return fingerprint
}

// WrapDEK encrypts a DEK under the KEK, bound to envID.
func (k *MasterKey) WrapDEK(envID int64, dek []byte) (ct, nonce []byte, err error) {
	if len(dek) != 32 {
		return nil, nil, errors.New("dek must be 32 bytes")
	}
	return seal(k.kek, dek, dekAAD(envID))
}

// UnwrapDEK reverses WrapDEK.
func (k *MasterKey) UnwrapDEK(envID int64, ct, nonce []byte) ([]byte, error) {
	dek, err := open(k.kek, ct, nonce, dekAAD(envID))
	if err != nil {
		return nil, err
	}
	if len(dek) != 32 {
		return nil, fmt.Errorf("unwrapped dek has wrong length: %w", ErrDecrypt)
	}
	return dek, nil
}

// SealTOTP encrypts a TOTP secret under the KEK.
func (k *MasterKey) SealTOTP(secret []byte) (ct, nonce []byte, err error) {
	return seal(k.kek, secret, totpAAD)
}

// OpenTOTP reverses SealTOTP.
func (k *MasterKey) OpenTOTP(ct, nonce []byte) ([]byte, error) {
	return open(k.kek, ct, nonce, totpAAD)
}
