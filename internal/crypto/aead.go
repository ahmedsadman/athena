// Package crypto holds Athena's envelope-encryption primitives.
package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
)

// ErrDecrypt is wrapped by every Open/Unwrap failure. It never carries plaintext.
var ErrDecrypt = errors.New("decryption failed")

// RandomBytes returns n bytes from crypto/rand. It panics if the system RNG fails.
func RandomBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic("crypto: system random source failed: " + err.Error())
	}
	return b
}

// RandomToken returns nBytes random bytes as unpadded base64url text.
func RandomToken(nBytes int) string {
	return base64.RawURLEncoding.EncodeToString(RandomBytes(nBytes))
}

// SHA256Hex returns the lower-case hex SHA-256 of s.
func SHA256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// NewDEK returns a fresh 256-bit data-encryption key.
func NewDEK() []byte { return RandomBytes(32) }

func valueAAD(envID int64, key string) []byte {
	return []byte(fmt.Sprintf("athena/secret/v1|env:%d|key:%s", envID, key))
}

func dekAAD(envID int64) []byte {
	return []byte(fmt.Sprintf("athena/dek/v1|env:%d", envID))
}

var totpAAD = []byte("athena/totp/v1")

func gcm(key []byte) (cipher.AEAD, error) {
	if len(key) != 32 {
		return nil, errors.New("key must be 32 bytes")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, errors.New("invalid key")
	}
	return cipher.NewGCM(block)
}

func seal(key, plaintext, aad []byte) (ct, nonce []byte, err error) {
	g, err := gcm(key)
	if err != nil {
		return nil, nil, err
	}
	nonce = RandomBytes(g.NonceSize())
	return g.Seal(nil, nonce, plaintext, aad), nonce, nil
}

func open(key, ct, nonce, aad []byte) ([]byte, error) {
	g, err := gcm(key)
	if err != nil {
		return nil, fmt.Errorf("invalid key: %w", ErrDecrypt)
	}
	if len(nonce) != g.NonceSize() {
		return nil, fmt.Errorf("invalid nonce: %w", ErrDecrypt)
	}
	pt, err := g.Open(nil, nonce, ct, aad)
	if err != nil {
		return nil, ErrDecrypt
	}
	return pt, nil
}

// SealValue encrypts a secret value under dek, bound to its environment and key name.
func SealValue(dek []byte, envID int64, key string, value []byte) (ct, nonce []byte, err error) {
	return seal(dek, value, valueAAD(envID, key))
}

// OpenValue reverses SealValue.
func OpenValue(dek []byte, envID int64, key string, ct, nonce []byte) ([]byte, error) {
	return open(dek, ct, nonce, valueAAD(envID, key))
}
