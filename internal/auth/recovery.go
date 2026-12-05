package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"math/big"
	"strings"
)

const (
	recoveryAlphabet = "abcdefghjkmnpqrstuvwxyz23456789"
	recoveryCount    = 8
)

// GenerateRecoveryCodes returns 8 unique codes formatted "xxxxx-xxxxx".
func GenerateRecoveryCodes() ([]string, error) {
	max := big.NewInt(int64(len(recoveryAlphabet)))
	seen := make(map[string]bool, recoveryCount)
	codes := make([]string, 0, recoveryCount)
	for len(codes) < recoveryCount {
		var b strings.Builder
		for i := 0; i < 10; i++ {
			if i == 5 {
				b.WriteByte('-')
			}
			n, err := rand.Int(rand.Reader, max)
			if err != nil {
				return nil, err
			}
			b.WriteByte(recoveryAlphabet[n.Int64()])
		}
		if c := b.String(); !seen[c] {
			seen[c] = true
			codes = append(codes, c)
		}
	}
	return codes, nil
}

// HashRecoveryCode normalizes (lower-case, no '-' or spaces) and returns the SHA-256 hex.
func HashRecoveryCode(code string) string {
	code = strings.ToLower(code)
	code = strings.NewReplacer("-", "", " ", "").Replace(code)
	sum := sha256.Sum256([]byte(code))
	return hex.EncodeToString(sum[:])
}
