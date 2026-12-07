// Package auth holds pure authentication primitives: password hashing,
// TOTP and recovery codes.
package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"

	"athena/internal/validate"

	"golang.org/x/crypto/argon2"
)

const (
	argonMemory  = 65536
	argonTime    = 3
	argonThreads = 2
	argonKeyLen  = 32
	argonSaltLen = 16
)

// ValidatePassword enforces 12..1024 runes.
func ValidatePassword(pw string) error {
	n := utf8.RuneCountInString(pw)
	if n < 12 {
		return &validate.Error{Field: "password", Msg: "Use at least 12 characters."}
	}
	if n > 1024 {
		return &validate.Error{Field: "password", Msg: "Use at most 1024 characters."}
	}
	return nil
}

// HashPassword returns a PHC-formatted Argon2id hash with current parameters.
func HashPassword(pw string) (string, error) {
	return hashWithParams(pw, argonMemory, argonTime, argonThreads)
}

func hashWithParams(pw string, m, t uint32, p uint8) (string, error) {
	salt := make([]byte, argonSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key := argon2.IDKey([]byte(pw), salt, t, m, p, argonKeyLen)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, m, t, p,
		base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(key)), nil
}

// Caps on parameters read from a stored hash, so a corrupted or hostile row
// cannot make verification allocate unbounded memory or time.
const (
	maxArgonMemory = 1 << 20 // KiB
	maxArgonTime   = 16
)

// parseField parses "name=<uint>" strictly.
func parseField(s, name string, bits int) (uint64, bool) {
	k, v, found := strings.Cut(s, "=")
	if !found || k != name {
		return 0, false
	}
	n, err := strconv.ParseUint(v, 10, bits)
	return n, err == nil
}

var errBadHash = errors.New("auth: malformed password hash")

// VerifyPassword checks pw against an encoded hash using the parameters stored
// in it. needsRehash is true when those parameters are weaker than current.
func VerifyPassword(encoded, pw string) (ok, needsRehash bool, err error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" {
		return false, false, errBadHash
	}
	version, ok := parseField(parts[2], "v", 32)
	if !ok || version != argon2.Version {
		return false, false, errBadHash
	}
	params := strings.Split(parts[3], ",")
	if len(params) != 3 {
		return false, false, errBadHash
	}
	m64, okM := parseField(params[0], "m", 32)
	t64, okT := parseField(params[1], "t", 32)
	p64, okP := parseField(params[2], "p", 8)
	if !okM || !okT || !okP || m64 == 0 || t64 == 0 || p64 == 0 ||
		m64 > maxArgonMemory || t64 > maxArgonTime {
		return false, false, errBadHash
	}
	m, t, p := uint32(m64), uint32(t64), uint8(p64) //nolint:gosec // parseField bounds p to 8 bits and m,t to 32 bits
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(salt) < 8 || len(salt) > 64 {
		return false, false, errBadHash
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(want) < 16 || len(want) > 64 {
		return false, false, errBadHash
	}
	got := argon2.IDKey([]byte(pw), salt, t, m, p, uint32(len(want))) //nolint:gosec // len(want) is checked to be 16..64 above
	if subtle.ConstantTimeCompare(got, want) != 1 {
		return false, false, nil
	}
	needsRehash = m < argonMemory || t < argonTime || p < argonThreads || len(want) != argonKeyLen
	return true, needsRehash, nil
}
