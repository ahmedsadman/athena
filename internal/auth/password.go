// Package auth holds pure authentication primitives: password hashing,
// TOTP and recovery codes.
package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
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

var errBadHash = errors.New("auth: malformed password hash")

// VerifyPassword checks pw against an encoded hash using the parameters stored
// in it. needsRehash is true when those parameters are weaker than current.
func VerifyPassword(encoded, pw string) (ok, needsRehash bool, err error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" {
		return false, false, errBadHash
	}
	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil || version != argon2.Version {
		return false, false, errBadHash
	}
	var m, t uint32
	var p uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &m, &t, &p); err != nil || m == 0 || t == 0 || p == 0 {
		return false, false, errBadHash
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(salt) == 0 {
		return false, false, errBadHash
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(want) == 0 {
		return false, false, errBadHash
	}
	got := argon2.IDKey([]byte(pw), salt, t, m, p, uint32(len(want)))
	if subtle.ConstantTimeCompare(got, want) != 1 {
		return false, false, nil
	}
	needsRehash = m < argonMemory || t < argonTime || p < argonThreads || len(want) != argonKeyLen
	return true, needsRehash, nil
}
