// Package validate holds the name and value rules shared by every write path.
package validate

import (
	"regexp"
	"strings"
	"unicode/utf8"
)

// Error is a user-facing validation failure.
type Error struct{ Field, Msg string }

func (e *Error) Error() string { return e.Msg }

const MaxValueBytes = 65536

var (
	nameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	keyRe  = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,255}$`)
)

// Name validates a project/environment/token style name.
func Name(field, s string) error {
	if !nameRe.MatchString(s) {
		return &Error{Field: field, Msg: "Use lowercase letters, digits and dashes; start with a letter or digit."}
	}
	return nil
}

// SecretKey validates a secret key (an environment variable name).
func SecretKey(s string) error {
	if !keyRe.MatchString(s) {
		return &Error{Field: "key", Msg: "Use letters, digits and _ ; can't start with a digit."}
	}
	return nil
}

// SecretValue validates a secret value. Messages never include the value.
func SecretValue(s string) error {
	if len(s) > MaxValueBytes {
		return &Error{Field: "value", Msg: "Value is too large (max 64 KiB)."}
	}
	if !utf8.ValidString(s) {
		return &Error{Field: "value", Msg: "Value must be valid UTF-8 text."}
	}
	return nil
}

// SuggestKey turns an arbitrary string into a valid-looking secret key.
func SuggestKey(s string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(s) {
		if (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	out := b.String()
	if out != "" && out[0] >= '0' && out[0] <= '9' {
		out = "_" + out
	}
	return out
}

// NormalizeNewlines converts CRLF to LF.
func NormalizeNewlines(s string) string { return strings.ReplaceAll(s, "\r\n", "\n") }
