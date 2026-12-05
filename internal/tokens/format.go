package tokens

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"math/big"
	"net/netip"
	"strings"
	"time"

	"athena/internal/validate"
)

const (
	tokenPrefix  = "ath_"
	tokenBodyLen = 43
	tokenLen     = len(tokenPrefix) + tokenBodyLen
	alphabet     = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
)

// generate returns a fresh plaintext token: "ath_" + base62(32 random bytes), zero-padded to 43 chars.
func generate() (string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	n := new(big.Int).SetBytes(raw[:])
	base, mod := big.NewInt(62), new(big.Int)
	body := make([]byte, tokenBodyLen)
	for i := tokenBodyLen - 1; i >= 0; i-- {
		n.DivMod(n, base, mod)
		body[i] = alphabet[mod.Int64()]
	}
	return tokenPrefix + string(body), nil
}

// WellFormed reports whether s matches ^ath_[0-9A-Za-z]{43}$.
func WellFormed(s string) bool {
	if len(s) != tokenLen || s[:len(tokenPrefix)] != tokenPrefix {
		return false
	}
	for i := len(tokenPrefix); i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z') {
			return false
		}
	}
	return true
}

func hashToken(plaintext string) string {
	h := sha256.Sum256([]byte(plaintext))
	return hex.EncodeToString(h[:])
}

// DisplayPrefix returns the non-secret leading part of a token ("ath_" + 8 chars).
func DisplayPrefix(plaintext string) string {
	if len(plaintext) < 12 {
		return plaintext
	}
	return plaintext[:12]
}

// ParseCIDRList parses comma and/or whitespace separated CIDRs or bare IPs.
func ParseCIDRList(s string) ([]netip.Prefix, error) {
	fields := strings.FieldsFunc(s, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t' || r == '\n' || r == '\r'
	})
	var out []netip.Prefix
	for _, f := range fields {
		var p netip.Prefix
		if strings.Contains(f, "/") {
			var err error
			p, err = netip.ParsePrefix(f)
			if err != nil {
				return nil, badIP(f)
			}
			if a := p.Addr(); a.Is4In6() && p.Bits() >= 96 {
				p = netip.PrefixFrom(a.Unmap(), p.Bits()-96)
			}
			p = p.Masked()
		} else {
			a, err := netip.ParseAddr(f)
			if err != nil || a.Zone() != "" {
				return nil, badIP(f)
			}
			a = a.Unmap()
			p = netip.PrefixFrom(a, a.BitLen())
		}
		out = append(out, p)
	}
	return out, nil
}

func badIP(entry string) error {
	return &validate.Error{Field: "allowed_ips", Msg: "\"" + entry + "\" is not a valid IP address or CIDR range."}
}

// ExpiryFromPreset converts a UI preset into an expiry time (nil means never).
func ExpiryFromPreset(preset, customDate string, now time.Time) (*time.Time, error) {
	const day = 24 * time.Hour
	var t time.Time
	switch preset {
	case "30d":
		t = now.Add(30 * day)
	case "90d":
		t = now.Add(90 * day)
	case "1y":
		t = now.Add(365 * day)
	case "never":
		return nil, nil
	case "custom":
		d, err := time.Parse("2006-01-02", customDate)
		if err != nil {
			return nil, &validate.Error{Field: "expires", Msg: "Enter the expiry date as YYYY-MM-DD."}
		}
		t = time.Date(d.Year(), d.Month(), d.Day(), 23, 59, 59, 0, time.UTC)
		if !t.After(now) {
			return nil, &validate.Error{Field: "expires", Msg: "The expiry date must be in the future."}
		}
	default:
		return nil, &validate.Error{Field: "expires", Msg: "Choose an expiry: 30 days, 90 days, 1 year, never or a custom date."}
	}
	t = t.UTC()
	return &t, nil
}
