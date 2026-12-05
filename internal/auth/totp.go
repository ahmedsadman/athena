package auth

import (
	"crypto/subtle"
	"strings"
	"time"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
	qrcode "github.com/skip2/go-qrcode"
)

const totpPeriod = 30

// GenerateTOTP creates a new secret and its otpauth URI.
func GenerateTOTP() (secret, uri string, err error) {
	k, err := totp.Generate(totp.GenerateOpts{Issuer: "Athena", AccountName: "admin", SecretSize: 20})
	if err != nil {
		return "", "", err
	}
	return k.Secret(), k.URL(), nil
}

// VerifyTOTP checks code against steps now-1..now+1 and accepts only a step
// newer than lastStep, returning the matched step.
func VerifyTOTP(secret, code string, now time.Time, lastStep int64) (step int64, ok bool) {
	code = strings.ReplaceAll(code, " ", "")
	if len(code) != 6 {
		return 0, false
	}
	for i := 0; i < len(code); i++ {
		if code[i] < '0' || code[i] > '9' {
			return 0, false
		}
	}
	cur := now.Unix() / totpPeriod
	opts := totp.ValidateOpts{Period: totpPeriod, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1}
	var matched int64
	found := false
	for s := cur - 1; s <= cur+1; s++ {
		want, err := totp.GenerateCodeCustom(secret, time.Unix(s*totpPeriod, 0), opts)
		if err != nil {
			return 0, false
		}
		if subtle.ConstantTimeCompare([]byte(want), []byte(code)) == 1 && s > lastStep {
			matched, found = s, true
		}
	}
	return matched, found
}

// TOTPQRCode renders the otpauth URI as a 240px PNG.
func TOTPQRCode(uri string) ([]byte, error) {
	return qrcode.Encode(uri, qrcode.Medium, 240)
}
