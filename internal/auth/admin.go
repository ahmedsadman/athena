package auth

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	"athena/internal/crypto"
	"athena/internal/store"
)

// Errors returned by Admin. Failures never reveal which factor was wrong.
var (
	ErrInvalidCredentials = errors.New("invalid credentials")
	ErrNotSetUp           = errors.New("not set up")
	ErrTOTPAlreadyEnabled = errors.New("two-factor authentication is already enabled")
	ErrTOTPNotEnabled     = errors.New("two-factor authentication is not enabled")
)

const maxPasswordBytes = 4096

var (
	dummyOnce sync.Once
	dummyEnc  string
)

// dummyHash is a valid hash of a fixed string, used to equalise timing.
func dummyHash() string {
	dummyOnce.Do(func() { dummyEnc, _ = HashPassword("athena-dummy-password") })
	return dummyEnc
}

// AuthResult describes a successful authentication.
type AuthResult struct{ UsedRecoveryCode bool }

// Admin manages the single administrator account.
type Admin struct {
	st   *store.Store
	ring *crypto.Keyring
	now  func() time.Time
	sem  chan struct{} // bounds concurrent Argon2 work
}

// NewAdmin returns an Admin backed by st; ring seals the TOTP secret.
func NewAdmin(st *store.Store, ring *crypto.Keyring) *Admin {
	return &Admin{st: st, ring: ring, now: time.Now, sem: make(chan struct{}, 2)}
}

func (a *Admin) acquire(ctx context.Context) error {
	select {
	case a.sem <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (a *Admin) release() { <-a.sem }

func (a *Admin) hash(ctx context.Context, pw string) (string, error) {
	if err := a.acquire(ctx); err != nil {
		return "", err
	}
	defer a.release()
	return HashPassword(pw)
}

func (a *Admin) verify(ctx context.Context, encoded, pw string) (ok, rehash bool, err error) {
	if err := a.acquire(ctx); err != nil {
		return false, false, err
	}
	defer a.release()
	return VerifyPassword(encoded, pw)
}

func (a *Admin) passwordHash(ctx context.Context, q store.Querier) (string, error) {
	var h string
	err := q.QueryRowContext(ctx, `SELECT password_hash FROM admin WHERE id = 1`).Scan(&h)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotSetUp
	}
	return h, err
}

// checkPassword verifies pw against the stored hash. It returns
// ErrNotSetUp, ErrInvalidCredentials, or an infrastructure error. The stored
// hash is returned (with rehash=true when it should be upgraded).
func (a *Admin) checkPassword(ctx context.Context, pw string) (stored string, rehash bool, err error) {
	stored, err = a.passwordHash(ctx, a.st.DB)
	if err != nil {
		return "", false, err
	}
	ok, rehash, err := a.verify(ctx, stored, pw)
	if err != nil {
		return "", false, fmt.Errorf("verify password: %w", err)
	}
	if !ok {
		return "", false, ErrInvalidCredentials
	}
	return stored, rehash, nil
}

// IsSetUp reports whether an admin password exists.
func (a *Admin) IsSetUp(ctx context.Context) (bool, error) {
	_, err := a.passwordHash(ctx, a.st.DB)
	if errors.Is(err, ErrNotSetUp) {
		return false, nil
	}
	return err == nil, err
}

// SetPassword creates or replaces the admin password (CLI), keeping any TOTP
// enrolment and ending every session.
func (a *Admin) SetPassword(ctx context.Context, pw string) error {
	if err := ValidatePassword(pw); err != nil {
		return err
	}
	h, err := a.hash(ctx, pw)
	if err != nil {
		return err
	}
	return a.st.WithTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO admin(id, password_hash, password_changed_at) VALUES(1, ?, ?)
			 ON CONFLICT(id) DO UPDATE SET password_hash = excluded.password_hash,
			   password_changed_at = excluded.password_changed_at`,
			h, a.now().Unix()); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM sessions`)
		return err
	})
}

// ChangePassword replaces the password after verifying current, ending every
// session except keepSessionHash.
func (a *Admin) ChangePassword(ctx context.Context, current, next, keepSessionHash string) error {
	old, _, err := a.checkPassword(ctx, current)
	if err != nil {
		return err
	}
	if err := ValidatePassword(next); err != nil {
		return err
	}
	h, err := a.hash(ctx, next)
	if err != nil {
		return err
	}
	return a.st.WithTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx,
			`UPDATE admin SET password_hash = ?, password_changed_at = ? WHERE id = 1 AND password_hash = ?`,
			h, a.now().Unix(), old)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrInvalidCredentials // password changed concurrently
		}
		_, err = tx.ExecContext(ctx, `DELETE FROM sessions WHERE id_hash <> ?`, keepSessionHash)
		return err
	})
}

// Authenticate verifies the password first, then the second factor if TOTP is
// enabled. Every failure is ErrInvalidCredentials (or ErrNotSetUp).
func (a *Admin) Authenticate(ctx context.Context, pw, code string) (AuthResult, error) {
	if len(pw) > maxPasswordBytes {
		// Spend one Argon2 verify so timing does not reveal the length check.
		_, _, _ = a.verify(ctx, dummyHash(), "x")
		return AuthResult{}, ErrInvalidCredentials
	}
	stored, rehash, err := a.checkPassword(ctx, pw)
	if err != nil {
		return AuthResult{}, err
	}
	var res AuthResult
	enabled, err := a.TOTPEnabled(ctx)
	if err != nil {
		return AuthResult{}, err
	}
	if enabled {
		res.UsedRecoveryCode, err = a.checkSecondFactor(ctx, code)
		if err != nil {
			return AuthResult{}, err
		}
	}
	if rehash {
		// Best effort: a failed upgrade must not block a valid login.
		h, err := a.hash(ctx, pw)
		if err == nil {
			_, err = a.st.DB.ExecContext(ctx,
				`UPDATE admin SET password_hash = ? WHERE id = 1 AND password_hash = ?`, h, stored)
		}
		if err != nil {
			log.Printf("auth: password hash upgrade failed: %v", err)
		}
	}
	return res, nil
}

func isSixDigits(s string) bool {
	if len(s) != 6 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// checkSecondFactor validates a TOTP code or recovery code, consuming it.
func (a *Admin) checkSecondFactor(ctx context.Context, code string) (usedRecovery bool, err error) {
	code = strings.ReplaceAll(code, " ", "")
	if code == "" {
		return false, ErrInvalidCredentials
	}
	if isSixDigits(code) {
		err = a.st.WithTx(ctx, func(tx *sql.Tx) error {
			var ct, nonce []byte
			var last int64
			var enabled bool
			if err := tx.QueryRowContext(ctx,
				`SELECT totp_enabled, totp_secret_ct, totp_secret_nonce, totp_last_step FROM admin WHERE id = 1`).
				Scan(&enabled, &ct, &nonce, &last); err != nil {
				return err
			}
			if !enabled {
				return ErrInvalidCredentials
			}
			key, err := store.ActiveKey(ctx, tx, a.ring)
			if err != nil {
				return err
			}
			secret, err := key.OpenTOTP(ct, nonce)
			if err != nil {
				return fmt.Errorf("open totp secret: %w", err)
			}
			step, ok := VerifyTOTP(string(secret), code, a.now(), last)
			if !ok {
				return ErrInvalidCredentials
			}
			res, err := tx.ExecContext(ctx,
				`UPDATE admin SET totp_last_step = ? WHERE id = 1 AND totp_last_step = ?`, step, last)
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n != 1 {
				return ErrInvalidCredentials
			}
			return nil
		})
		return false, err
	}
	res, err := a.st.DB.ExecContext(ctx,
		`UPDATE recovery_codes SET used_at = ? WHERE code_hash = ? AND used_at IS NULL`,
		a.now().Unix(), HashRecoveryCode(code))
	if err != nil {
		return false, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return false, ErrInvalidCredentials
	}
	return true, nil
}

// TOTPEnabled reports whether two-factor login is on.
func (a *Admin) TOTPEnabled(ctx context.Context) (bool, error) {
	var on bool
	err := a.st.DB.QueryRowContext(ctx, `SELECT totp_enabled FROM admin WHERE id = 1`).Scan(&on)
	if errors.Is(err, sql.ErrNoRows) {
		return false, ErrNotSetUp
	}
	return on, err
}

// replaceRecoveryCodes generates and stores a fresh set inside tx.
func replaceRecoveryCodes(ctx context.Context, tx *sql.Tx) ([]string, error) {
	codes, err := GenerateRecoveryCodes()
	if err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM recovery_codes`); err != nil {
		return nil, err
	}
	for _, c := range codes {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO recovery_codes(code_hash) VALUES(?)`, HashRecoveryCode(c)); err != nil {
			return nil, err
		}
	}
	return codes, nil
}

// EnableTOTP verifies code against secret, then stores the secret sealed with
// the active key and issues new recovery codes.
func (a *Admin) EnableTOTP(ctx context.Context, secret, code string) ([]string, error) {
	var codes []string
	err := a.st.WithTx(ctx, func(tx *sql.Tx) error {
		var enabled bool
		err := tx.QueryRowContext(ctx, `SELECT totp_enabled FROM admin WHERE id = 1`).Scan(&enabled)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotSetUp
		}
		if err != nil {
			return err
		}
		if enabled {
			return ErrTOTPAlreadyEnabled
		}
		step, ok := VerifyTOTP(secret, code, a.now(), 0)
		if !ok {
			return ErrInvalidCredentials
		}
		key, err := store.ActiveKey(ctx, tx, a.ring)
		if err != nil {
			return err
		}
		ct, nonce, err := key.SealTOTP([]byte(secret))
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE admin SET totp_enabled = 1, totp_secret_ct = ?, totp_secret_nonce = ?, totp_last_step = ? WHERE id = 1`,
			ct, nonce, step); err != nil {
			return err
		}
		codes, err = replaceRecoveryCodes(ctx, tx)
		return err
	})
	if err != nil {
		return nil, err
	}
	return codes, nil
}

func (a *Admin) disableTOTP(ctx context.Context) error {
	return a.st.WithTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx,
			`UPDATE admin SET totp_enabled = 0, totp_secret_ct = NULL, totp_secret_nonce = NULL, totp_last_step = 0 WHERE id = 1`); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM recovery_codes`)
		return err
	})
}

// DisableTOTP turns two-factor off after verifying the password and a TOTP or
// recovery code.
func (a *Admin) DisableTOTP(ctx context.Context, pw, code string) error {
	if _, _, err := a.checkPassword(ctx, pw); err != nil {
		return err
	}
	on, err := a.TOTPEnabled(ctx)
	if err != nil || !on {
		return err
	}
	if _, err := a.checkSecondFactor(ctx, code); err != nil {
		return err
	}
	return a.disableTOTP(ctx)
}

// ForceDisableTOTP turns two-factor off without credentials (CLI).
func (a *Admin) ForceDisableTOTP(ctx context.Context) error { return a.disableTOTP(ctx) }

// RegenerateRecoveryCodes replaces the recovery codes; TOTP must be enabled.
func (a *Admin) RegenerateRecoveryCodes(ctx context.Context) ([]string, error) {
	var codes []string
	err := a.st.WithTx(ctx, func(tx *sql.Tx) error {
		var enabled bool
		err := tx.QueryRowContext(ctx, `SELECT totp_enabled FROM admin WHERE id = 1`).Scan(&enabled)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotSetUp
		}
		if err != nil {
			return err
		}
		if !enabled {
			return ErrTOTPNotEnabled
		}
		codes, err = replaceRecoveryCodes(ctx, tx)
		return err
	})
	if err != nil {
		return nil, err
	}
	return codes, nil
}

// RecoveryCodesLeft counts unused recovery codes.
func (a *Admin) RecoveryCodesLeft(ctx context.Context) (int, error) {
	var n int
	err := a.st.DB.QueryRowContext(ctx, `SELECT count(*) FROM recovery_codes WHERE used_at IS NULL`).Scan(&n)
	return n, err
}
