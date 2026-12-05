// Package tokens manages read-only consumer tokens scoped to one environment.
package tokens

import (
	"context"
	"database/sql"
	"errors"
	"log"
	"net/netip"
	"strings"
	"time"

	"athena/internal/store"
	"athena/internal/validate"
)

type RejectReason string

const (
	ReasonUnknown      RejectReason = "unknown"
	ReasonExpired      RejectReason = "expired"
	ReasonRevoked      RejectReason = "revoked"
	ReasonIPNotAllowed RejectReason = "ip_not_allowed"
)

type Status string

const (
	StatusActive   Status = "active"
	StatusExpiring Status = "expiring"
	StatusExpired  Status = "expired"
	StatusRevoked  Status = "revoked"
)

const expiringWindow = 7 * 24 * time.Hour

type Token struct {
	ID                                                      int64
	Name, DisplayPrefix, EnvLabel, LastUsedIP, RevokeReason string
	EnvironmentID                                           *int64
	AllowedCIDRs                                            []netip.Prefix
	ExpiresAt, LastUsedAt, RevokedAt                        *time.Time
	CreatedAt                                               time.Time
}

// Status reports the token's lifecycle state at now.
func (t Token) Status(now time.Time) Status {
	switch {
	case t.RevokedAt != nil:
		return StatusRevoked
	case t.ExpiresAt != nil && !now.Before(*t.ExpiresAt):
		return StatusExpired
	case t.ExpiresAt != nil && t.ExpiresAt.Sub(now) <= expiringWindow:
		return StatusExpiring
	}
	return StatusActive
}

// DaysLeft returns whole days until expiry, rounded up; 0 if no expiry or already expired.
func (t Token) DaysLeft(now time.Time) int {
	if t.ExpiresAt == nil || !now.Before(*t.ExpiresAt) {
		return 0
	}
	d := t.ExpiresAt.Sub(now)
	days := int(d / (24 * time.Hour))
	if d%(24*time.Hour) != 0 {
		days++
	}
	return days
}

type CreateParams struct {
	Name          string
	EnvironmentID int64
	EnvLabel      string
	ExpiresAt     *time.Time
	AllowedCIDRs  []netip.Prefix
}

var (
	ErrConflict    = errors.New("token name already exists")
	ErrStillActive = errors.New("revoke the token before deleting it")
)

type Service struct {
	st  *store.Store
	now func() time.Time
}

func NewService(st *store.Store) *Service {
	return &Service{st: st, now: func() time.Time { return time.Now().UTC() }}
}

const cols = `id, name, display_prefix, environment_id, env_label, allowed_cidrs, expires_at, created_at, last_used_at, last_used_ip, revoked_at, revoke_reason`

func joinCIDRs(ps []netip.Prefix) string {
	s := make([]string, len(ps))
	for i, p := range ps {
		s[i] = p.Masked().String()
	}
	return strings.Join(s, ",")
}

func nullTime(t *time.Time) any {
	if t == nil {
		return nil
	}
	return t.Unix()
}

// Create issues a new token. The plaintext is returned once and never stored.
func (s *Service) Create(ctx context.Context, p CreateParams) (string, Token, error) {
	if err := validate.Name("token", p.Name); err != nil {
		return "", Token{}, err
	}
	plaintext, err := generate()
	if err != nil {
		return "", Token{}, err
	}
	now := s.now()
	res, err := s.st.DB.ExecContext(ctx,
		`INSERT INTO tokens (name, display_prefix, token_hash, environment_id, env_label, allowed_cidrs, expires_at, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		p.Name, DisplayPrefix(plaintext), hashToken(plaintext), p.EnvironmentID, p.EnvLabel,
		joinCIDRs(p.AllowedCIDRs), nullTime(p.ExpiresAt), now.Unix())
	if err != nil {
		if store.IsUniqueViolation(err) {
			return "", Token{}, ErrConflict
		}
		return "", Token{}, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return "", Token{}, err
	}
	t, err := s.Get(ctx, id)
	if err != nil {
		return "", Token{}, err
	}
	return plaintext, t, nil
}

// Authenticate validates a presented token. On success the reason is empty.
func (s *Service) Authenticate(ctx context.Context, plaintext string, ip netip.Addr) (Token, RejectReason, error) {
	if !wellFormed(plaintext) {
		return Token{}, ReasonUnknown, nil
	}
	row := s.st.DB.QueryRowContext(ctx, `SELECT `+cols+` FROM tokens WHERE token_hash = ?`, hashToken(plaintext))
	t, err := scan(row)
	if errors.Is(err, store.ErrNotFound) {
		return Token{}, ReasonUnknown, nil
	}
	if err != nil {
		return Token{}, "", err
	}
	now := s.now()
	// A token without an environment scope (e.g. its environment was deleted)
	// must never authenticate, even if revoked_at was not set.
	if t.RevokedAt != nil || t.EnvironmentID == nil {
		return t, ReasonRevoked, nil
	}
	if t.ExpiresAt != nil && !now.Before(*t.ExpiresAt) {
		return t, ReasonExpired, nil
	}
	ip = ip.Unmap()
	if len(t.AllowedCIDRs) > 0 {
		ok := false
		for _, p := range t.AllowedCIDRs {
			if p.Contains(ip) {
				ok = true
				break
			}
		}
		if !ok {
			return t, ReasonIPNotAllowed, nil
		}
	}
	ipStr := ""
	if ip.IsValid() {
		ipStr = ip.String()
	}
	if _, err := s.st.DB.ExecContext(ctx, `UPDATE tokens SET last_used_at = ?, last_used_ip = ? WHERE id = ?`, now.Unix(), ipStr, t.ID); err != nil {
		// Bookkeeping only: do not fail an otherwise valid authentication.
		log.Printf("tokens: updating last_used for token id %d failed: %v", t.ID, err)
	}
	u := now.UTC()
	t.LastUsedAt, t.LastUsedIP = &u, ipStr
	return t, "", nil
}

func (s *Service) List(ctx context.Context) ([]Token, error) {
	rows, err := s.st.DB.QueryContext(ctx, `SELECT `+cols+` FROM tokens ORDER BY created_at DESC, id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Token
	for rows.Next() {
		t, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (s *Service) Get(ctx context.Context, id int64) (Token, error) {
	return scan(s.st.DB.QueryRowContext(ctx, `SELECT `+cols+` FROM tokens WHERE id = ?`, id))
}

// Revoke marks a token revoked. Revoking an already revoked token keeps the original reason.
func (s *Service) Revoke(ctx context.Context, id int64, reason string) error {
	res, err := s.st.DB.ExecContext(ctx,
		`UPDATE tokens SET revoked_at = ?, revoke_reason = ? WHERE id = ? AND revoked_at IS NULL`,
		s.now().Unix(), reason, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		_, err := s.Get(ctx, id)
		return err
	}
	return nil
}

// Delete removes a token that is expired or revoked.
func (s *Service) Delete(ctx context.Context, id int64) error {
	res, err := s.st.DB.ExecContext(ctx,
		`DELETE FROM tokens WHERE id = ? AND (revoked_at IS NOT NULL OR (expires_at IS NOT NULL AND expires_at <= ?))`,
		id, s.now().Unix())
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		if _, err := s.Get(ctx, id); err != nil {
			return err
		}
		return ErrStillActive
	}
	return nil
}

func (s *Service) CountActiveForEnvironment(ctx context.Context, envID int64) (int, error) {
	var n int
	err := s.st.DB.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM tokens WHERE environment_id = ? AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?)`,
		envID, s.now().Unix()).Scan(&n)
	return n, err
}

type rowScanner interface{ Scan(dest ...any) error }

func scan(r rowScanner) (Token, error) {
	var (
		t                     Token
		envID, exp, used, rev sql.NullInt64
		cidrs                 string
		created               int64
	)
	err := r.Scan(&t.ID, &t.Name, &t.DisplayPrefix, &envID, &t.EnvLabel, &cidrs, &exp, &created, &used, &t.LastUsedIP, &rev, &t.RevokeReason)
	if errors.Is(err, sql.ErrNoRows) {
		return Token{}, store.ErrNotFound
	}
	if err != nil {
		return Token{}, err
	}
	if envID.Valid {
		t.EnvironmentID = &envID.Int64
	}
	t.ExpiresAt, t.LastUsedAt, t.RevokedAt = tm(exp), tm(used), tm(rev)
	t.CreatedAt = time.Unix(created, 0).UTC()
	if cidrs != "" {
		for _, f := range strings.Split(cidrs, ",") {
			p, err := netip.ParsePrefix(f)
			if err != nil {
				return Token{}, err
			}
			t.AllowedCIDRs = append(t.AllowedCIDRs, p)
		}
	}
	return t, nil
}

func tm(n sql.NullInt64) *time.Time {
	if !n.Valid {
		return nil
	}
	t := time.Unix(n.Int64, 0).UTC()
	return &t
}
