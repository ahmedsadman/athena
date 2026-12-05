package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"time"

	"athena/internal/store"
)

// ErrNoSession is returned when a cookie does not map to a live session.
var ErrNoSession = errors.New("no session")

// touchInterval is how stale last_seen_at must be before it is rewritten.
const touchInterval = time.Minute

// Session is a server-side login session.
type Session struct {
	IDHash, CSRFToken, IP, UserAgent string
	CreatedAt, LastSeenAt, ExpiresAt time.Time
}

// Sessions manages server-side sessions. Only a hash of the cookie is stored.
type Sessions struct {
	st        *store.Store
	idle, max time.Duration
	now       func() time.Time
}

// NewSessions returns a session manager with idle and absolute lifetimes.
func NewSessions(st *store.Store, idle, max time.Duration) *Sessions {
	return &Sessions{st: st, idle: idle, max: max, now: time.Now}
}

func randomToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func hashCookie(cookie string) string {
	sum := sha256.Sum256([]byte(cookie))
	return hex.EncodeToString(sum[:])
}

// Create starts a session and returns the cookie value to hand to the client.
func (s *Sessions) Create(ctx context.Context, ip, userAgent string) (string, Session, error) {
	cookie, err := randomToken()
	if err != nil {
		return "", Session{}, err
	}
	csrf, err := randomToken()
	if err != nil {
		return "", Session{}, err
	}
	now := s.now().Truncate(time.Second)
	sess := Session{
		IDHash: hashCookie(cookie), CSRFToken: csrf, IP: ip, UserAgent: userAgent,
		CreatedAt: now, LastSeenAt: now, ExpiresAt: now.Add(s.max),
	}
	_, err = s.st.DB.ExecContext(ctx,
		`INSERT INTO sessions(id_hash, csrf_token, created_at, last_seen_at, expires_at, ip, user_agent)
		 VALUES(?,?,?,?,?,?,?)`,
		sess.IDHash, sess.CSRFToken, now.Unix(), now.Unix(), sess.ExpiresAt.Unix(), ip, userAgent)
	if err != nil {
		return "", Session{}, err
	}
	return cookie, sess, nil
}

const sessionCols = `id_hash, csrf_token, created_at, last_seen_at, expires_at, ip, user_agent`

type rowScanner interface{ Scan(dest ...any) error }

func scanSession(r rowScanner) (Session, error) {
	var s Session
	var created, seen, expires int64
	if err := r.Scan(&s.IDHash, &s.CSRFToken, &created, &seen, &expires, &s.IP, &s.UserAgent); err != nil {
		return Session{}, err
	}
	s.CreatedAt, s.LastSeenAt, s.ExpiresAt = time.Unix(created, 0), time.Unix(seen, 0), time.Unix(expires, 0)
	return s, nil
}

// Get returns the live session for a cookie, refreshing last_seen_at when it
// is stale. Expired sessions are deleted and reported as ErrNoSession.
func (s *Sessions) Get(ctx context.Context, cookie string) (Session, error) {
	idHash := hashCookie(cookie)
	sess, err := scanSession(s.st.DB.QueryRowContext(ctx,
		`SELECT `+sessionCols+` FROM sessions WHERE id_hash = ?`, idHash))
	if errors.Is(err, sql.ErrNoRows) {
		return Session{}, ErrNoSession
	}
	if err != nil {
		return Session{}, err
	}
	now := s.now()
	if now.After(sess.ExpiresAt) || now.Sub(sess.LastSeenAt) > s.idle {
		if err := s.Delete(ctx, idHash); err != nil {
			return Session{}, err
		}
		return Session{}, ErrNoSession
	}
	if now.Sub(sess.LastSeenAt) >= touchInterval {
		seen := now.Truncate(time.Second)
		if _, err := s.st.DB.ExecContext(ctx,
			`UPDATE sessions SET last_seen_at = ? WHERE id_hash = ?`, seen.Unix(), idHash); err != nil {
			return Session{}, err
		}
		sess.LastSeenAt = seen
	}
	return sess, nil
}

// List returns all sessions, most recently seen first.
func (s *Sessions) List(ctx context.Context) ([]Session, error) {
	rows, err := s.st.DB.QueryContext(ctx,
		`SELECT `+sessionCols+` FROM sessions ORDER BY last_seen_at DESC, created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Session
	for rows.Next() {
		sess, err := scanSession(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, sess)
	}
	return out, rows.Err()
}

// Delete removes one session by its id hash.
func (s *Sessions) Delete(ctx context.Context, idHash string) error {
	_, err := s.st.DB.ExecContext(ctx, `DELETE FROM sessions WHERE id_hash = ?`, idHash)
	return err
}

// DeleteAllExcept removes every session except keepIDHash.
func (s *Sessions) DeleteAllExcept(ctx context.Context, keepIDHash string) error {
	_, err := s.st.DB.ExecContext(ctx, `DELETE FROM sessions WHERE id_hash <> ?`, keepIDHash)
	return err
}

// PurgeExpired deletes sessions past their absolute or idle expiry.
func (s *Sessions) PurgeExpired(ctx context.Context) (int64, error) {
	now := s.now().Unix()
	res, err := s.st.DB.ExecContext(ctx,
		`DELETE FROM sessions WHERE expires_at < ? OR last_seen_at < ?`,
		now, now-int64(s.idle/time.Second)-1)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
