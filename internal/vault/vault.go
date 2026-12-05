// Package vault is the domain layer for projects, environments and
// envelope-encrypted secrets.
package vault

import (
	"database/sql"
	"errors"
	"time"

	"athena/internal/crypto"
	"athena/internal/store"
)

var (
	ErrNotFound = store.ErrNotFound
	ErrConflict = errors.New("already exists")
	ErrNotEmpty = errors.New("environment is not empty")
)

type Project struct {
	ID                   int64
	Name                 string
	CreatedAt, UpdatedAt time.Time
}

type Environment struct {
	ID, ProjectID        int64
	Name                 string
	CreatedAt, UpdatedAt time.Time
}

type SecretMeta struct {
	Key       string
	UpdatedAt time.Time
}

type DeleteSummary struct{ Secrets, Tokens int }

// Vault stores secrets envelope-encrypted: a per-environment DEK wrapped by
// the active master key. Unwrapped DEKs are never cached.
type Vault struct {
	st         *store.Store
	ring       *crypto.Keyring
	now        func() time.Time
	rotateHook func(step string) error // reserved for key rotation
}

func New(st *store.Store, ring *crypto.Keyring) *Vault {
	return &Vault{st: st, ring: ring, now: time.Now}
}

func (v *Vault) ts() int64 { return v.now().UTC().Unix() }

func unix(s int64) time.Time { return time.Unix(s, 0).UTC() }

// mapErr translates storage errors to vault sentinel errors.
func mapErr(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, sql.ErrNoRows):
		return ErrNotFound
	case store.IsUniqueViolation(err):
		return ErrConflict
	}
	return err
}
