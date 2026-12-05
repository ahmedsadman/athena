package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"athena/internal/crypto"
)

// MetaActiveKey is the meta key holding the fingerprint of the active master key.
const MetaActiveKey = "mk_fingerprint"

// ActiveKeyMissingError means the DB's active master key is absent from the keyring.
type ActiveKeyMissingError struct{ ShortID string }

func (e *ActiveKeyMissingError) Error() string {
	return "master key " + e.ShortID + " not found in keyring; restore it from your offline copy"
}

// GetMeta returns the value for key; ok is false when the key is absent.
func GetMeta(ctx context.Context, q Querier, key string) (string, bool, error) {
	var v string
	err := q.QueryRowContext(ctx, `SELECT value FROM meta WHERE key = ?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return v, true, nil
}

// SetMeta upserts a meta key.
func SetMeta(ctx context.Context, q Querier, key, value string) error {
	_, err := q.ExecContext(ctx,
		`INSERT INTO meta(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`,
		key, value)
	return err
}

// ActiveKey returns the keyring key matching the fingerprint stored in the DB.
func ActiveKey(ctx context.Context, q Querier, ring *crypto.Keyring) (*crypto.MasterKey, error) {
	fp, ok, err := GetMeta(ctx, q, MetaActiveKey)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, errors.New("active master key not initialised")
	}
	k, found := ring.ByFingerprint(fp)
	if !found {
		short := fp
		if len(short) > 8 {
			short = short[:8]
		}
		return nil, &ActiveKeyMissingError{ShortID: short}
	}
	return k, nil
}

// EnsureActiveKey records the active key on first start (keyring must hold
// exactly one key) and otherwise verifies the recorded key is in the keyring.
func EnsureActiveKey(ctx context.Context, s *Store, ring *crypto.Keyring) (*crypto.MasterKey, error) {
	var key *crypto.MasterKey
	err := s.WithTx(ctx, func(tx *sql.Tx) error {
		_, ok, err := GetMeta(ctx, tx, MetaActiveKey)
		if err != nil {
			return err
		}
		if ok {
			key, err = ActiveKey(ctx, tx, ring)
			return err
		}
		keys := ring.Keys()
		if len(keys) != 1 {
			return errors.New("first start requires exactly one key in the keyring")
		}
		if err := SetMeta(ctx, tx, MetaActiveKey, keys[0].Fingerprint()); err != nil {
			return fmt.Errorf("store active key: %w", err)
		}
		key = keys[0]
		return nil
	})
	if err != nil {
		return nil, err
	}
	return key, nil
}
