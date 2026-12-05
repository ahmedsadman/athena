package vault

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"

	"athena/internal/crypto"
	"athena/internal/store"
)

var (
	ErrRotationAmbiguous = errors.New("keyring has more than one unused key")
	ErrAlreadyActive     = errors.New("key is already active")
	ErrUnknownKey        = errors.New("key not in keyring")
)

type KeyringStatus struct {
	Active *crypto.MasterKey
	Unused []*crypto.MasterKey
}

func (v *Vault) keyringStatus(ctx context.Context, q store.Querier) (KeyringStatus, error) {
	active, err := store.ActiveKey(ctx, q, v.ring)
	if err != nil {
		return KeyringStatus{}, err
	}
	st := KeyringStatus{Active: active}
	for _, k := range v.ring.Keys() {
		if k.Fingerprint() != active.Fingerprint() {
			st.Unused = append(st.Unused, k)
		}
	}
	return st, nil
}

// KeyringStatus reports the active key and the keyring keys not in use.
func (v *Vault) KeyringStatus(ctx context.Context) (KeyringStatus, error) {
	return v.keyringStatus(ctx, v.st.DB)
}

// Rotate re-keys every environment DEK, secret and the TOTP secret from the
// active master key to the target, atomically.
func (v *Vault) Rotate(ctx context.Context, targetFingerprint string) error {
	return v.st.WithTx(ctx, func(tx *sql.Tx) error {
		ks, err := v.keyringStatus(ctx, tx)
		if err != nil {
			return err
		}
		old := ks.Active
		if targetFingerprint == old.Fingerprint() {
			return ErrAlreadyActive
		}
		target, ok := v.ring.ByFingerprint(targetFingerprint)
		if !ok {
			return ErrUnknownKey
		}
		if len(ks.Unused) != 1 {
			return ErrRotationAmbiguous
		}

		type envRow struct {
			id        int64
			path      string
			ct, nonce []byte
		}
		var envs []envRow
		rows, err := tx.QueryContext(ctx,
			`SELECT e.id, p.name||'/'||e.name, e.dek_ct, e.dek_nonce FROM environments e JOIN projects p ON p.id=e.project_id ORDER BY e.id`)
		if err != nil {
			return err
		}
		for rows.Next() {
			var e envRow
			if err := rows.Scan(&e.id, &e.path, &e.ct, &e.nonce); err != nil {
				rows.Close()
				return err
			}
			envs = append(envs, e)
		}
		if err := rows.Close(); err != nil {
			return err
		}
		if err := rows.Err(); err != nil {
			return err
		}

		for _, e := range envs {
			if err := v.rotateEnv(ctx, tx, old, target, e.id, e.path, e.ct, e.nonce); err != nil {
				return err
			}
			if v.rotateHook != nil {
				if err := v.rotateHook("env"); err != nil {
					return err
				}
			}
		}

		if err := rotateTOTP(ctx, tx, old, target); err != nil {
			return err
		}
		return store.SetMeta(ctx, tx, store.MetaActiveKey, target.Fingerprint())
	})
}

func (v *Vault) rotateEnv(ctx context.Context, tx *sql.Tx, old, target *crypto.MasterKey, envID int64, path string, dekCT, dekNonce []byte) error {
	oldDEK, err := old.UnwrapDEK(envID, dekCT, dekNonce)
	if err != nil {
		return fmt.Errorf("unwrap DEK for %s: %w", path, err)
	}
	newDEK := crypto.NewDEK()

	type sec struct {
		key       string
		ct, nonce []byte
	}
	var secs []sec
	rows, err := tx.QueryContext(ctx, `SELECT key,value_ct,value_nonce FROM secrets WHERE environment_id=?`, envID)
	if err != nil {
		return err
	}
	for rows.Next() {
		var s sec
		if err := rows.Scan(&s.key, &s.ct, &s.nonce); err != nil {
			rows.Close()
			return err
		}
		secs = append(secs, s)
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if err := rows.Err(); err != nil {
		return err
	}

	for _, s := range secs {
		pt, err := crypto.OpenValue(oldDEK, envID, s.key, s.ct, s.nonce)
		if err != nil {
			return fmt.Errorf("decrypt %s key %s: %w", path, s.key, err)
		}
		ct, nonce, err := crypto.SealValue(newDEK, envID, s.key, pt)
		if err != nil {
			return err
		}
		back, err := crypto.OpenValue(newDEK, envID, s.key, ct, nonce)
		if err != nil || !bytes.Equal(back, pt) {
			return fmt.Errorf("rotation verification failed for %s key %s", path, s.key)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE secrets SET value_ct=?, value_nonce=? WHERE environment_id=? AND key=?`, ct, nonce, envID, s.key); err != nil {
			return err
		}
	}
	wct, wnonce, err := target.WrapDEK(envID, newDEK)
	if err != nil {
		return err
	}
	if chk, err := target.UnwrapDEK(envID, wct, wnonce); err != nil || !bytes.Equal(chk, newDEK) {
		return fmt.Errorf("rotation verification failed for %s DEK", path)
	}
	_, err = tx.ExecContext(ctx, `UPDATE environments SET dek_ct=?, dek_nonce=? WHERE id=?`, wct, wnonce, envID)
	return err
}

func rotateTOTP(ctx context.Context, tx *sql.Tx, old, target *crypto.MasterKey) error {
	var ct, nonce []byte
	err := tx.QueryRowContext(ctx, `SELECT totp_secret_ct,totp_secret_nonce FROM admin WHERE id=1`).Scan(&ct, &nonce)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if len(ct) == 0 {
		return nil
	}
	pt, err := old.OpenTOTP(ct, nonce)
	if err != nil {
		return fmt.Errorf("decrypt TOTP secret: %w", err)
	}
	nct, nnonce, err := target.SealTOTP(pt)
	if err != nil {
		return err
	}
	if back, err := target.OpenTOTP(nct, nnonce); err != nil || !bytes.Equal(back, pt) {
		return errors.New("rotation verification failed for TOTP secret")
	}
	_, err = tx.ExecContext(ctx, `UPDATE admin SET totp_secret_ct=?, totp_secret_nonce=? WHERE id=1`, nct, nnonce)
	return err
}
