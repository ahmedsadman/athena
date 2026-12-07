package vault

import (
	"context"
	"database/sql"

	"athena/internal/crypto"
	"athena/internal/store"
	"athena/internal/validate"
)

// dekFor reads the active key and the wrapped DEK in the caller's transaction
// and returns the unwrapped DEK. The caller must not retain it.
func (v *Vault) dekFor(ctx context.Context, tx *sql.Tx, envID int64) ([]byte, error) {
	mk, err := store.ActiveKey(ctx, tx, v.ring)
	if err != nil {
		return nil, err
	}
	var ct, nonce []byte
	if err := tx.QueryRowContext(ctx, `SELECT dek_ct,dek_nonce FROM environments WHERE id=?`, envID).Scan(&ct, &nonce); err != nil {
		return nil, mapErr(err)
	}
	return mk.UnwrapDEK(envID, ct, nonce)
}

func (v *Vault) ListSecrets(ctx context.Context, envID int64) ([]SecretMeta, error) {
	rows, err := v.st.DB.QueryContext(ctx, `SELECT key,updated_at FROM secrets WHERE environment_id=? ORDER BY key`, envID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SecretMeta
	for rows.Next() {
		var m SecretMeta
		var u int64
		if err := rows.Scan(&m.Key, &u); err != nil {
			return nil, err
		}
		m.UpdatedAt = store.Time(u)
		out = append(out, m)
	}
	return out, rows.Err()
}

// SecretMeta returns the metadata of one secret (no decryption).
func (v *Vault) SecretMeta(ctx context.Context, envID int64, key string) (SecretMeta, error) {
	m := SecretMeta{Key: key}
	var u int64
	err := v.st.DB.QueryRowContext(ctx, `SELECT updated_at FROM secrets WHERE environment_id=? AND key=?`, envID, key).Scan(&u)
	if err != nil {
		return SecretMeta{}, mapErr(err)
	}
	m.UpdatedAt = store.Time(u)
	return m, nil
}

func (v *Vault) GetSecret(ctx context.Context, envID int64, key string) (string, error) {
	var out string
	err := v.st.WithTx(ctx, func(tx *sql.Tx) error {
		dek, err := v.dekFor(ctx, tx, envID)
		if err != nil {
			return err
		}
		var ct, nonce []byte
		if err := tx.QueryRowContext(ctx, `SELECT value_ct,value_nonce FROM secrets WHERE environment_id=? AND key=?`, envID, key).Scan(&ct, &nonce); err != nil {
			return mapErr(err)
		}
		pt, err := crypto.OpenValue(dek, envID, key, ct, nonce)
		if err != nil {
			return err
		}
		out = string(pt)
		return nil
	})
	return out, err
}

func (v *Vault) GetAll(ctx context.Context, envID int64) (map[string]string, error) {
	out := map[string]string{}
	err := v.st.WithTx(ctx, func(tx *sql.Tx) error {
		dek, err := v.dekFor(ctx, tx, envID)
		if err != nil {
			return err
		}
		rows, err := tx.QueryContext(ctx, `SELECT key,value_ct,value_nonce FROM secrets WHERE environment_id=?`, envID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var k string
			var ct, nonce []byte
			if err := rows.Scan(&k, &ct, &nonce); err != nil {
				return err
			}
			pt, err := crypto.OpenValue(dek, envID, k, ct, nonce)
			if err != nil {
				return err
			}
			out[k] = string(pt)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func checkSecret(key, value string) (string, error) {
	if err := validate.SecretKey(key); err != nil {
		return "", err
	}
	value = validate.NormalizeNewlines(value)
	if err := validate.SecretValue(value); err != nil {
		return "", err
	}
	return value, nil
}

func (v *Vault) PutSecret(ctx context.Context, envID int64, key, value string) (created bool, err error) {
	if value, err = checkSecret(key, value); err != nil {
		return false, err
	}
	err = v.st.WithTx(ctx, func(tx *sql.Tx) error {
		dek, err := v.dekFor(ctx, tx, envID)
		if err != nil {
			return err
		}
		created, err = v.upsertSealed(ctx, tx, dek, envID, key, value)
		return err
	})
	if err != nil {
		return false, err
	}
	return created, nil
}

// CreateSecret adds a new secret. An existing key is ErrConflict; unlike
// PutSecret it never overwrites.
func (v *Vault) CreateSecret(ctx context.Context, envID int64, key, value string) error {
	value, err := checkSecret(key, value)
	if err != nil {
		return err
	}
	return v.st.WithTx(ctx, func(tx *sql.Tx) error {
		dek, err := v.dekFor(ctx, tx, envID)
		if err != nil {
			return err
		}
		ct, nonce, err := crypto.SealValue(dek, envID, key, []byte(value))
		if err != nil {
			return err
		}
		return insertSealed(ctx, tx, envID, key, ct, nonce, v.ts())
	})
}

// UpdateSecret renames oldKey to newKey and/or sets a new value. The value is
// re-encrypted with newKey in the AAD and the version is bumped.
func (v *Vault) UpdateSecret(ctx context.Context, envID int64, oldKey, newKey, value string) error {
	value, err := checkSecret(newKey, value)
	if err != nil {
		return err
	}
	return v.st.WithTx(ctx, func(tx *sql.Tx) error {
		dek, err := v.dekFor(ctx, tx, envID)
		if err != nil {
			return err
		}
		ct, nonce, err := crypto.SealValue(dek, envID, newKey, []byte(value))
		if err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx,
			`UPDATE secrets SET key=?, value_ct=?, value_nonce=?, version=version+1, updated_at=? WHERE environment_id=? AND key=?`,
			newKey, ct, nonce, v.ts(), envID, oldKey)
		if err != nil {
			return mapErr(err)
		}
		return needRow(res)
	})
}

func (v *Vault) DeleteSecret(ctx context.Context, envID int64, key string) error {
	res, err := v.st.DB.ExecContext(ctx, `DELETE FROM secrets WHERE environment_id=? AND key=?`, envID, key)
	if err != nil {
		return err
	}
	return needRow(res)
}

// upsertSealed encrypts value under dek (bound to envID and key) and updates
// the secret, inserting it when absent. value must already be validated.
func (v *Vault) upsertSealed(ctx context.Context, tx *sql.Tx, dek []byte, envID int64, key, value string) (created bool, err error) {
	ct, nonce, err := crypto.SealValue(dek, envID, key, []byte(value))
	if err != nil {
		return false, err
	}
	now := v.ts()
	res, err := tx.ExecContext(ctx,
		`UPDATE secrets SET value_ct=?, value_nonce=?, version=version+1, updated_at=? WHERE environment_id=? AND key=?`,
		ct, nonce, now, envID, key)
	if err != nil {
		return false, mapErr(err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	if n > 0 {
		return false, nil
	}
	if err := insertSealed(ctx, tx, envID, key, ct, nonce, now); err != nil {
		return false, err
	}
	return true, nil
}

// insertSealed inserts an already sealed value as version 1.
func insertSealed(ctx context.Context, tx *sql.Tx, envID int64, key string, ct, nonce []byte, now int64) error {
	_, err := tx.ExecContext(ctx,
		`INSERT INTO secrets(environment_id,key,value_ct,value_nonce,version,created_at,updated_at) VALUES(?,?,?,?,1,?,?)`,
		envID, key, ct, nonce, now, now)
	return mapErr(err)
}
