package vault

import (
	"context"
	"database/sql"
	"sort"

	"athena/internal/crypto"
	"athena/internal/validate"
)

type ImportStatus string

const (
	ImportNew       ImportStatus = "new"
	ImportChanged   ImportStatus = "changed"
	ImportUnchanged ImportStatus = "unchanged"
)

type ImportChange struct {
	Key    string
	Status ImportStatus
}

// DiffImport classifies incoming values against the environment's stored
// secrets: new, then changed, then unchanged, alphabetical within each group.
func (v *Vault) DiffImport(ctx context.Context, envID int64, incoming map[string]string) ([]ImportChange, error) {
	stored, err := v.GetAll(ctx, envID)
	if err != nil {
		return nil, err
	}
	groups := map[ImportStatus][]string{}
	for k, val := range incoming {
		old, ok := stored[k]
		switch {
		case !ok:
			groups[ImportNew] = append(groups[ImportNew], k)
		case old != validate.NormalizeNewlines(val):
			groups[ImportChanged] = append(groups[ImportChanged], k)
		default:
			groups[ImportUnchanged] = append(groups[ImportUnchanged], k)
		}
	}
	var out []ImportChange
	for _, st := range []ImportStatus{ImportNew, ImportChanged, ImportUnchanged} {
		sort.Strings(groups[st])
		for _, k := range groups[st] {
			out = append(out, ImportChange{Key: k, Status: st})
		}
	}
	return out, nil
}

// ApplyImport upserts all values in one transaction. Every entry is validated
// before anything is written. Other secrets in the environment are untouched.
func (v *Vault) ApplyImport(ctx context.Context, envID int64, values map[string]string) (created, updated []string, err error) {
	keys := make([]string, 0, len(values))
	norm := make(map[string]string, len(values))
	for k, val := range values {
		nv, err := checkSecret(k, val)
		if err != nil {
			return nil, nil, err
		}
		norm[k] = nv
		keys = append(keys, k)
	}
	sort.Strings(keys)
	err = v.st.WithTx(ctx, func(tx *sql.Tx) error {
		created, updated = nil, nil
		dek, err := v.dekFor(ctx, tx, envID)
		if err != nil {
			return err
		}
		now := v.ts()
		for _, k := range keys {
			ct, nonce, err := crypto.SealValue(dek, envID, k, []byte(norm[k]))
			if err != nil {
				return err
			}
			res, err := tx.ExecContext(ctx,
				`UPDATE secrets SET value_ct=?, value_nonce=?, version=version+1, updated_at=? WHERE environment_id=? AND key=?`,
				ct, nonce, now, envID, k)
			if err != nil {
				return err
			}
			n, err := res.RowsAffected()
			if err != nil {
				return err
			}
			if n > 0 {
				updated = append(updated, k)
				continue
			}
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO secrets(environment_id,key,value_ct,value_nonce,version,created_at,updated_at) VALUES(?,?,?,?,1,?,?)`,
				envID, k, ct, nonce, now, now); err != nil {
				return mapErr(err)
			}
			created = append(created, k)
		}
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	return created, updated, nil
}

// CopyEnvironment copies every secret from src to an empty dst, re-encrypting
// under dst's DEK, in one transaction.
func (v *Vault) CopyEnvironment(ctx context.Context, srcEnvID, dstEnvID int64) (int, error) {
	count := 0
	err := v.st.WithTx(ctx, func(tx *sql.Tx) error {
		count = 0
		var existing int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM secrets WHERE environment_id=?`, dstEnvID).Scan(&existing); err != nil {
			return err
		}
		srcDEK, err := v.dekFor(ctx, tx, srcEnvID)
		if err != nil {
			return err
		}
		dstDEK, err := v.dekFor(ctx, tx, dstEnvID)
		if err != nil {
			return err
		}
		if existing > 0 {
			return ErrNotEmpty
		}
		type row struct {
			key       string
			ct, nonce []byte
		}
		var rs []row
		rows, err := tx.QueryContext(ctx, `SELECT key,value_ct,value_nonce FROM secrets WHERE environment_id=? ORDER BY key`, srcEnvID)
		if err != nil {
			return err
		}
		for rows.Next() {
			var r row
			if err := rows.Scan(&r.key, &r.ct, &r.nonce); err != nil {
				rows.Close()
				return err
			}
			rs = append(rs, r)
		}
		if err := rows.Close(); err != nil {
			return err
		}
		if err := rows.Err(); err != nil {
			return err
		}
		now := v.ts()
		for _, r := range rs {
			pt, err := crypto.OpenValue(srcDEK, srcEnvID, r.key, r.ct, r.nonce)
			if err != nil {
				return err
			}
			ct, nonce, err := crypto.SealValue(dstDEK, dstEnvID, r.key, pt)
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO secrets(environment_id,key,value_ct,value_nonce,version,created_at,updated_at) VALUES(?,?,?,?,1,?,?)`,
				dstEnvID, r.key, ct, nonce, now, now); err != nil {
				return mapErr(err)
			}
			count++
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return count, nil
}
