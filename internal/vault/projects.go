package vault

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"athena/internal/crypto"
	"athena/internal/store"
	"athena/internal/validate"
)

// insertEnv inserts an environment with a fresh DEK wrapped by the active key.
func (v *Vault) insertEnv(ctx context.Context, tx *sql.Tx, mk *crypto.MasterKey, projectID int64, name string) (Environment, error) {
	now := v.ts()
	res, err := tx.ExecContext(ctx,
		`INSERT INTO environments(project_id,name,dek_ct,dek_nonce,created_at,updated_at) VALUES(?,?,x'',x'',?,?)`,
		projectID, name, now, now)
	if err != nil {
		return Environment{}, mapErr(err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return Environment{}, err
	}
	ct, nonce, err := mk.WrapDEK(id, crypto.NewDEK())
	if err != nil {
		return Environment{}, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE environments SET dek_ct=?, dek_nonce=? WHERE id=?`, ct, nonce, id); err != nil {
		return Environment{}, err
	}
	return Environment{ID: id, ProjectID: projectID, Name: name, CreatedAt: store.Time(now), UpdatedAt: store.Time(now)}, nil
}

func (v *Vault) CreateProject(ctx context.Context, name string, envNames []string) (Project, error) {
	if err := validate.Name("project", name); err != nil {
		return Project{}, err
	}
	for _, e := range envNames {
		if err := validate.Name("environment", e); err != nil {
			return Project{}, err
		}
	}
	var p Project
	err := v.st.WithTx(ctx, func(tx *sql.Tx) error {
		mk, err := store.ActiveKey(ctx, tx, v.ring)
		if err != nil {
			return err
		}
		now := v.ts()
		res, err := tx.ExecContext(ctx, `INSERT INTO projects(name,created_at,updated_at) VALUES(?,?,?)`, name, now, now)
		if err != nil {
			return mapErr(err)
		}
		id, err := res.LastInsertId()
		if err != nil {
			return err
		}
		for _, e := range envNames {
			if _, err := v.insertEnv(ctx, tx, mk, id, e); err != nil {
				return err
			}
		}
		p = Project{ID: id, Name: name, CreatedAt: store.Time(now), UpdatedAt: store.Time(now)}
		return nil
	})
	if err != nil {
		return Project{}, err
	}
	return p, nil
}

func (v *Vault) ListProjects(ctx context.Context) ([]Project, error) {
	rows, err := v.st.DB.QueryContext(ctx, `SELECT id,name,created_at,updated_at FROM projects ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Project
	for rows.Next() {
		var p Project
		var c, u int64
		if err := rows.Scan(&p.ID, &p.Name, &c, &u); err != nil {
			return nil, err
		}
		p.CreatedAt, p.UpdatedAt = store.Time(c), store.Time(u)
		out = append(out, p)
	}
	return out, rows.Err()
}

func (v *Vault) ProjectByName(ctx context.Context, name string) (Project, error) {
	var p Project
	var c, u int64
	err := v.st.DB.QueryRowContext(ctx, `SELECT id,name,created_at,updated_at FROM projects WHERE name=?`, name).Scan(&p.ID, &p.Name, &c, &u)
	if err != nil {
		return Project{}, mapErr(err)
	}
	p.CreatedAt, p.UpdatedAt = store.Time(c), store.Time(u)
	return p, nil
}

func (v *Vault) RenameProject(ctx context.Context, id int64, newName string) error {
	if err := validate.Name("project", newName); err != nil {
		return err
	}
	return v.st.WithTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE projects SET name=?, updated_at=? WHERE id=?`, newName, v.ts(), id)
		if err != nil {
			return mapErr(err)
		}
		if err := needRow(res); err != nil {
			return err
		}
		return relabelTokens(ctx, tx, `SELECT id FROM environments WHERE project_id=?`, id)
	})
}

// relabelTokens refreshes the denormalised "project/env" label of tokens bound
// to the environments selected by scope. Tokens of deleted environments have a
// NULL environment_id and keep their historical label.
func relabelTokens(ctx context.Context, tx *sql.Tx, scope string, args ...any) error {
	//nolint:gosec // scope is a fixed SQL fragment; values are bound as args
	_, err := tx.ExecContext(ctx,
		`UPDATE tokens SET env_label=(SELECT p.name||'/'||e.name FROM environments e JOIN projects p ON p.id=e.project_id WHERE e.id=tokens.environment_id)
		 WHERE environment_id IN (`+scope+`)`, args...)
	return err
}

func needRow(res sql.Result) error {
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (v *Vault) CreateEnvironment(ctx context.Context, projectID int64, name string) (Environment, error) {
	if err := validate.Name("environment", name); err != nil {
		return Environment{}, err
	}
	var e Environment
	err := v.st.WithTx(ctx, func(tx *sql.Tx) error {
		var one int
		if err := tx.QueryRowContext(ctx, `SELECT 1 FROM projects WHERE id=?`, projectID).Scan(&one); err != nil {
			return mapErr(err)
		}
		mk, err := store.ActiveKey(ctx, tx, v.ring)
		if err != nil {
			return err
		}
		e, err = v.insertEnv(ctx, tx, mk, projectID, name)
		return err
	})
	if err != nil {
		return Environment{}, err
	}
	return e, nil
}

const envCols = `id,project_id,name,created_at,updated_at`

func scanEnv(s store.RowScanner) (Environment, error) {
	var e Environment
	var c, u int64
	if err := s.Scan(&e.ID, &e.ProjectID, &e.Name, &c, &u); err != nil {
		return Environment{}, err
	}
	e.CreatedAt, e.UpdatedAt = store.Time(c), store.Time(u)
	return e, nil
}

func (v *Vault) ListEnvironments(ctx context.Context, projectID int64) ([]Environment, error) {
	rows, err := v.st.DB.QueryContext(ctx, `SELECT `+envCols+` FROM environments WHERE project_id=? ORDER BY created_at, id`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Environment
	for rows.Next() {
		e, err := scanEnv(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func (v *Vault) EnvironmentByName(ctx context.Context, projectID int64, name string) (Environment, error) {
	e, err := scanEnv(v.st.DB.QueryRowContext(ctx, `SELECT `+envCols+` FROM environments WHERE project_id=? AND name=?`, projectID, name))
	return e, mapErr(err)
}

func (v *Vault) EnvironmentPath(ctx context.Context, envID int64) (project, env string, err error) {
	err = v.st.DB.QueryRowContext(ctx,
		`SELECT p.name,e.name FROM environments e JOIN projects p ON p.id=e.project_id WHERE e.id=?`, envID).Scan(&project, &env)
	return project, env, mapErr(err)
}

// EnvPath names an environment by its project.
type EnvPath struct {
	ID           int64
	Project, Env string
}

// ListEnvironmentPaths lists every environment ordered by project name, then
// by creation (the sidebar and tab order).
func (v *Vault) ListEnvironmentPaths(ctx context.Context) ([]EnvPath, error) {
	rows, err := v.st.DB.QueryContext(ctx,
		`SELECT e.id,p.name,e.name FROM environments e JOIN projects p ON p.id=e.project_id ORDER BY p.name, e.created_at, e.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []EnvPath
	for rows.Next() {
		var ep EnvPath
		if err := rows.Scan(&ep.ID, &ep.Project, &ep.Env); err != nil {
			return nil, err
		}
		out = append(out, ep)
	}
	return out, rows.Err()
}

func (v *Vault) RenameEnvironment(ctx context.Context, id int64, newName string) error {
	if err := validate.Name("environment", newName); err != nil {
		return err
	}
	return v.st.WithTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE environments SET name=?, updated_at=? WHERE id=?`, newName, v.ts(), id)
		if err != nil {
			return mapErr(err)
		}
		if err := needRow(res); err != nil {
			return err
		}
		return relabelTokens(ctx, tx, `SELECT ?`, id)
	})
}

// envScope selects the environments affected by a deletion or impact query.
func envScope(projectID int64, envID *int64) (string, []any) {
	if envID != nil {
		return `SELECT id FROM environments WHERE id=? AND project_id=?`, []any{*envID, projectID}
	}
	return `SELECT id FROM environments WHERE project_id=?`, []any{projectID}
}

func impact(ctx context.Context, q store.Querier, scope string, args []any) (DeleteSummary, error) {
	var s DeleteSummary
	if err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM secrets WHERE environment_id IN (`+scope+`)`, args...).Scan(&s.Secrets); err != nil {
		return s, err
	}
	err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM tokens WHERE revoked_at IS NULL AND environment_id IN (`+scope+`)`, args...).Scan(&s.Tokens)
	return s, err
}

func (v *Vault) DeletionImpact(ctx context.Context, projectID int64, envID *int64) (DeleteSummary, error) {
	scope, args := envScope(projectID, envID)
	return impact(ctx, v.st.DB, scope, args)
}

// deleteScope revokes active tokens, then deletes the environments (or the
// project) in one transaction.
func (v *Vault) deleteScope(ctx context.Context, projectID int64, envID *int64, deleteProject bool) (DeleteSummary, error) {
	var sum DeleteSummary
	err := v.st.WithTx(ctx, func(tx *sql.Tx) error {
		var one int
		if err := tx.QueryRowContext(ctx, `SELECT 1 FROM projects WHERE id=?`, projectID).Scan(&one); err != nil {
			return mapErr(err)
		}
		scope, args := envScope(projectID, envID)
		if envID != nil {
			if err := tx.QueryRowContext(ctx, scope, args...).Scan(&one); err != nil {
				return mapErr(err)
			}
		}
		var err error
		if sum, err = impact(ctx, tx, scope, args); err != nil {
			return err
		}
		upd := append([]any{v.ts()}, args...)
		//nolint:gosec // scope is a fixed SQL fragment from envScope; values are bound as args
		if _, err := tx.ExecContext(ctx,
			`UPDATE tokens SET revoked_at=?, revoke_reason='environment deleted',
			 env_label=(SELECT p.name||'/'||e.name FROM environments e JOIN projects p ON p.id=e.project_id WHERE e.id=tokens.environment_id)
			 WHERE revoked_at IS NULL AND environment_id IN (`+scope+`)`, upd...); err != nil {
			return err
		}
		if deleteProject {
			_, err = tx.ExecContext(ctx, `DELETE FROM projects WHERE id=?`, projectID)
		} else {
			_, err = tx.ExecContext(ctx, `DELETE FROM environments WHERE id=?`, *envID)
		}
		return err
	})
	if err != nil {
		return DeleteSummary{}, err
	}
	return sum, nil
}

func (v *Vault) DeleteProject(ctx context.Context, id int64) (DeleteSummary, error) {
	return v.deleteScope(ctx, id, nil, true)
}

func (v *Vault) DeleteEnvironment(ctx context.Context, id int64) (DeleteSummary, error) {
	var pid int64
	err := v.st.DB.QueryRowContext(ctx, `SELECT project_id FROM environments WHERE id=?`, id).Scan(&pid)
	if err != nil {
		return DeleteSummary{}, mapErr(err)
	}
	s, err := v.deleteScope(ctx, pid, &id, false)
	if errors.Is(err, ErrNotFound) {
		return DeleteSummary{}, ErrNotFound
	}
	if err != nil {
		return DeleteSummary{}, fmt.Errorf("delete environment: %w", err)
	}
	return s, nil
}
