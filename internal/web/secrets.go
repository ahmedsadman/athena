package web

import (
	"errors"
	"fmt"
	"net/http"
	"time"

	"athena/internal/audit"
	"athena/internal/validate"
	"athena/internal/vault"
)

// secretRow is the data of the secret_row and secret_edit_row templates.
// Value is set only for reveal and edit responses.
type secretRow struct {
	Base     string // environment path, e.g. /projects/p/envs/dev
	Key      string
	Value    string
	Updated  time.Time
	Revealed bool   // show Value (secret_row)
	Error    string // inline error (secret_edit_row)
	New      bool   // a new-secret row rather than an edit of Key
	Name     string // key input content (edit rows)
}

// rowFor builds the masked row of m in the page's environment.
func rowFor(pp projectPage, m vault.SecretMeta) secretRow {
	return secretRow{Base: envPath(pp.Project.Name, pp.Env.Name), Key: m.Key, Updated: m.UpdatedAt}
}

func ago(t time.Time) string {
	d := time.Since(t)
	switch {
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		return fmt.Sprintf("%dm ago", int(d.Minutes()))
	case d < 48*time.Hour:
		if d < 24*time.Hour {
			return fmt.Sprintf("%dh ago", int(d.Hours()))
		}
		return "1d ago"
	case d < 14*24*time.Hour:
		return fmt.Sprintf("%dd ago", int(d.Hours()/24))
	case d < 60*24*time.Hour:
		return fmt.Sprintf("%dw ago", int(d.Hours()/24/7))
	}
	return t.Format("2006-01-02")
}

func secretConflict(key string) string {
	return fmt.Sprintf("A secret named %q already exists in this environment.", key)
}

// secretError maps a vault/validate error to the inline message of an edit
// row. Key errors carry a suggestion. ok is false for other errors.
func secretError(err error, key string) (string, bool) {
	var ve *validate.Error
	if errors.As(err, &ve) {
		if ve.Field == "key" {
			return ve.Msg + " Suggest: " + validate.SuggestKey(key), true
		}
		return ve.Msg, true
	}
	if errors.Is(err, vault.ErrConflict) {
		return secretConflict(key), true
	}
	return "", false
}

// tablePage loads the data of the secrets table fragment.
func (s *server) tablePage(r *http.Request, p vault.Project, env vault.Environment) (projectPage, error) {
	keys, err := s.app.Vault.ListSecrets(r.Context(), env.ID)
	if err != nil {
		return projectPage{}, err
	}
	n, err := s.app.Tokens.CountActiveForEnvironment(r.Context(), env.ID)
	if err != nil {
		return projectPage{}, err
	}
	return projectPage{Project: p, Env: &env, Keys: keys, Tokens: n}, nil
}

func (s *server) renderTable(w http.ResponseWriter, r *http.Request, status int, p vault.Project, env vault.Environment, adding bool) {
	pp, err := s.tablePage(r, p, env)
	if err != nil {
		serverError(w, "load secrets", err)
		return
	}
	pp.Adding = adding
	s.renderFragment(w, r, status, "secrets_table", pp)
}

// secretCtx resolves {project}, {env} and the {key} path value. It does not
// check that the secret exists; the handlers do.
func (s *server) secretCtx(w http.ResponseWriter, r *http.Request) (vault.Project, vault.Environment, string, bool) {
	p, env, ok := s.loadEnv(w, r)
	if !ok {
		return p, env, "", false
	}
	return p, env, r.PathValue("key"), true
}

// secretValue fetches the secret's value, writing 404/500 on failure.
func (s *server) secretValue(w http.ResponseWriter, r *http.Request, env vault.Environment, key string) (string, bool) {
	v, err := s.app.Vault.GetSecret(r.Context(), env.ID, key)
	switch {
	case err == nil:
		return v, true
	case errors.Is(err, vault.ErrNotFound):
		notFound(w)
	default:
		serverError(w, "get secret", err)
	}
	return "", false
}

func (s *server) meta(w http.ResponseWriter, r *http.Request, env vault.Environment, key string) (vault.SecretMeta, bool) {
	keys, err := s.app.Vault.ListSecrets(r.Context(), env.ID)
	if err != nil {
		serverError(w, "list secrets", err)
		return vault.SecretMeta{}, false
	}
	for _, m := range keys {
		if m.Key == key {
			return m, true
		}
	}
	notFound(w)
	return vault.SecretMeta{}, false
}

func (s *server) auditSecret(r *http.Request, event string, p vault.Project, env vault.Environment, key string, meta map[string]any) {
	s.audit(r, audit.Entry{Event: event, Project: p.Name, Environment: env.Name, Detail: key, Meta: meta})
}

// auditReveal records a secret.revealed event. It fails closed: when the
// audit write fails it answers 500 and returns false, so the value is never
// sent unaudited.
func (s *server) auditReveal(w http.ResponseWriter, r *http.Request, p vault.Project, env vault.Environment, key, via string) bool {
	err := s.auditStrict(r, audit.Entry{Event: audit.SecretRevealed, Project: p.Name, Environment: env.Name,
		Detail: key, Meta: map[string]any{"via": via}})
	if err != nil {
		serverError(w, "audit reveal", err)
		return false
	}
	return true
}

func (s *server) secretNew(w http.ResponseWriter, r *http.Request) {
	p, env, ok := s.loadEnv(w, r)
	if !ok {
		return
	}
	if r.URL.Query().Get("table") != "" {
		s.renderTable(w, r, http.StatusOK, p, env, true)
		return
	}
	s.renderFragment(w, r, http.StatusOK, "secret_edit_row_frag", secretRow{Base: envPath(p.Name, env.Name), New: true})
}

func (s *server) secretsTable(w http.ResponseWriter, r *http.Request) {
	p, env, ok := s.loadEnv(w, r)
	if !ok {
		return
	}
	s.renderTable(w, r, http.StatusOK, p, env, false)
}

func (s *server) secretCreate(w http.ResponseWriter, r *http.Request) {
	p, env, ok := s.loadEnv(w, r)
	if !ok {
		return
	}
	key, value := r.PostFormValue("key"), r.PostFormValue("value")
	fail := func(msg string) {
		// Echoing value is fine: it is the caller's own just-submitted input in
		// the no-store response to a CSRF-protected POST, not a stored-value read.
		// The error row replaces the new-secret row, not the whole table.
		w.Header().Set("HX-Retarget", "#secret-new")
		w.Header().Set("HX-Reswap", "outerHTML")
		s.renderFragment(w, r, http.StatusUnprocessableEntity, "secret_edit_row_frag",
			secretRow{Base: envPath(p.Name, env.Name), New: true, Name: key, Value: value, Error: msg})
	}
	if err := validate.SecretKey(key); err != nil {
		msg, _ := secretError(err, key)
		fail(msg)
		return
	}
	// PutSecret upserts, so refuse an existing key explicitly (metadata only,
	// no decryption).
	keys, err := s.app.Vault.ListSecrets(r.Context(), env.ID)
	if err != nil {
		serverError(w, "list secrets", err)
		return
	}
	for _, m := range keys {
		if m.Key == key {
			fail(secretConflict(key))
			return
		}
	}
	created, err := s.app.Vault.PutSecret(r.Context(), env.ID, key, value)
	if err != nil {
		msg, ok := secretError(err, key)
		if !ok {
			serverError(w, "create secret", err)
			return
		}
		fail(msg)
		return
	}
	if !created {
		fail(secretConflict(key))
		return
	}
	s.auditSecret(r, audit.SecretCreated, p, env, key, nil)
	s.renderTable(w, r, http.StatusOK, p, env, false)
}

func (s *server) secretRow(w http.ResponseWriter, r *http.Request) {
	p, env, key, ok := s.secretCtx(w, r)
	if !ok {
		return
	}
	m, ok := s.meta(w, r, env, key)
	if !ok {
		return
	}
	s.renderFragment(w, r, http.StatusOK, "secret_row_frag",
		secretRow{Base: envPath(p.Name, env.Name), Key: m.Key, Updated: m.UpdatedAt})
}

func (s *server) secretReveal(w http.ResponseWriter, r *http.Request) {
	p, env, key, ok := s.secretCtx(w, r)
	if !ok {
		return
	}
	v, ok := s.secretValue(w, r, env, key)
	if !ok {
		return
	}
	m, ok := s.meta(w, r, env, key)
	if !ok {
		return
	}
	if !s.auditReveal(w, r, p, env, key, "reveal") {
		return
	}
	s.renderFragment(w, r, http.StatusOK, "secret_row_frag",
		secretRow{Base: envPath(p.Name, env.Name), Key: key, Value: v, Updated: m.UpdatedAt, Revealed: true})
}

func (s *server) secretCopy(w http.ResponseWriter, r *http.Request) {
	p, env, key, ok := s.secretCtx(w, r)
	if !ok {
		return
	}
	v, ok := s.secretValue(w, r, env, key)
	if !ok {
		return
	}
	if !s.auditReveal(w, r, p, env, key, "copy") {
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write([]byte(v)) //nolint:gosec // served as text/plain (with nosniff), the decrypted secret itself
}

func (s *server) secretEdit(w http.ResponseWriter, r *http.Request) {
	p, env, key, ok := s.secretCtx(w, r)
	if !ok {
		return
	}
	v, ok := s.secretValue(w, r, env, key)
	if !ok {
		return
	}
	if !s.auditReveal(w, r, p, env, key, "edit") {
		return
	}
	s.renderFragment(w, r, http.StatusOK, "secret_edit_row_frag",
		secretRow{Base: envPath(p.Name, env.Name), Key: key, Name: key, Value: v})
}

func (s *server) secretUpdate(w http.ResponseWriter, r *http.Request) {
	p, env, key, ok := s.secretCtx(w, r)
	if !ok {
		return
	}
	old, ok := s.secretValue(w, r, env, key)
	if !ok {
		return
	}
	newKey, value := r.PostFormValue("key"), r.PostFormValue("value")
	base := envPath(p.Name, env.Name)
	fail := func(msg string) {
		// Echoes the caller's own just-submitted value (no-store response to a
		// CSRF-protected POST), not a stored-value read.
		s.renderFragment(w, r, http.StatusUnprocessableEntity, "secret_edit_row_frag",
			secretRow{Base: base, Key: key, Name: newKey, Value: value, Error: msg})
	}
	renamed := newKey != key
	changed := validate.NormalizeNewlines(value) != old
	if !renamed && !changed {
		m, ok := s.meta(w, r, env, key)
		if !ok {
			return
		}
		s.renderFragment(w, r, http.StatusOK, "secret_row_frag", secretRow{Base: base, Key: m.Key, Updated: m.UpdatedAt})
		return
	}
	if err := s.app.Vault.UpdateSecret(r.Context(), env.ID, key, newKey, value); err != nil {
		if errors.Is(err, vault.ErrNotFound) {
			notFound(w)
			return
		}
		msg, ok := secretError(err, newKey)
		if !ok {
			serverError(w, "update secret", err)
			return
		}
		fail(msg)
		return
	}
	if renamed {
		s.auditSecret(r, audit.SecretRenamed, p, env, newKey, map[string]any{"old": key, "new": newKey})
	}
	if changed {
		s.auditSecret(r, audit.SecretUpdated, p, env, newKey, nil)
	}
	m, ok := s.meta(w, r, env, newKey)
	if !ok {
		return
	}
	s.renderFragment(w, r, http.StatusOK, "secret_row_frag", secretRow{Base: base, Key: m.Key, Updated: m.UpdatedAt})
}

func (s *server) secretDelete(w http.ResponseWriter, r *http.Request) {
	p, env, key, ok := s.secretCtx(w, r)
	if !ok {
		return
	}
	if err := s.app.Vault.DeleteSecret(r.Context(), env.ID, key); err != nil {
		if errors.Is(err, vault.ErrNotFound) {
			notFound(w)
			return
		}
		serverError(w, "delete secret", err)
		return
	}
	s.auditSecret(r, audit.SecretDeleted, p, env, key, nil)
	s.renderTable(w, r, http.StatusOK, p, env, false)
}

func (s *server) registerSecretRoutes(mux *http.ServeMux) {
	const P = "/projects/{project}/envs/{env}/secrets"
	s.handle(mux, "GET "+P, s.secretsTable)
	s.handle(mux, "GET "+P+"/new", s.secretNew)
	s.handle(mux, "POST "+P, s.secretCreate)
	s.handle(mux, "GET "+P+"/{key}/row", s.secretRow)
	s.handle(mux, "POST "+P+"/{key}/reveal", s.secretReveal)
	s.handle(mux, "POST "+P+"/{key}/copy", s.secretCopy)
	s.handle(mux, "POST "+P+"/{key}/edit", s.secretEdit)
	s.handle(mux, "POST "+P+"/{key}", s.secretUpdate)
	s.handle(mux, "POST "+P+"/{key}/delete", s.secretDelete)
}
