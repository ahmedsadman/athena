package web

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"athena/internal/audit"
	"athena/internal/store"
	"athena/internal/tokens"
	"athena/internal/validate"
)

const dateFmt = "2 Jan 2006"

// tokenRow is one rendered line of the tokens table.
type tokenRow struct {
	ID                         int64
	Name, Prefix, Env          string
	Created, LastUsed, Expires string
	StatusClass, StatusText    string
	Dim, CanRevoke, CanDelete  bool
	Highlight                  bool
}

// revealedToken is the one-time banner. Plaintext lives only in the response
// that creates the token.
type revealedToken struct {
	ID        int64
	Plaintext string
}

type tokensPage struct {
	Rows     []tokenRow
	Revealed *revealedToken
	OOB      bool // htmx response: also clear the (now stale) dialog
}

type newTokenDialog struct {
	Name, Env, Expiry, CustomDate, IPs string
	Options                            []string
	Hint                               string // "Expires on 5 Mar 2027."
	NameErr, EnvErr, ExpiryErr, IPsErr string
}

type snippetDialog struct {
	ID      int64
	Name    string
	Tab     string
	Tabs    []string
	Snippet string
}

func (s *server) tokenRows(r *http.Request) ([]tokenRow, error) {
	all, err := s.app.Tokens.List(r.Context())
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	rows := make([]tokenRow, 0, len(all))
	for _, t := range all {
		st := t.Status(now)
		row := tokenRow{
			ID: t.ID, Name: t.Name, Prefix: t.DisplayPrefix, Env: t.EnvLabel,
			Created: ago(t.CreatedAt), LastUsed: "never", Expires: "never",
			StatusClass: "tag-" + string(st), StatusText: string(st),
			Dim:       st == tokens.StatusRevoked || st == tokens.StatusExpired,
			CanRevoke: st == tokens.StatusActive || st == tokens.StatusExpiring,
			CanDelete: st == tokens.StatusRevoked || st == tokens.StatusExpired,
		}
		if t.LastUsedAt != nil {
			row.LastUsed = ago(*t.LastUsedAt)
			if t.LastUsedIP != "" {
				row.LastUsed += " · " + t.LastUsedIP
			}
		}
		if t.ExpiresAt != nil {
			row.Expires = t.ExpiresAt.Format(dateFmt)
		}
		if st == tokens.StatusExpiring {
			row.StatusText = fmt.Sprintf("expires in %dd", t.DaysLeft(now))
			row.Highlight = true
		}
		rows = append(rows, row)
	}
	return rows, nil
}

func (s *server) renderTokens(w http.ResponseWriter, r *http.Request, rev *revealedToken) {
	rows, err := s.tokenRows(r)
	if err != nil {
		serverError(w, "list tokens", err)
		return
	}
	s.render(w, r, http.StatusOK, "tokens", tokensPage{Rows: rows, Revealed: rev, OOB: rev != nil && isHTMX(r)})
}

func (s *server) tokensList(w http.ResponseWriter, r *http.Request) { s.renderTokens(w, r, nil) }

// envOptions lists every "project/env" the token form can target.
func (s *server) envOptions(r *http.Request) ([]string, error) {
	projects, err := s.app.Vault.ListProjects(r.Context())
	if err != nil {
		return nil, err
	}
	var out []string
	for _, p := range projects {
		envs, err := s.app.Vault.ListEnvironments(r.Context(), p.ID)
		if err != nil {
			return nil, err
		}
		for _, e := range envs {
			out = append(out, p.Name+"/"+e.Name)
		}
	}
	return out, nil
}

// expiryHint is the "Expires on <date>." line for the preset (empty for
// never and unparsed custom dates).
func expiryHint(expiry, custom string, now time.Time) string {
	t, err := tokens.ExpiryFromPreset(expiry, custom, now)
	if err != nil {
		return ""
	}
	if t == nil {
		return "This token never expires."
	}
	return "Expires on " + t.Format(dateFmt) + "."
}

func (s *server) newTokenDialog(r *http.Request, d newTokenDialog) (newTokenDialog, error) {
	opts, err := s.envOptions(r)
	if err != nil {
		return d, err
	}
	d.Options = opts
	if d.Expiry == "" {
		d.Expiry = "90d"
	}
	d.Hint = expiryHint(d.Expiry, d.CustomDate, time.Now().UTC())
	return d, nil
}

func (s *server) newTokenForm(w http.ResponseWriter, r *http.Request) {
	d, err := s.newTokenDialog(r, newTokenDialog{Env: r.URL.Query().Get("env")})
	if err != nil {
		serverError(w, "token dialog", err)
		return
	}
	s.renderFragment(w, r, http.StatusOK, "dialog_new_token", d)
}

func (s *server) resolveEnv(r *http.Request, project, env string) (int64, error) {
	p, err := s.app.Vault.ProjectByName(r.Context(), project)
	if err != nil {
		return 0, err
	}
	e, err := s.app.Vault.EnvironmentByName(r.Context(), p.ID, env)
	if err != nil {
		return 0, err
	}
	return e.ID, nil
}

func tokenConflict(name string) string { return fmt.Sprintf("A token named %q already exists.", name) }

func (s *server) createToken(w http.ResponseWriter, r *http.Request) {
	d := newTokenDialog{
		Name:       strings.TrimSpace(r.PostFormValue("name")),
		Env:        r.PostFormValue("env"),
		Expiry:     r.PostFormValue("expiry"),
		CustomDate: strings.TrimSpace(r.PostFormValue("custom_date")),
		IPs:        r.PostFormValue("allowed_ips"),
	}
	fail := func(d newTokenDialog) {
		d, err := s.newTokenDialog(r, d)
		if err != nil {
			serverError(w, "token dialog", err)
			return
		}
		// The form targets #main on success; errors belong in the dialog.
		w.Header().Set("HX-Retarget", "#dialog")
		w.Header().Set("HX-Reswap", "innerHTML")
		s.renderFragment(w, r, http.StatusUnprocessableEntity, "dialog_new_token", d)
	}
	if d.Expiry == "" {
		d.Expiry = "90d"
	}
	now := time.Now().UTC()
	exp, err := tokens.ExpiryFromPreset(d.Expiry, d.CustomDate, now)
	if err != nil {
		var ve *validate.Error
		if !errors.As(err, &ve) {
			serverError(w, "expiry", err)
			return
		}
		d.ExpiryErr = ve.Msg
		fail(d)
		return
	}
	cidrs, err := tokens.ParseCIDRList(d.IPs)
	if err != nil {
		var ve *validate.Error
		if !errors.As(err, &ve) {
			serverError(w, "cidrs", err)
			return
		}
		d.IPsErr = ve.Msg
		fail(d)
		return
	}
	projName, envName, _ := strings.Cut(d.Env, "/")
	envID, err := s.resolveEnv(r, projName, envName)
	switch {
	case errors.Is(err, store.ErrNotFound):
		d.EnvErr = "Choose an environment."
		fail(d)
		return
	case err != nil:
		serverError(w, "resolve environment", err)
		return
	}
	label := projName + "/" + envName
	plain, tok, err := s.app.Tokens.Create(r.Context(), tokens.CreateParams{
		Name: d.Name, EnvironmentID: envID, EnvLabel: label, ExpiresAt: exp, AllowedCIDRs: cidrs})
	if err != nil {
		var ve *validate.Error
		switch {
		case errors.Is(err, tokens.ErrConflict):
			d.NameErr = tokenConflict(d.Name)
		case errors.As(err, &ve):
			d.NameErr = ve.Msg
		default:
			serverError(w, "create token", err)
			return
		}
		fail(d)
		return
	}
	expires := "never"
	if exp != nil {
		expires = exp.Format(time.RFC3339)
	}
	s.audit(r, audit.Entry{Event: audit.TokenCreated, Project: projName, Environment: envName,
		Detail: tok.DisplayPrefix, Meta: map[string]any{"name": tok.Name, "env": label, "expires": expires}})
	s.renderTokens(w, r, &revealedToken{ID: tok.ID, Plaintext: plain})
}

// loadToken resolves {id}, writing 404/500 on failure.
func (s *server) loadToken(w http.ResponseWriter, r *http.Request) (tokens.Token, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		notFound(w)
		return tokens.Token{}, false
	}
	t, err := s.app.Tokens.Get(r.Context(), id)
	switch {
	case err == nil:
		return t, true
	case errors.Is(err, store.ErrNotFound):
		notFound(w)
	default:
		serverError(w, "load token", err)
	}
	return tokens.Token{}, false
}

func (s *server) snippetDialog(w http.ResponseWriter, r *http.Request) {
	t, ok := s.loadToken(w, r)
	if !ok {
		return
	}
	tab := r.URL.Query().Get("tab")
	all := snippets(s.app.Cfg.BaseURL.String())
	if _, ok := all[tab]; !ok {
		tab = "github"
	}
	s.renderFragment(w, r, http.StatusOK, "dialog_snippet", snippetDialog{
		ID: t.ID, Name: t.Name, Tab: tab, Tabs: []string{"github", "compose", "curl"}, Snippet: all[tab]})
}

func tokenAudit(t tokens.Token, event string) audit.Entry {
	proj, env, _ := strings.Cut(t.EnvLabel, "/")
	return audit.Entry{Event: event, Project: proj, Environment: env, Detail: t.DisplayPrefix,
		Meta: map[string]any{"name": t.Name, "env": t.EnvLabel}}
}

func (s *server) revokeToken(w http.ResponseWriter, r *http.Request) {
	t, ok := s.loadToken(w, r)
	if !ok {
		return
	}
	if err := s.app.Tokens.Revoke(r.Context(), t.ID, "revoked by admin"); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			notFound(w)
			return
		}
		serverError(w, "revoke token", err)
		return
	}
	if t.RevokedAt == nil {
		s.audit(r, tokenAudit(t, audit.TokenRevoked))
	}
	redirect(w, r, "/tokens")
}

func (s *server) deleteToken(w http.ResponseWriter, r *http.Request) {
	t, ok := s.loadToken(w, r)
	if !ok {
		return
	}
	if err := s.app.Tokens.Delete(r.Context(), t.ID); err != nil {
		switch {
		case errors.Is(err, tokens.ErrStillActive):
			http.Error(w, "Cannot delete: "+tokens.ErrStillActive.Error()+".", http.StatusConflict)
		case errors.Is(err, store.ErrNotFound):
			notFound(w)
		default:
			serverError(w, "delete token", err)
		}
		return
	}
	s.audit(r, tokenAudit(t, audit.TokenDeleted))
	redirect(w, r, "/tokens")
}

func (s *server) registerTokenRoutes(mux *http.ServeMux) {
	s.handle(mux, "GET /tokens", s.tokensList)
	s.handle(mux, "GET /tokens/new", s.newTokenForm)
	s.handle(mux, "POST /tokens", s.createToken)
	s.handle(mux, "GET /tokens/{id}/snippet", s.snippetDialog)
	s.handle(mux, "POST /tokens/{id}/revoke", s.revokeToken)
	s.handle(mux, "POST /tokens/{id}/delete", s.deleteToken)
}
