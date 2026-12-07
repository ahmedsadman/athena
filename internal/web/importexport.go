package web

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"path"
	"strings"
	"unicode/utf8"

	"athena/internal/audit"
	"athena/internal/dotenv"
	"athena/internal/validate"
	"athena/internal/vault"
)

const (
	maxImportBytes = 1 << 20
	maxImportBody  = maxImportBytes + 64<<10
	maxImportKeys  = 1000
	importGone     = "Import expired, upload again"
)

// pendingImport is a parsed upload awaiting confirmation. It lives in memory
// only; values are never rendered into the preview.
type pendingImport struct {
	EnvID  int64
	Source string // file name or "pasted text"
	Values map[string]string
}

type importPage struct {
	Project vault.Project
	Env     vault.Environment
	Base    string
	Errors  []string
	Text    string // the caller's own pasted text, echoed on a line-error re-render
}

type importRow struct {
	Key, Status string
	Checked     bool
}

type previewPage struct {
	Project  vault.Project
	Env      vault.Environment
	Base     string
	ID       string
	Source   string
	Total    int
	Selected int
	Rows     []importRow
	Error    string
}

type compareData struct {
	Key, Current, New string
}

type copyDialog struct {
	Action  string
	Options []string
	Error   string
}

func (s *server) importForm(w http.ResponseWriter, r *http.Request) {
	p, env, ok := s.loadEnv(w, r)
	if !ok {
		return
	}
	s.render(w, r, http.StatusOK, "import", importPage{Project: p, Env: env, Base: envPath(p.Name, env.Name)})
}

// uploadedText returns the import text and its source label. A non-empty file
// wins over the textarea. status is non-zero when the request must be refused.
func uploadedText(r *http.Request) (data []byte, source string, status int, msg string) {
	// maxMemory covers the whole capped body, so no part ever spills to a temp
	// file (the container root filesystem is read-only).
	if err := r.ParseMultipartForm(maxImportBody); err != nil && !errors.Is(err, http.ErrNotMultipart) { //nolint:gosec // request body is capped by http.MaxBytesReader in the route middleware
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return nil, "", http.StatusUnprocessableEntity, "The file is too large (max 1 MiB)."
		}
		return nil, "", http.StatusUnprocessableEntity, "Could not read the upload."
	}
	if f, hdr, err := r.FormFile("file"); err == nil {
		defer f.Close()
		if hdr.Size > maxImportBytes {
			return nil, "", http.StatusUnprocessableEntity, "The file is too large (max 1 MiB)."
		}
		buf, err := io.ReadAll(io.LimitReader(f, maxImportBytes+1))
		if err != nil {
			return nil, "", http.StatusUnprocessableEntity, "Could not read the file."
		}
		if len(buf) > maxImportBytes {
			return nil, "", http.StatusUnprocessableEntity, "The file is too large (max 1 MiB)."
		}
		if len(buf) > 0 {
			name := path.Base(strings.ReplaceAll(hdr.Filename, `\`, "/"))
			if name == "" || name == "." || name == "/" || !utf8.ValidString(name) {
				name = "uploaded file"
			}
			if len(name) > 100 {
				name = name[:100]
			}
			return buf, name, 0, ""
		}
	}
	text := r.PostFormValue("text")
	if len(text) > maxImportBytes {
		return nil, "", http.StatusUnprocessableEntity, "The text is too large (max 1 MiB)."
	}
	return []byte(text), "pasted text", 0, ""
}

func (s *server) importUpload(w http.ResponseWriter, r *http.Request) {
	p, env, ok := s.loadEnv(w, r)
	if !ok {
		return
	}
	pg := importPage{Project: p, Env: env, Base: envPath(p.Name, env.Name)}
	data, source, status, msg := uploadedText(r)
	if status != 0 {
		pg.Errors = []string{msg}
		s.render(w, r, status, "import", pg)
		return
	}
	if source == "pasted text" {
		pg.Text = string(data)
	}
	res := dotenv.Parse(data)
	switch {
	case len(res.Errors) > 0:
		for _, e := range res.Errors {
			pg.Errors = append(pg.Errors, fmt.Sprintf("Line %d: %s", e.Line, e.Msg))
		}
	case len(res.Pairs) == 0:
		pg.Errors = []string{"No keys found. Choose a .env file or paste KEY=value lines."}
	case len(res.Pairs) > maxImportKeys:
		pg.Errors = []string{fmt.Sprintf("Too many keys: %d found, the limit is %d.", len(res.Pairs), maxImportKeys)}
	}
	if len(pg.Errors) > 0 {
		s.render(w, r, http.StatusUnprocessableEntity, "import", pg)
		return
	}
	pi := pendingImport{EnvID: env.ID, Source: source, Values: res.Map()}
	id := s.imports.Put(sessionFrom(r).IDHash, pi)
	s.renderPreview(w, r, http.StatusOK, p, env, id, pi, "")
}

func (s *server) renderPreview(w http.ResponseWriter, r *http.Request, status int, p vault.Project, env vault.Environment, id string, pi pendingImport, msg string) {
	diff, err := s.app.Vault.DiffImport(r.Context(), env.ID, pi.Values)
	if err != nil {
		serverError(w, "diff import", err)
		return
	}
	pg := previewPage{Project: p, Env: env, Base: envPath(p.Name, env.Name), ID: id, Source: pi.Source,
		Total: len(pi.Values), Error: msg}
	for _, c := range diff {
		row := importRow{Key: c.Key, Status: string(c.Status), Checked: c.Status != vault.ImportUnchanged}
		if row.Checked {
			pg.Selected++
		}
		pg.Rows = append(pg.Rows, row)
	}
	s.render(w, r, status, "import_preview", pg)
}

// loadImport resolves the pending import {id} of the current session for env.
func (s *server) loadImport(w http.ResponseWriter, r *http.Request, env vault.Environment) (pendingImport, string, bool) {
	id := r.PathValue("id")
	pi, ok := s.imports.Get(sessionFrom(r).IDHash, id)
	if !ok || pi.EnvID != env.ID {
		if isHTMX(r) {
			// 404 stays the status; app.js swaps it because HX-Retarget is set.
			w.Header().Set("HX-Retarget", "#main")
			w.Header().Set("HX-Reswap", "innerHTML")
			s.renderFragment(w, r, http.StatusNotFound, "import_gone", envPath(r.PathValue("project"), r.PathValue("env")))
			return pendingImport{}, "", false
		}
		http.Error(w, importGone, http.StatusNotFound)
		return pendingImport{}, "", false
	}
	return pi, id, true
}

func (s *server) importCompare(w http.ResponseWriter, r *http.Request) {
	p, env, ok := s.loadEnv(w, r)
	if !ok {
		return
	}
	pi, _, ok := s.loadImport(w, r, env)
	if !ok {
		return
	}
	key := r.PathValue("key")
	newVal, ok := pi.Values[key]
	if !ok {
		notFound(w)
		return
	}
	cur, ok := s.secretValue(w, r, env, key)
	if !ok {
		return
	}
	if !s.auditReveal(w, r, p, env, key, "compare") {
		return
	}
	s.renderFragment(w, r, http.StatusOK, "import_compare",
		compareData{Key: key, Current: cur, New: validate.NormalizeNewlines(newVal)})
}

func (s *server) importConfirm(w http.ResponseWriter, r *http.Request) {
	p, env, ok := s.loadEnv(w, r)
	if !ok {
		return
	}
	pi, id, ok := s.loadImport(w, r, env)
	if !ok {
		return
	}
	diff, err := s.app.Vault.DiffImport(r.Context(), env.ID, pi.Values)
	if err != nil {
		serverError(w, "diff import", err)
		return
	}
	eligible := map[string]bool{}
	for _, c := range diff {
		if c.Status != vault.ImportUnchanged {
			eligible[c.Key] = true
		}
	}
	chosen := map[string]string{}
	_ = r.ParseForm()
	for _, k := range r.PostForm["keys"] {
		if eligible[k] {
			chosen[k] = pi.Values[k]
		}
	}
	if len(chosen) == 0 {
		s.renderPreview(w, r, http.StatusUnprocessableEntity, p, env, id, pi, "Select at least one key to import.")
		return
	}
	created, updated, err := s.app.Vault.ApplyImport(r.Context(), env.ID, chosen)
	if err != nil {
		var ve *validate.Error
		if errors.As(err, &ve) {
			s.renderPreview(w, r, http.StatusUnprocessableEntity, p, env, id, pi, ve.Msg)
			return
		}
		serverError(w, "apply import", err)
		return
	}
	s.imports.Delete(sessionFrom(r).IDHash, id)
	s.audit(r, audit.Entry{Event: audit.EnvImported, Project: p.Name, Environment: env.Name,
		Meta: map[string]any{"created": created, "updated": updated}})
	redirect(w, r, envPath(p.Name, env.Name))
}

func (s *server) exportEnv(w http.ResponseWriter, r *http.Request) {
	p, env, ok := s.loadEnv(w, r)
	if !ok {
		return
	}
	all, err := s.app.Vault.GetAll(r.Context(), env.ID)
	if err != nil {
		serverError(w, "export", err)
		return
	}
	// Fail closed: the export reveals every value, so it must be audited first.
	if err := s.auditStrict(r, audit.Entry{Event: audit.EnvExported, Project: p.Name, Environment: env.Name,
		Meta: map[string]any{"count": len(all)}}); err != nil {
		serverError(w, "audit export", err)
		return
	}
	h := w.Header()
	h.Set("Content-Type", "text/plain; charset=utf-8")
	h.Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", p.Name+"-"+env.Name+".env"))
	h.Set("Cache-Control", "no-store")
	_, _ = w.Write(dotenv.Marshal(all))
}

// copyTarget loads the environment and answers 409 unless it is empty.
func (s *server) copyTarget(w http.ResponseWriter, r *http.Request) (vault.Project, vault.Environment, bool) {
	p, env, ok := s.loadEnv(w, r)
	if !ok {
		return p, env, false
	}
	keys, err := s.app.Vault.ListSecrets(r.Context(), env.ID)
	if err != nil {
		serverError(w, "list secrets", err)
		return p, env, false
	}
	if len(keys) > 0 {
		http.Error(w, "Environment is not empty", http.StatusConflict)
		return p, env, false
	}
	return p, env, true
}

func (s *server) renderCopy(w http.ResponseWriter, r *http.Request, status int, p vault.Project, env vault.Environment, msg string) {
	projects, err := s.app.Vault.ListProjects(r.Context())
	if err != nil {
		serverError(w, "list projects", err)
		return
	}
	d := copyDialog{Action: envPath(p.Name, env.Name) + "/copy", Error: msg}
	for _, op := range projects {
		envs, err := s.app.Vault.ListEnvironments(r.Context(), op.ID)
		if err != nil {
			serverError(w, "list environments", err)
			return
		}
		for _, oe := range envs {
			if oe.ID != env.ID {
				d.Options = append(d.Options, op.Name+"/"+oe.Name)
			}
		}
	}
	s.renderFragment(w, r, status, "dialog_copy_env", d)
}

func (s *server) copyDialog(w http.ResponseWriter, r *http.Request) {
	p, env, ok := s.copyTarget(w, r)
	if !ok {
		return
	}
	s.renderCopy(w, r, http.StatusOK, p, env, "")
}

func (s *server) copyEnv(w http.ResponseWriter, r *http.Request) {
	p, env, ok := s.copyTarget(w, r)
	if !ok {
		return
	}
	from := r.PostFormValue("from")
	pn, en, found := strings.Cut(from, "/")
	if !found {
		s.renderCopy(w, r, http.StatusUnprocessableEntity, p, env, "Choose an environment to copy from.")
		return
	}
	src, err := s.lookupEnv(r, pn, en)
	if errors.Is(err, vault.ErrNotFound) || (err == nil && src.ID == env.ID) {
		s.renderCopy(w, r, http.StatusUnprocessableEntity, p, env, "Choose an environment to copy from.")
		return
	}
	if err != nil {
		serverError(w, "load source environment", err)
		return
	}
	if _, err := s.app.Vault.CopyEnvironment(r.Context(), src.ID, env.ID); err != nil {
		if errors.Is(err, vault.ErrNotEmpty) {
			http.Error(w, "Environment is not empty", http.StatusConflict)
			return
		}
		serverError(w, "copy environment", err)
		return
	}
	s.audit(r, audit.Entry{Event: audit.EnvironmentCopied, Project: p.Name, Environment: env.Name,
		Meta: map[string]any{"from": from}})
	redirect(w, r, envPath(p.Name, env.Name))
}

func (s *server) lookupEnv(r *http.Request, project, env string) (vault.Environment, error) {
	p, err := s.app.Vault.ProjectByName(r.Context(), project)
	if err != nil {
		return vault.Environment{}, err
	}
	return s.app.Vault.EnvironmentByName(r.Context(), p.ID, env)
}

func (s *server) registerImportRoutes(mux *http.ServeMux) {
	const P = "/projects/{project}/envs/{env}"
	s.handle(mux, "GET "+P+"/import", s.importForm)
	s.handleLimit(mux, "POST "+P+"/import", maxImportBody, s.importUpload)
	s.handle(mux, "POST "+P+"/import/{id}/compare/{key}", s.importCompare)
	s.handle(mux, "POST "+P+"/import/{id}/confirm", s.importConfirm)
	s.handle(mux, "POST "+P+"/export", s.exportEnv)
	s.handle(mux, "GET "+P+"/copy", s.copyDialog)
	s.handle(mux, "POST "+P+"/copy", s.copyEnv)
}
