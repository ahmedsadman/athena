package web

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"athena/internal/audit"
	"athena/internal/validate"
	"athena/internal/vault"
)

// projectPage is the Data of the "project" page (project and environment
// screens). Env is nil when the project has no environments.
type projectPage struct {
	Project vault.Project
	Envs    []vault.Environment
	Env     *vault.Environment
	Keys    []vault.SecretMeta // key names only; values are never rendered
	Tokens  int                // active tokens that can read Env
	Adding  bool               // secrets table fragment opens with a new-secret row
}

// nameDialog is the data of the new-project and new-environment dialogs.
// Envs (the comma list of environments) is used by new-project only.
type nameDialog struct {
	Action, Name, Envs, Error string
}

type renameDialog struct {
	Title, Action, Value, Error string
}

type deleteDialog struct {
	Title, Action, Confirm, Button, Error string
	Secrets, Tokens                       int
}

func projectPath(name string) string { return "/projects/" + url.PathEscape(name) }

func envPath(project, env string) string {
	return projectPath(project) + "/envs/" + url.PathEscape(env)
}

// loadProject resolves the {project} path value, writing 404/500 on failure.
func (s *server) loadProject(w http.ResponseWriter, r *http.Request) (vault.Project, bool) {
	p, err := s.app.Vault.ProjectByName(r.Context(), r.PathValue("project"))
	if err != nil {
		s.fail(w, "load project", err)
		return vault.Project{}, false
	}
	return p, true
}

// envByNames resolves an environment by project and environment name
// (ErrNotFound when either is missing).
func (s *server) envByNames(ctx context.Context, project, env string) (vault.Project, vault.Environment, error) {
	p, err := s.app.Vault.ProjectByName(ctx, project)
	if err != nil {
		return vault.Project{}, vault.Environment{}, err
	}
	e, err := s.app.Vault.EnvironmentByName(ctx, p.ID, env)
	return p, e, err
}

// envLabels lists every environment as "project/env", in sidebar order,
// leaving out the environment with ID skip (0 skips none).
func (s *server) envLabels(ctx context.Context, skip int64) ([]string, error) {
	paths, err := s.app.Vault.ListEnvironmentPaths(ctx)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, ep := range paths {
		if ep.ID != skip {
			out = append(out, ep.Project+"/"+ep.Env)
		}
	}
	return out, nil
}

// loadEnv resolves {project} and {env}, writing 404/500 on failure.
func (s *server) loadEnv(w http.ResponseWriter, r *http.Request) (vault.Project, vault.Environment, bool) {
	p, env, err := s.envByNames(r.Context(), r.PathValue("project"), r.PathValue("env"))
	if err != nil {
		s.fail(w, "load environment", err)
		return vault.Project{}, vault.Environment{}, false
	}
	return p, env, true
}

// formError maps a vault error to the inline message of a 422 dialog.
// conflict is the message for ErrConflict. ok is false for other errors.
func formError(err error, conflict string) (string, bool) {
	var ve *validate.Error
	switch {
	case errors.As(err, &ve):
		return ve.Msg, true
	case errors.Is(err, vault.ErrConflict):
		return conflict, true
	}
	return "", false
}

func projectConflict(name string) string {
	return fmt.Sprintf("A project named %q already exists.", name)
}

func envConflict(name string) string {
	return fmt.Sprintf("An environment named %q already exists in this project.", name)
}

// splitEnvs splits a comma list, trimming spaces and dropping empties.
func splitEnvs(s string) []string {
	var out []string
	seen := map[string]bool{}
	for _, part := range strings.Split(s, ",") {
		if part = strings.TrimSpace(part); part != "" && !seen[part] {
			seen[part] = true
			out = append(out, part)
		}
	}
	return out
}

// home redirects to the first environment of the first project, or shows the
// empty state.
func (s *server) home(w http.ResponseWriter, r *http.Request) {
	projects, err := s.app.Vault.ListProjects(r.Context())
	if err != nil {
		serverError(w, "list projects", err)
		return
	}
	if len(projects) == 0 {
		s.renderPage(w, r, http.StatusOK, "empty", nil, []vault.Project{})
		return
	}
	if p := projects[0]; !s.redirectToFirstEnv(w, r, p) {
		http.Redirect(w, r, projectPath(p.Name), http.StatusSeeOther)
	}
}

// redirectToFirstEnv sends the browser to p's first environment. It returns
// false, having written nothing, when p has no environments.
func (s *server) redirectToFirstEnv(w http.ResponseWriter, r *http.Request, p vault.Project) bool {
	envs, err := s.app.Vault.ListEnvironments(r.Context(), p.ID)
	if err != nil {
		serverError(w, "list environments", err)
		return true
	}
	if len(envs) == 0 {
		return false
	}
	http.Redirect(w, r, envPath(p.Name, envs[0].Name), http.StatusSeeOther)
	return true
}

func (s *server) projectPage(w http.ResponseWriter, r *http.Request) {
	p, ok := s.loadProject(w, r)
	if !ok {
		return
	}
	if !s.redirectToFirstEnv(w, r, p) {
		s.render(w, r, http.StatusOK, "project", projectPage{Project: p})
	}
}

func (s *server) envPage(w http.ResponseWriter, r *http.Request) {
	p, env, ok := s.loadEnv(w, r)
	if !ok {
		return
	}
	envs, err := s.app.Vault.ListEnvironments(r.Context(), p.ID)
	if err != nil {
		serverError(w, "list environments", err)
		return
	}
	pp, err := s.tablePage(r, p, env)
	if err != nil {
		serverError(w, "load secrets", err)
		return
	}
	pp.Envs = envs
	s.render(w, r, http.StatusOK, "project", pp)
}

// ---- dialogs ----

func projectRename(p vault.Project, value, msg string) renameDialog {
	return renameDialog{Title: fmt.Sprintf("Rename project %q", p.Name), Action: projectPath(p.Name) + "/rename",
		Value: value, Error: msg}
}

func envRename(p vault.Project, env vault.Environment, value, msg string) renameDialog {
	return renameDialog{Title: fmt.Sprintf("Rename environment %q", env.Name), Action: envPath(p.Name, env.Name) + "/rename",
		Value: value, Error: msg}
}

func (s *server) newProjectDialog(w http.ResponseWriter, r *http.Request) {
	s.renderFragment(w, r, http.StatusOK, "dialog_new_project", nameDialog{Envs: "dev, staging, prod"})
}

func (s *server) newEnvDialog(w http.ResponseWriter, r *http.Request) {
	p, ok := s.loadProject(w, r)
	if !ok {
		return
	}
	s.renderFragment(w, r, http.StatusOK, "dialog_new_env", nameDialog{Action: projectPath(p.Name) + "/envs"})
}

func (s *server) renameProjectDialog(w http.ResponseWriter, r *http.Request) {
	p, ok := s.loadProject(w, r)
	if !ok {
		return
	}
	s.renderFragment(w, r, http.StatusOK, "dialog_rename", projectRename(p, p.Name, ""))
}

func (s *server) renameEnvDialog(w http.ResponseWriter, r *http.Request) {
	p, env, ok := s.loadEnv(w, r)
	if !ok {
		return
	}
	s.renderFragment(w, r, http.StatusOK, "dialog_rename", envRename(p, env, env.Name, ""))
}

func (s *server) projectDeleteDialog(w http.ResponseWriter, r *http.Request) {
	p, ok := s.loadProject(w, r)
	if !ok {
		return
	}
	s.renderProjectDelete(w, r, http.StatusOK, p, "")
}

func (s *server) renderProjectDelete(w http.ResponseWriter, r *http.Request, status int, p vault.Project, msg string) {
	sum, err := s.app.Vault.DeletionImpact(r.Context(), p.ID, nil)
	if err != nil {
		serverError(w, "deletion impact", err)
		return
	}
	s.renderFragment(w, r, status, "dialog_confirm_delete", deleteDialog{
		Title: fmt.Sprintf("Delete project %q?", p.Name), Action: projectPath(p.Name) + "/delete",
		Confirm: p.Name, Button: "Delete project", Error: msg, Secrets: sum.Secrets, Tokens: sum.Tokens})
}

func (s *server) envDeleteDialog(w http.ResponseWriter, r *http.Request) {
	p, env, ok := s.loadEnv(w, r)
	if !ok {
		return
	}
	s.renderEnvDelete(w, r, http.StatusOK, p, env, "")
}

func (s *server) renderEnvDelete(w http.ResponseWriter, r *http.Request, status int, p vault.Project, env vault.Environment, msg string) {
	sum, err := s.app.Vault.DeletionImpact(r.Context(), p.ID, &env.ID)
	if err != nil {
		serverError(w, "deletion impact", err)
		return
	}
	s.renderFragment(w, r, status, "dialog_confirm_delete", deleteDialog{
		Title: fmt.Sprintf("Delete environment %q?", env.Name), Action: envPath(p.Name, env.Name) + "/delete",
		Confirm: p.Name + "/" + env.Name, Button: "Delete environment", Error: msg,
		Secrets: sum.Secrets, Tokens: sum.Tokens})
}

// ---- mutations ----

func (s *server) createProject(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(r.PostFormValue("name"))
	envsRaw := r.PostFormValue("environments")
	d := nameDialog{Name: name, Envs: envsRaw}
	fail := func(msg string) {
		d.Error = msg
		s.renderFragment(w, r, http.StatusUnprocessableEntity, "dialog_new_project", d)
	}
	envs := splitEnvs(envsRaw)
	if len(envs) == 0 {
		fail("Add at least one environment.")
		return
	}
	p, err := s.app.Vault.CreateProject(r.Context(), name, envs)
	if err != nil {
		msg, ok := formError(err, projectConflict(name))
		if !ok {
			serverError(w, "create project", err)
			return
		}
		fail(msg)
		return
	}
	s.audit(r, audit.Entry{Event: audit.ProjectCreated, Project: p.Name, Meta: map[string]any{"environments": envs}})
	redirect(w, r, envPath(p.Name, envs[0]))
}

func (s *server) renameProject(w http.ResponseWriter, r *http.Request) {
	p, ok := s.loadProject(w, r)
	if !ok {
		return
	}
	newName := strings.TrimSpace(r.PostFormValue("new_name"))
	if newName == p.Name {
		redirect(w, r, projectPath(p.Name))
		return
	}
	if err := s.app.Vault.RenameProject(r.Context(), p.ID, newName); err != nil {
		msg, ok := formError(err, projectConflict(newName))
		if !ok {
			serverError(w, "rename project", err)
			return
		}
		s.renderFragment(w, r, http.StatusUnprocessableEntity, "dialog_rename", projectRename(p, newName, msg))
		return
	}
	s.audit(r, audit.Entry{Event: audit.ProjectRenamed, Project: newName, Meta: map[string]any{"old": p.Name, "new": newName}})
	redirect(w, r, projectPath(newName))
}

func (s *server) deleteProject(w http.ResponseWriter, r *http.Request) {
	p, ok := s.loadProject(w, r)
	if !ok {
		return
	}
	if r.PostFormValue("confirm") != p.Name {
		s.renderProjectDelete(w, r, http.StatusUnprocessableEntity, p, "The confirmation text does not match.")
		return
	}
	sum, err := s.app.Vault.DeleteProject(r.Context(), p.ID)
	if err != nil {
		s.fail(w, "delete project", err)
		return
	}
	s.audit(r, audit.Entry{Event: audit.ProjectDeleted, Project: p.Name,
		Meta: map[string]any{"secrets": sum.Secrets, "tokens": sum.Tokens}})
	redirect(w, r, "/")
}

func (s *server) createEnv(w http.ResponseWriter, r *http.Request) {
	p, ok := s.loadProject(w, r)
	if !ok {
		return
	}
	name := strings.TrimSpace(r.PostFormValue("name"))
	env, err := s.app.Vault.CreateEnvironment(r.Context(), p.ID, name)
	if err != nil {
		msg, ok := formError(err, envConflict(name))
		if !ok {
			serverError(w, "create environment", err)
			return
		}
		s.renderFragment(w, r, http.StatusUnprocessableEntity, "dialog_new_env",
			nameDialog{Action: projectPath(p.Name) + "/envs", Name: name, Error: msg})
		return
	}
	s.audit(r, audit.Entry{Event: audit.EnvironmentCreated, Project: p.Name, Environment: env.Name})
	redirect(w, r, envPath(p.Name, env.Name))
}

func (s *server) renameEnv(w http.ResponseWriter, r *http.Request) {
	p, env, ok := s.loadEnv(w, r)
	if !ok {
		return
	}
	newName := strings.TrimSpace(r.PostFormValue("new_name"))
	if newName == env.Name {
		redirect(w, r, envPath(p.Name, env.Name))
		return
	}
	if err := s.app.Vault.RenameEnvironment(r.Context(), env.ID, newName); err != nil {
		msg, ok := formError(err, envConflict(newName))
		if !ok {
			serverError(w, "rename environment", err)
			return
		}
		s.renderFragment(w, r, http.StatusUnprocessableEntity, "dialog_rename", envRename(p, env, newName, msg))
		return
	}
	s.audit(r, audit.Entry{Event: audit.EnvironmentRenamed, Project: p.Name, Environment: newName,
		Meta: map[string]any{"old": env.Name, "new": newName}})
	redirect(w, r, envPath(p.Name, newName))
}

func (s *server) deleteEnv(w http.ResponseWriter, r *http.Request) {
	p, env, ok := s.loadEnv(w, r)
	if !ok {
		return
	}
	if r.PostFormValue("confirm") != p.Name+"/"+env.Name {
		s.renderEnvDelete(w, r, http.StatusUnprocessableEntity, p, env, "The confirmation text does not match.")
		return
	}
	sum, err := s.app.Vault.DeleteEnvironment(r.Context(), env.ID)
	if err != nil {
		s.fail(w, "delete environment", err)
		return
	}
	s.audit(r, audit.Entry{Event: audit.EnvironmentDeleted, Project: p.Name, Environment: env.Name,
		Meta: map[string]any{"secrets": sum.Secrets, "tokens": sum.Tokens}})
	redirect(w, r, projectPath(p.Name))
}

func (s *server) registerProjectRoutes(mux *http.ServeMux) {
	s.handle(mux, "GET /dialogs/new-project", s.newProjectDialog)
	s.handle(mux, "POST /projects", s.createProject)
	s.handle(mux, "GET /projects/{project}", s.projectPage)
	s.handle(mux, "GET /projects/{project}/rename", s.renameProjectDialog)
	s.handle(mux, "POST /projects/{project}/rename", s.renameProject)
	s.handle(mux, "GET /projects/{project}/delete", s.projectDeleteDialog)
	s.handle(mux, "POST /projects/{project}/delete", s.deleteProject)
	s.handle(mux, "GET /dialogs/new-env/{project}", s.newEnvDialog)
	s.handle(mux, "POST /projects/{project}/envs", s.createEnv)
	s.handle(mux, "GET /projects/{project}/envs/{env}", s.envPage)
	s.handle(mux, "GET /projects/{project}/envs/{env}/rename", s.renameEnvDialog)
	s.handle(mux, "POST /projects/{project}/envs/{env}/rename", s.renameEnv)
	s.handle(mux, "GET /projects/{project}/envs/{env}/delete", s.envDeleteDialog)
	s.handle(mux, "POST /projects/{project}/envs/{env}/delete", s.deleteEnv)
}
