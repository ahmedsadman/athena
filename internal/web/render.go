package web

import (
	"bytes"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log"
	"net/http"
	"path"
	"strings"

	"athena/internal/store"
	"athena/internal/vault"
)

// Template conventions (ui/templates):
//
//   - layout.html defines "layout", the full HTML document. It calls
//     {{block "title" .}} and {{template "content" .}}.
//   - partials/**.html and dialogs/**.html are shared: every template they
//     {{define}} is available to every page and to renderFragment.
//   - Every other file is a page named by its path without ".html"
//     (e.g. "home", "login"). A page defines "content" and optionally "title".
//
// Every template receives a view; page-specific data is in .Data.
type templates struct {
	base  *template.Template            // layout + partials + dialogs
	pages map[string]*template.Template // page name → base clone + page file
}

// view is the data passed to every template.
type view struct {
	CSRF    string // session CSRF token ("" when logged out)
	Path    string // request path, for highlighting navigation
	Authed  bool   // whether a session is attached
	Version string
	Data    any // page-specific data

	// Projects fills the sidebar (full authenticated pages only). CurProject
	// and CurEnv are the names in the request path ({project}, {env}) so the
	// sidebar and tabs can highlight them.
	Projects   []vault.Project
	CurProject string
	CurEnv     string
}

var funcs = template.FuncMap{
	"hasPrefix": strings.HasPrefix,
	"rowFor":    rowFor,
	"envBase":   func(pp projectPage) string { return envPath(pp.Project.Name, pp.Env.Name) },
	"newRow":    func(base string) secretRow { return secretRow{Base: base, New: true} },
	"ago":       ago,
	"plural":    plural,
}

// plural renders "1 key" / "3 keys".
func plural(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

func isShared(p string) bool {
	return p == "layout.html" || strings.HasPrefix(p, "partials/") || strings.HasPrefix(p, "dialogs/")
}

// parseTemplates parses every *.html under templates/ in fsys once.
func parseTemplates(fsys fs.FS) (*templates, error) {
	root, err := fs.Sub(fsys, "templates")
	if err != nil {
		return nil, err
	}
	var shared, pageFiles []string
	err = fs.WalkDir(root, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || path.Ext(p) != ".html" {
			return err
		}
		if isShared(p) {
			shared = append(shared, p)
		} else {
			pageFiles = append(pageFiles, p)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("web: walk templates: %w", err)
	}
	base, err := template.New("athena").Funcs(funcs).ParseFS(root, shared...)
	if err != nil {
		return nil, fmt.Errorf("web: parse templates: %w", err)
	}
	if base.Lookup("layout") == nil {
		return nil, fmt.Errorf("web: layout.html must define \"layout\"")
	}
	t := &templates{base: base, pages: map[string]*template.Template{}}
	for _, p := range pageFiles {
		clone, err := base.Clone()
		if err != nil {
			return nil, err
		}
		if _, err := clone.ParseFS(root, p); err != nil {
			return nil, fmt.Errorf("web: parse %s: %w", p, err)
		}
		if clone.Lookup("content") == nil {
			return nil, fmt.Errorf("web: page %s does not define \"content\"", p)
		}
		t.pages[strings.TrimSuffix(p, ".html")] = clone
	}
	return t, nil
}

func (s *server) view(r *http.Request, data any) view {
	sess := sessionFrom(r)
	v := view{
		CSRF:       sess.CSRFToken,
		Path:       r.URL.Path,
		Authed:     sess.IDHash != "",
		Version:    s.app.Version,
		Data:       data,
		CurProject: r.PathValue("project"),
		CurEnv:     r.PathValue("env"),
	}
	return v
}

// render writes page with status: the full layout normally, or only the
// page's "content" block for htmx requests (HX-Request: true).
func (s *server) render(w http.ResponseWriter, r *http.Request, status int, page string, data any) {
	s.renderPage(w, r, status, page, data, nil)
}

// renderPage is render for a caller that already holds the project list:
// projects fills the sidebar instead of a fresh query (nil: query it). Only
// the full layout shows the sidebar, so htmx renders never load it.
func (s *server) renderPage(w http.ResponseWriter, r *http.Request, status int, page string, data any, projects []vault.Project) {
	t, ok := s.pages.pages[page]
	if !ok {
		serverError(w, "render", fmt.Errorf("unknown page %q", page))
		return
	}
	v := s.view(r, data)
	name := "content"
	if !isHTMX(r) {
		name = "layout"
		if v.Authed {
			v.Projects = projects
			if v.Projects == nil {
				var err error
				if v.Projects, err = s.app.Vault.ListProjects(r.Context()); err != nil {
					log.Printf("web: list projects for sidebar: %v", err)
				}
			}
		}
	}
	s.execute(w, t, status, name, v)
}

// renderFragment writes a shared template (a partial or dialog {{define}})
// by name, without the layout. Use it for htmx swaps of partials and dialogs.
func (s *server) renderFragment(w http.ResponseWriter, r *http.Request, status int, name string, data any) {
	s.execute(w, s.pages.base, status, name, s.view(r, data))
}

func (s *server) execute(w http.ResponseWriter, t *template.Template, status int, name string, v view) {
	var buf bytes.Buffer
	if err := t.ExecuteTemplate(&buf, name, v); err != nil {
		serverError(w, "render "+name, err)
		return
	}
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Add("Vary", "HX-Request")
	w.WriteHeader(status)
	_, _ = buf.WriteTo(w)
}

// retarget points an htmx response at target with the given swap style
// (HX-Retarget, HX-Reswap). Other requests are left alone. app.js swaps 4xx
// responses only when HX-Retarget is set (422 always).
func retarget(w http.ResponseWriter, r *http.Request, target, swap string) {
	if isHTMX(r) {
		w.Header().Set("HX-Retarget", target)
		w.Header().Set("HX-Reswap", swap)
	}
}

// serverError logs err and answers a generic 500; details stay in the log.
func serverError(w http.ResponseWriter, what string, err error) {
	log.Printf("web: %s: %v", what, err)
	http.Error(w, "Internal error", http.StatusInternalServerError)
}

func notFound(w http.ResponseWriter) { http.Error(w, "Not found", http.StatusNotFound) }

// fail answers ErrNotFound with 404 and any other error with a logged 500.
func (s *server) fail(w http.ResponseWriter, what string, err error) {
	if errors.Is(err, store.ErrNotFound) {
		notFound(w)
		return
	}
	serverError(w, what, err)
}

// redirect sends the browser to loc: HX-Redirect for htmx, 303 otherwise.
func redirect(w http.ResponseWriter, r *http.Request, loc string) {
	if isHTMX(r) {
		w.Header().Set("HX-Redirect", loc)
		w.WriteHeader(http.StatusNoContent)
		return
	}
	http.Redirect(w, r, loc, http.StatusSeeOther) //nolint:gosec // loc is built by the server from escaped path segments, never from a request URL
}
