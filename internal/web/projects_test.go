package web

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"athena/internal/tokens"
)

func createProject(t *testing.T, e *testEnv, c *http.Client, name, envs string) *http.Response {
	t.Helper()
	resp, body := e.post(t, c, "/projects", url.Values{"name": {name}, "environments": {envs}})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("create project %q: %d %q", name, resp.StatusCode, body)
	}
	return resp
}

func TestEmptyState(t *testing.T) {
	e := newTestEnv(t)
	c := e.login(t)
	resp, body := e.get(t, c, "/")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "No projects yet") {
		t.Fatalf("status %d body %q", resp.StatusCode, body)
	}
	if !strings.Contains(body, "+ New project") {
		t.Fatalf("sidebar missing new project link")
	}
}

func TestCreateProjectRedirectsToFirstEnv(t *testing.T) {
	e := newTestEnv(t)
	c := e.login(t)
	resp := createProject(t, e, c, "billing-api", "dev, staging, prod")
	if got := resp.Header.Get("Location"); got != "/projects/billing-api/envs/dev" {
		t.Fatalf("location %q", got)
	}
	if ev := e.auditEvents(t); len(ev) == 0 || ev[0] != "project.created" {
		t.Fatalf("audit %v", ev)
	}
	resp, _ = e.get(t, c, "/")
	if resp.Header.Get("Location") != "/projects/billing-api/envs/dev" {
		t.Fatalf("home location %q", resp.Header.Get("Location"))
	}
	resp, _ = e.get(t, c, "/projects/billing-api")
	if resp.Header.Get("Location") != "/projects/billing-api/envs/dev" {
		t.Fatalf("project location %q", resp.Header.Get("Location"))
	}
}

func TestSidebarAndTabs(t *testing.T) {
	e := newTestEnv(t)
	c := e.login(t)
	createProject(t, e, c, "billing-api", "dev, staging, prod")
	resp, body := e.get(t, c, "/projects/billing-api/envs/dev")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
	for _, want := range []string{`href="/projects/billing-api/envs/dev"`, `href="/projects/billing-api/envs/staging"`,
		`href="/projects/billing-api/envs/prod"`, "billing-api", "+ New project"} {
		if !strings.Contains(body, want) {
			t.Errorf("body missing %q", want)
		}
	}
	if r, _ := e.get(t, c, "/projects/nope/envs/dev"); r.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown project: %d", r.StatusCode)
	}
	if r, _ := e.get(t, c, "/projects/billing-api/envs/nope"); r.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown env: %d", r.StatusCode)
	}
}

func TestCreateProjectDuplicate422(t *testing.T) {
	e := newTestEnv(t)
	c := e.login(t)
	createProject(t, e, c, "billing-api", "dev")
	resp, body := e.post(t, c, "/projects", url.Values{"name": {"billing-api"}, "environments": {"dev"}})
	if resp.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(body, "already exists") {
		t.Fatalf("status %d body %q", resp.StatusCode, body)
	}
}

func TestInvalidProjectName422(t *testing.T) {
	e := newTestEnv(t)
	c := e.login(t)
	resp, body := e.post(t, c, "/projects", url.Values{"name": {"Billing API"}, "environments": {"dev"}})
	if resp.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(body, "dialog") || !strings.Contains(body, "Use lowercase letters, digits and dashes") {
		t.Fatalf("status %d body %q", resp.StatusCode, body)
	}
	resp, _ = e.post(t, c, "/projects", url.Values{"name": {"ok"}, "environments": {" , "}})
	if resp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("no envs: %d", resp.StatusCode)
	}
}

func TestRenameEnvironment(t *testing.T) {
	e := newTestEnv(t)
	c := e.login(t)
	createProject(t, e, c, "billing-api", "dev, prod")
	resp, body := e.post(t, c, "/projects/billing-api/envs/prod/rename", url.Values{"new_name": {"production"}})
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/projects/billing-api/envs/production" {
		t.Fatalf("status %d loc %q body %q", resp.StatusCode, resp.Header.Get("Location"), body)
	}
	if r, _ := e.get(t, c, "/projects/billing-api/envs/prod"); r.StatusCode != http.StatusNotFound {
		t.Fatalf("old url: %d", r.StatusCode)
	}
	if r, _ := e.get(t, c, "/projects/billing-api/envs/production"); r.StatusCode != http.StatusOK {
		t.Fatalf("new url: %d", r.StatusCode)
	}
	if r := e.lastAudit(t); r.Event != "environment.renamed" || r.Meta["old"] != "prod" || r.Meta["new"] != "production" {
		t.Fatalf("audit %+v", r)
	}
}

func TestRenameProject(t *testing.T) {
	e := newTestEnv(t)
	c := e.login(t)
	createProject(t, e, c, "billing-api", "dev")
	resp, _ := e.post(t, c, "/projects/billing-api/rename", url.Values{"new_name": {"billing"}})
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/projects/billing" {
		t.Fatalf("status %d loc %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	if r := e.lastAudit(t); r.Event != "project.renamed" || r.Meta["old"] != "billing-api" || r.Meta["new"] != "billing" {
		t.Fatalf("audit %+v", r)
	}
	resp, body := e.post(t, c, "/projects/billing/rename", url.Values{"new_name": {"Bad Name"}})
	if resp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("invalid rename: %d %q", resp.StatusCode, body)
	}
}

func TestCreateEnvironment(t *testing.T) {
	e := newTestEnv(t)
	c := e.login(t)
	createProject(t, e, c, "billing-api", "dev")
	resp, _ := e.post(t, c, "/projects/billing-api/envs", url.Values{"name": {"qa"}})
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/projects/billing-api/envs/qa" {
		t.Fatalf("status %d loc %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	resp, body := e.post(t, c, "/projects/billing-api/envs", url.Values{"name": {"qa"}})
	if resp.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(body, `already exists in this project.`) {
		t.Fatalf("dup: %d %q", resp.StatusCode, body)
	}
	if ev := e.auditEvents(t); ev[0] != "environment.created" {
		t.Fatalf("audit %v", ev)
	}
}

func TestDeleteEnvRequiresExactConfirm(t *testing.T) {
	e := newTestEnv(t)
	c := e.login(t)
	createProject(t, e, c, "billing-api", "dev, prod")
	resp, _ := e.post(t, c, "/projects/billing-api/envs/prod/delete", url.Values{"confirm": {"prod"}})
	if resp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("wrong confirm: %d", resp.StatusCode)
	}
	resp, _ = e.post(t, c, "/projects/billing-api/envs/prod/delete", url.Values{"confirm": {"billing-api/prod"}})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("delete: %d", resp.StatusCode)
	}
	if r, _ := e.get(t, c, "/projects/billing-api/envs/prod"); r.StatusCode != http.StatusNotFound {
		t.Fatalf("env still there: %d", r.StatusCode)
	}
	if r := e.lastAudit(t); r.Event != "environment.deleted" || r.Meta["secrets"] != float64(0) || r.Meta["tokens"] != float64(0) {
		t.Fatalf("audit %+v", r)
	}
}

func TestDeleteProject(t *testing.T) {
	e := newTestEnv(t)
	c := e.login(t)
	createProject(t, e, c, "billing-api", "dev")
	resp, _ := e.post(t, c, "/projects/billing-api/delete", url.Values{"confirm": {"nope"}})
	if resp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("wrong confirm: %d", resp.StatusCode)
	}
	resp, _ = e.post(t, c, "/projects/billing-api/delete", url.Values{"confirm": {"billing-api"}})
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/" {
		t.Fatalf("delete: %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	if r := e.lastAudit(t); r.Event != "project.deleted" || r.Meta["secrets"] != float64(0) || r.Meta["tokens"] != float64(0) {
		t.Fatalf("audit %+v", r)
	}
}

func TestHTMXRedirect(t *testing.T) {
	e := newTestEnv(t)
	c := e.login(t)
	e.get(t, c, "/")
	req, _ := http.NewRequest(http.MethodPost, e.srv.URL+"/projects", strings.NewReader(url.Values{"name": {"a"}, "environments": {"dev"}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", e.srv.URL)
	req.Header.Set("HX-Request", "true")
	e.mu.Lock()
	req.Header.Set("X-CSRF-Token", e.csrf[c])
	e.mu.Unlock()
	resp, _ := e.do(t, c, req)
	if resp.Header.Get("HX-Redirect") != "/projects/a/envs/dev" || resp.StatusCode/100 != 2 {
		t.Fatalf("status %d hx-redirect %q", resp.StatusCode, resp.Header.Get("HX-Redirect"))
	}
}

func TestDeleteEnvDialogShowsCounts(t *testing.T) {
	e := newTestEnv(t)
	c := e.login(t)
	createProject(t, e, c, "billing-api", "dev, prod")
	p, _ := e.app.Vault.ProjectByName(ctx, "billing-api")
	env, _ := e.app.Vault.EnvironmentByName(ctx, p.ID, "prod")
	for _, k := range []string{"A", "B"} {
		if _, err := e.app.Vault.PutSecret(ctx, env.ID, k, "topsecretvalue"); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := e.app.Tokens.Create(ctx, tokens.CreateParams{Name: "ci", EnvironmentID: env.ID, EnvLabel: "prod"}); err != nil {
		t.Fatal(err)
	}
	resp, body := e.get(t, c, "/projects/billing-api/envs/prod/delete")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "2 secrets") || !strings.Contains(body, "1 token") || strings.Contains(body, "1 tokens") {
		t.Fatalf("status %d body %q", resp.StatusCode, body)
	}
	if !strings.Contains(body, "billing-api/prod") {
		t.Fatalf("dialog missing confirm phrase")
	}
	if strings.Contains(body, "topsecretvalue") {
		t.Fatal("secret value rendered")
	}
	for _, path := range []string{"/dialogs/new-project", "/dialogs/new-env/billing-api", "/projects/billing-api/delete"} {
		if r, b := e.get(t, c, path); r.StatusCode != http.StatusOK || !strings.Contains(b, "scrim") {
			t.Fatalf("%s: %d", path, r.StatusCode)
		}
	}
	if _, b := e.get(t, c, "/dialogs/new-project"); !strings.Contains(b, "dev, staging, prod") {
		t.Fatal("prefill missing")
	}
}

func TestEnvPageListsKeys(t *testing.T) {
	e := newTestEnv(t)
	c := e.login(t)
	createProject(t, e, c, "billing-api", "dev")
	p, _ := e.app.Vault.ProjectByName(ctx, "billing-api")
	env, _ := e.app.Vault.EnvironmentByName(ctx, p.ID, "dev")
	e.app.Vault.PutSecret(ctx, env.ID, "DB_URL", "supersecretvalue")
	_, body := e.get(t, c, "/projects/billing-api/envs/dev")
	if !strings.Contains(body, "DB_URL") || strings.Contains(body, "supersecretvalue") {
		t.Fatalf("body %q", body)
	}
}

func TestEnvNamedNewIsReachable(t *testing.T) {
	e := newTestEnv(t)
	c := e.login(t)
	createProject(t, e, c, "billing-api", "dev, new")
	resp, body := e.get(t, c, "/projects/billing-api/envs/new")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "<html") || strings.Contains(body, "New environment") {
		t.Fatalf("status %d body %q", resp.StatusCode, body)
	}
}

func TestCreateProjectDedupesEnvs(t *testing.T) {
	e := newTestEnv(t)
	c := e.login(t)
	resp := createProject(t, e, c, "billing-api", "dev, dev, prod")
	if resp.Header.Get("Location") != "/projects/billing-api/envs/dev" {
		t.Fatalf("location %q", resp.Header.Get("Location"))
	}
}

func TestRenameToSameNameIsNoop(t *testing.T) {
	e := newTestEnv(t)
	c := e.login(t)
	createProject(t, e, c, "billing-api", "dev")
	resp, _ := e.post(t, c, "/projects/billing-api/rename", url.Values{"new_name": {"billing-api"}})
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/projects/billing-api" {
		t.Fatalf("project: %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	resp, _ = e.post(t, c, "/projects/billing-api/envs/dev/rename", url.Values{"new_name": {"dev"}})
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/projects/billing-api/envs/dev" {
		t.Fatalf("env: %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
}

func TestMutationsOnUnknownTargets404(t *testing.T) {
	e := newTestEnv(t)
	c := e.login(t)
	createProject(t, e, c, "billing-api", "dev")
	for _, tc := range []struct {
		path string
		form url.Values
	}{
		{"/projects/nope/rename", url.Values{"new_name": {"x"}}},
		{"/projects/nope/delete", url.Values{"confirm": {"nope"}}},
		{"/projects/nope/envs", url.Values{"name": {"x"}}},
		{"/projects/nope/envs/dev/rename", url.Values{"new_name": {"x"}}},
		{"/projects/billing-api/envs/nope/rename", url.Values{"new_name": {"x"}}},
		{"/projects/billing-api/envs/nope/delete", url.Values{"confirm": {"billing-api/nope"}}},
	} {
		if resp, _ := e.post(t, c, tc.path, tc.form); resp.StatusCode != http.StatusNotFound {
			t.Errorf("%s: %d", tc.path, resp.StatusCode)
		}
	}
}
