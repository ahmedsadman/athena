package web

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"athena/internal/tokens"
)

const secP = "/projects/billing-api/envs/dev"

// secretsEnv returns a logged-in client with project billing-api (dev, prod).
func secretsEnv(t *testing.T) (*testEnv, *http.Client) {
	t.Helper()
	e := newTestEnv(t)
	c := e.login(t)
	createProject(t, e, c, "billing-api", "dev, prod")
	return e, c
}

func addSecret(t *testing.T, e *testEnv, c *http.Client, key, value string) (*http.Response, string) {
	t.Helper()
	return e.post(t, c, secP+"/secrets", url.Values{"key": {key}, "value": {value}})
}

func devEnvID(t *testing.T, e *testEnv) int64 {
	t.Helper()
	p, err := e.app.Vault.ProjectByName(ctx, "billing-api")
	if err != nil {
		t.Fatal(err)
	}
	env, err := e.app.Vault.EnvironmentByName(ctx, p.ID, "dev")
	if err != nil {
		t.Fatal(err)
	}
	return env.ID
}

func TestEnvPageHasNoValues(t *testing.T) {
	e, c := secretsEnv(t)
	resp, body := addSecret(t, e, c, "API_KEY", "s3cr3t-VALUE-xyz")
	if resp.StatusCode != http.StatusOK || strings.Contains(body, "s3cr3t-VALUE-xyz") {
		t.Fatalf("add: %d %q", resp.StatusCode, body)
	}
	resp, body = e.get(t, c, secP)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if strings.Contains(body, "s3cr3t-VALUE-xyz") {
		t.Fatal("page contains the secret value")
	}
	if !strings.Contains(body, "API_KEY") || !strings.Contains(body, "••••") {
		t.Fatalf("missing key or mask: %q", body)
	}
}

func TestRevealAudited(t *testing.T) {
	e, c := secretsEnv(t)
	addSecret(t, e, c, "API_KEY", "s3cr3t-VALUE-xyz")
	resp, body := e.post(t, c, secP+"/secrets/API_KEY/reveal", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "s3cr3t-VALUE-xyz") || !strings.Contains(body, "hide") {
		t.Fatalf("reveal: %d %q", resp.StatusCode, body)
	}
	if !strings.Contains(resp.Header.Get("Cache-Control"), "no-store") {
		t.Fatalf("cache-control %q", resp.Header.Get("Cache-Control"))
	}
	r := e.lastAudit(t)
	if r.Event != "secret.revealed" || r.Meta["via"] != "reveal" || r.Detail != "API_KEY" || r.Project != "billing-api" || r.Environment != "dev" {
		t.Fatalf("audit %+v", r)
	}
	// hide: masked row, no value, no audit.
	resp, body = e.get(t, c, secP+"/secrets/API_KEY/row")
	if resp.StatusCode != http.StatusOK || strings.Contains(body, "s3cr3t-VALUE-xyz") || !strings.Contains(body, "••••") {
		t.Fatalf("row: %d %q", resp.StatusCode, body)
	}
	if e.lastAudit(t).Meta["via"] != "reveal" || e.auditEvents(t)[0] != "secret.revealed" {
		t.Fatal("row GET must not audit")
	}
}

func TestCopyReturnsPlainText(t *testing.T) {
	e, c := secretsEnv(t)
	addSecret(t, e, c, "API_KEY", "s3cr3t-VALUE-xyz")
	resp, body := e.post(t, c, secP+"/secrets/API_KEY/copy", nil)
	if resp.StatusCode != http.StatusOK || body != "s3cr3t-VALUE-xyz" {
		t.Fatalf("copy: %d %q", resp.StatusCode, body)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
		t.Fatalf("content-type %q", ct)
	}
	if r := e.lastAudit(t); r.Event != "secret.revealed" || r.Meta["via"] != "copy" {
		t.Fatalf("audit %+v", r)
	}
}

func TestEditShowsValueAudited(t *testing.T) {
	e, c := secretsEnv(t)
	addSecret(t, e, c, "API_KEY", "s3cr3t-VALUE-xyz")
	resp, body := e.post(t, c, secP+"/secrets/API_KEY/edit", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "<textarea") || !strings.Contains(body, "s3cr3t-VALUE-xyz") {
		t.Fatalf("edit: %d %q", resp.StatusCode, body)
	}
	if r := e.lastAudit(t); r.Event != "secret.revealed" || r.Meta["via"] != "edit" {
		t.Fatalf("audit %+v", r)
	}
}

func TestEditRename(t *testing.T) {
	e, c := secretsEnv(t)
	addSecret(t, e, c, "OLD", "v1")
	resp, body := e.post(t, c, secP+"/secrets/OLD", url.Values{"key": {"NEW"}, "value": {"v1"}})
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "NEW") {
		t.Fatalf("rename: %d %q", resp.StatusCode, body)
	}
	if r := e.lastAudit(t); r.Event != "secret.renamed" || r.Meta["old"] != "OLD" || r.Meta["new"] != "NEW" || r.Detail != "NEW" {
		t.Fatalf("audit %+v", r)
	}
	resp, body = e.post(t, c, secP+"/secrets/NEW/reveal", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "v1") {
		t.Fatalf("reveal NEW: %d %q", resp.StatusCode, body)
	}
	if resp, _ = e.post(t, c, secP+"/secrets/OLD/reveal", nil); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("OLD: %d", resp.StatusCode)
	}
}

func TestEditValueAndBothAudits(t *testing.T) {
	e, c := secretsEnv(t)
	addSecret(t, e, c, "K", "one")
	e.post(t, c, secP+"/secrets/K", url.Values{"key": {"K"}, "value": {"two"}})
	if r := e.lastAudit(t); r.Event != "secret.updated" || r.Detail != "K" || len(r.Meta) != 0 {
		t.Fatalf("audit %+v", r)
	}
	if v, _ := e.app.Vault.GetSecret(ctx, devEnvID(t, e), "K"); v != "two" {
		t.Fatalf("value %q", v)
	}
	e.post(t, c, secP+"/secrets/K", url.Values{"key": {"K2"}, "value": {"three"}})
	if r := e.lastAudit(t); r.Detail != "K2" {
		t.Fatalf("detail %q", r.Detail)
	}
	ev := e.auditEvents(t)
	if ev[0] != "secret.renamed" && ev[1] != "secret.renamed" || ev[0] != "secret.updated" && ev[1] != "secret.updated" {
		t.Fatalf("events %v", ev[:3])
	}
}

func TestInvalidKeySuggestion(t *testing.T) {
	e, c := secretsEnv(t)
	resp, body := addSecret(t, e, c, "stripe-webhook", "x")
	if resp.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(body, "Suggest: STRIPE_WEBHOOK") {
		t.Fatalf("%d %q", resp.StatusCode, body)
	}
	if !strings.Contains(body, "stripe-webhook") {
		t.Fatal("typed key not preserved")
	}
}

func TestDuplicateKey422(t *testing.T) {
	e, c := secretsEnv(t)
	addSecret(t, e, c, "A", "1")
	resp, body := addSecret(t, e, c, "A", "2")
	if resp.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(body, "already exists in this environment") {
		t.Fatalf("create dup: %d %q", resp.StatusCode, body)
	}
	if v, _ := e.app.Vault.GetSecret(ctx, devEnvID(t, e), "A"); v != "1" {
		t.Fatalf("value overwritten: %q", v)
	}
	addSecret(t, e, c, "B", "3")
	resp, body = e.post(t, c, secP+"/secrets/B", url.Values{"key": {"A"}, "value": {"3"}})
	if resp.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(body, "already exists in this environment") {
		t.Fatalf("rename dup: %d %q", resp.StatusCode, body)
	}
}

func TestTextareaCRLF(t *testing.T) {
	e, c := secretsEnv(t)
	addSecret(t, e, c, "PEM", "a\r\nb\r\n")
	all, err := e.app.Vault.GetAll(ctx, devEnvID(t, e))
	if err != nil || all["PEM"] != "a\nb\n" {
		t.Fatalf("create: %q %v", all["PEM"], err)
	}
	e.post(t, c, secP+"/secrets/PEM", url.Values{"key": {"PEM"}, "value": {"c\r\nd\r\n"}})
	all, _ = e.app.Vault.GetAll(ctx, devEnvID(t, e))
	if all["PEM"] != "c\nd\n" {
		t.Fatalf("update: %q", all["PEM"])
	}
}

func TestDeleteSecret(t *testing.T) {
	e, c := secretsEnv(t)
	addSecret(t, e, c, "A", "1")
	addSecret(t, e, c, "B", "2")
	_, page := e.get(t, c, secP)
	if !strings.Contains(page, `hx-confirm="Delete A?"`) {
		t.Fatal("missing hx-confirm")
	}
	resp, body := e.post(t, c, secP+"/secrets/A/delete", nil)
	if resp.StatusCode != http.StatusOK || strings.Contains(body, "row-A") || !strings.Contains(body, "1 secret ") {
		t.Fatalf("delete: %d %q", resp.StatusCode, body)
	}
	if r := e.lastAudit(t); r.Event != "secret.deleted" || r.Detail != "A" {
		t.Fatalf("audit %+v", r)
	}
	if resp, _ = e.post(t, c, secP+"/secrets/A/delete", nil); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("again: %d", resp.StatusCode)
	}
}

func TestFooterCounts(t *testing.T) {
	e, c := secretsEnv(t)
	addSecret(t, e, c, "A", "1")
	addSecret(t, e, c, "B", "2")
	_, body := e.get(t, c, secP)
	if !strings.Contains(body, "2 secrets · 0 tokens can read this environment") {
		t.Fatalf("footer: %q", body)
	}
	envID := devEnvID(t, e)
	if _, _, err := e.app.Tokens.Create(ctx, tokens.CreateParams{Name: "ci", EnvironmentID: envID, EnvLabel: "dev"}); err != nil {
		t.Fatal(err)
	}
	_, body = e.get(t, c, secP)
	if !strings.Contains(body, "2 secrets · 1 token can read this environment") {
		t.Fatalf("footer: %q", body)
	}
	e.post(t, c, secP+"/secrets/A/delete", nil)
	_, body = e.get(t, c, secP)
	if !strings.Contains(body, "1 secret · 1 token can read this environment") {
		t.Fatalf("footer: %q", body)
	}
}

func TestEmptyEnvironmentState(t *testing.T) {
	e, c := secretsEnv(t)
	_, body := e.get(t, c, "/projects/billing-api/envs/prod")
	for _, want := range []string{"prod has no secrets", "Import a .env file", "+ Add one secret", "Copy from another environment",
		`href="/projects/billing-api/envs/prod/import"`, `href="/projects/billing-api/envs/prod/copy"`} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing %q in %q", want, body)
		}
	}
}

func TestNewRowFragment(t *testing.T) {
	e, c := secretsEnv(t)
	resp, body := e.get(t, c, secP+"/secrets/new")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "<textarea") || strings.Contains(body, "<html") {
		t.Fatalf("%d %q", resp.StatusCode, body)
	}
	resp, body = e.get(t, c, secP+"/secrets/new?table=1")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `id="secrets"`) || !strings.Contains(body, "<textarea") {
		t.Fatalf("%d %q", resp.StatusCode, body)
	}
}

func TestCreateSecretAudited(t *testing.T) {
	e, c := secretsEnv(t)
	addSecret(t, e, c, "API_KEY", "s3cr3t-VALUE-xyz")
	r := e.lastAudit(t)
	if r.Event != "secret.created" || r.Detail != "API_KEY" || r.Project != "billing-api" || r.Environment != "dev" {
		t.Fatalf("audit %+v", r)
	}
	if len(r.Meta) != 0 || strings.Contains(r.Detail, "s3cr3t") {
		t.Fatalf("meta %v", r.Meta)
	}
}

func TestSecretRoutes404(t *testing.T) {
	e, c := secretsEnv(t)
	for _, p := range []string{"/reveal", "/copy", "/edit", "/delete", ""} {
		if resp, _ := e.post(t, c, secP+"/secrets/NOPE"+p, url.Values{"key": {"NOPE"}, "value": {"v"}}); resp.StatusCode != http.StatusNotFound {
			t.Fatalf("POST %q: %d", p, resp.StatusCode)
		}
	}
	if resp, _ := e.get(t, c, secP+"/secrets/NOPE/row"); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("row: %d", resp.StatusCode)
	}
}

func TestRevealFailsClosedWhenAuditFails(t *testing.T) {
	for _, via := range []string{"reveal", "copy", "edit"} {
		e, c := secretsEnv(t)
		addSecret(t, e, c, "API_KEY", "s3cr3t-VALUE-xyz")
		if _, err := e.app.Store.DB.ExecContext(ctx, `DROP TABLE audit_log`); err != nil {
			t.Fatal(err)
		}
		resp, body := e.post(t, c, secP+"/secrets/API_KEY/"+via, nil)
		if resp.StatusCode != http.StatusInternalServerError || strings.Contains(body, "s3cr3t-VALUE-xyz") {
			t.Fatalf("%s: %d %q", via, resp.StatusCode, body)
		}
	}
}

func TestNoOpSaveSkipsUpdateAndAudit(t *testing.T) {
	e, c := secretsEnv(t)
	addSecret(t, e, c, "K", "a\nb")
	before := len(e.auditEvents(t))
	resp, body := e.post(t, c, secP+"/secrets/K", url.Values{"key": {"K"}, "value": {"a\r\nb"}})
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "••••") || strings.Contains(body, "a\nb") {
		t.Fatalf("%d %q", resp.StatusCode, body)
	}
	if after := len(e.auditEvents(t)); after != before {
		t.Fatalf("audit grew %d -> %d", before, after)
	}
}

func TestFragmentsLackValues(t *testing.T) {
	e, c := secretsEnv(t)
	const v = "s3cr3t-VALUE-xyz"
	addSecret(t, e, c, "A", v)
	addSecret(t, e, c, "B", v)
	_, body := e.post(t, c, secP+"/secrets/A", url.Values{"key": {"A2"}, "value": {v}})
	check := func(what, body string) {
		t.Helper()
		if strings.Contains(body, v) {
			t.Fatalf("%s contains the value", what)
		}
	}
	check("update", body)
	for _, p := range []string{"/secrets", "/secrets?table=1", "/secrets/new?table=1"} {
		_, body = e.get(t, c, secP+p)
		check(p, body)
	}
	_, body = e.post(t, c, secP+"/secrets/B/delete", nil)
	check("delete", body)
	_, body = e.get(t, c, secP)
	if strings.Count(body, `secrets/new?table=1`) != 1 {
		t.Fatal("add button should open a single new row via table=1")
	}
}

func TestRevealRoutesRejectGET(t *testing.T) {
	e, c := secretsEnv(t)
	addSecret(t, e, c, "A", "1")
	for _, p := range []string{"reveal", "copy", "edit"} {
		if resp, _ := e.get(t, c, secP+"/secrets/A/"+p); resp.StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("GET %s: %d", p, resp.StatusCode)
		}
	}
}

// The copy button's fetch sends HX-Request so an expired session yields
// 401 + HX-Redirect instead of a followed redirect to the login page HTML
// (which the browser would otherwise write to the clipboard).
func TestCopyWithoutSessionHTMXIs401(t *testing.T) {
	e, c := secretsEnv(t)
	addSecret(t, e, c, "API_KEY", "sk_live_abc")
	req, err := http.NewRequest(http.MethodPost, e.srv.URL+secP+"/secrets/API_KEY/copy", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Origin", e.srv.URL)
	req.Header.Set("HX-Request", "true")
	req.Header.Set("X-CSRF-Token", "stale")
	resp, body := e.do(t, http.DefaultClient, req) // follows redirects, no cookies
	if resp.StatusCode != http.StatusUnauthorized || resp.Header.Get("HX-Redirect") != "/login" {
		t.Fatalf("status %d HX-Redirect %q", resp.StatusCode, resp.Header.Get("HX-Redirect"))
	}
	if strings.Contains(body, "<html") || strings.Contains(body, "sk_live_abc") {
		t.Fatalf("unexpected body %q", body)
	}
	_, js := e.get(t, c, "/static/app.js")
	for _, want := range []string{`"HX-Request": "true"`, `redirect: "manual"`, `"text/plain"`} {
		if !strings.Contains(js, want) {
			t.Errorf("app.js copy fetch lacks %s", want)
		}
	}
}
